/**
 * @file tests/network/gossip-stream-gate.test.js
 * @description Inbound gossip streams reach gossipsub only from a peer's
 * trusted connection.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const { createGossipStreamGate } = require(path.resolve(__dirname, "../../src/network/gossip-stream-gate"));

const peer = (id) => ({ toString: () => id });
const conn = (id, pid, status = "open", host = "1.2.3.4") => ({ id, remotePeer: peer(pid), status, remoteAddr: { toOptions: () => ({ host }) } });
const stream = (name) => ({ name, aborted: false, abort() { this.aborted = true; } });

function setup({ authorized = new Set(), bound = new Map(), parkMs, maxParked } = {}) {
  const delivered = [];
  const metrics = {};
  const gate = createGossipStreamGate({
    deliver: ({ stream: s, connection }) => delivered.push([s.name, connection.id]),
    isAuthorized: (pid) => authorized.has(pid),
    isBound: (pid, cid) => bound.get(pid) === cid,
    parkMs, maxParked, metrics,
  });
  return { gate, delivered, metrics, authorized, bound };
}

test("an authorized peer's stream on its bound connection passes straight through", () => {
  const t = setup({ authorized: new Set(["R"]), bound: new Map([["R", "c1"]]) });
  t.gate.onStream({ stream: stream("s1"), connection: conn("c1", "R") });
  expect(t.delivered).toEqual([["s1", "c1"]]);
});

test("an authorized peer's stream on any other connection is refused", () => {
  const t = setup({ authorized: new Set(["R"]), bound: new Map([["R", "c1"]]) });
  const s = stream("evil");
  t.gate.onStream({ stream: s, connection: conn("c2", "R") });
  expect(t.delivered).toEqual([]);
  expect(s.aborted).toBe(true);
  expect(t.metrics.gossip_streams_refused).toBe(1);
});

test("before authorization streams are parked; at bind only the bound connection's newest stream is delivered", () => {
  const t = setup();
  const real = stream("real"); const spam1 = stream("spam1"); const spam2 = stream("spam2");
  t.gate.onStream({ stream: spam1, connection: conn("cM", "R") });
  t.gate.onStream({ stream: real, connection: conn("cR", "R") });
  t.gate.onStream({ stream: spam2, connection: conn("cM", "R") });   // replaces spam1 on cM only
  expect(spam1.aborted).toBe(true);
  expect(real.aborted).toBe(false);                                  // spam never displaces the real stream
  expect(t.delivered).toEqual([]);
  t.authorized.add("R"); t.bound.set("R", "cR");
  t.gate.onBound("R", "cR");
  expect(t.delivered).toEqual([["real", "cR"]]);
  expect(spam2.aborted).toBe(true);
  expect(t.gate.size()).toBe(0);
});

test("other peers' parked streams are untouched by a bind", () => {
  const t = setup();
  const other = stream("other");
  t.gate.onStream({ stream: other, connection: conn("cX", "X") });
  t.gate.onBound("R", "cR");
  expect(other.aborted).toBe(false);
  expect(t.gate.size()).toBe(1);
});

test("parked streams are dropped on connection close, on timeout and above the cap", async () => {
  const t = setup({ parkMs: 30, maxParked: 2 });
  const a = stream("a"); const b = stream("b"); const c = stream("c");
  t.gate.onStream({ stream: a, connection: conn("c1", "P1") });
  t.gate.onStream({ stream: b, connection: conn("c2", "P2") });
  t.gate.onStream({ stream: c, connection: conn("c3", "P3") });
  expect(c.aborted).toBe(true);                                       // over the cap
  t.gate.onConnectionClose("c1");
  expect(a.aborted).toBe(true);
  await new Promise((r) => setTimeout(r, 60));
  expect(b.aborted).toBe(true);                                       // timed out
  expect(t.gate.size()).toBe(0);
});

test("a parked stream whose connection closed before the bind is not delivered", () => {
  const t = setup();
  const s = stream("s");
  const c = conn("cR", "R");
  t.gate.onStream({ stream: s, connection: c });
  c.status = "closed";
  t.gate.onBound("R", "cR");
  expect(t.delivered).toEqual([]);
  expect(s.aborted).toBe(true);
});

test("one address or one peer id cannot fill the parking slots", () => {
  const t = setup();
  const fromOneHost = [];
  for (let i = 0; i < 12; i++) { const s = stream("h" + i); fromOneHost.push(s); t.gate.onStream({ stream: s, connection: conn("ch" + i, "P" + i, "open", "6.6.6.6") }); }
  expect(fromOneHost.filter((s) => !s.aborted).length).toBe(8);
  const samePeer = [stream("p1"), stream("p2"), stream("p3")];
  samePeer.forEach((s, i) => t.gate.onStream({ stream: s, connection: conn("cp" + i, "Q", "open", "7.7.7." + i) }));
  expect(samePeer.filter((s) => !s.aborted).length).toBe(2);
  const honest = stream("honest");
  t.gate.onStream({ stream: honest, connection: conn("cH", "H", "open", "9.9.9.9") });
  expect(honest.aborted).toBe(false);
});
