/**
 * @file tests/network/gossip-trust.test.js
 * @description Gossip trust: who may deliver gossip, who may author it, and
 * the gossipsub score window for connections without a completed handshake.
 * End-to-end behaviour on real sockets: tests/sim/relay-libp2p-sim.js.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SRC = path.resolve(__dirname, "../../src");
const { createRegisteredAuthors, createGossipValidator, withStaleFilter } = require(path.join(SRC, "network", "gossip-trust"));

const pid = (s) => ({ toString: () => s });

function fakePubsub() {
  const entries = new Map();
  return {
    msgIdFn: (msg) => `${msg.from}:${msg.seq}`,   // synchronous, like StrictSign
    msgIdToStrFn: (id) => String(id),
    seenCache: { entries },
  };
}

describe("gossip validator", () => {
  const authorized = new Set(["neighbor"]);
  const registered = new Set(["author", "neighbor"]);
  const authors = { hasNow: (p) => registered.has(p), has: async (p) => registered.has(p) };
  function make(pubsub, ignored = []) {
    return createGossipValidator({
      isAuthorizedSource: (p) => authorized.has(p),
      authors, pubsub, onIgnored: (r) => ignored.push(r),
    });
  }

  test("accepts a registered author's message delivered by an authorized neighbor (the relay case)", async () => {
    const v = make(fakePubsub());
    expect(await v(pid("neighbor"), { from: pid("author"), seq: 1 })).toBe("accept");
  });

  test("ignores anything delivered by a connection without a completed handshake", async () => {
    const ignored = [];
    const v = make(fakePubsub(), ignored);
    expect(await v(pid("stranger"), { from: pid("author"), seq: 1 })).toBe("ignore");
    expect(ignored).toEqual(["unauthorized_source"]);
  });

  test("ignores a message whose author is not a registered node", async () => {
    const ignored = [];
    const v = make(fakePubsub(), ignored);
    expect(await v(pid("neighbor"), { from: pid("made-up"), seq: 1 })).toBe("ignore");
    expect(ignored).toEqual(["unregistered_author"]);
  });

  test("an ignored copy does not block the genuine copy that arrives later (cleared before any await)", async () => {
    const ps = fakePubsub();
    ps.seenCache.entries.set("author:7", 1); // gossipsub marks seen before validating
    const v = make(ps);
    const pending = v(pid("stranger"), { from: pid("author"), seq: 7 });
    expect(ps.seenCache.entries.has("author:7")).toBe(false);   // synchronously, not after the await
    await pending;
  });

  test("an accepted message keeps its seen mark (normal dedup)", async () => {
    const ps = fakePubsub();
    ps.seenCache.entries.set("author:8", 1);
    const v = make(ps);
    await v(pid("neighbor"), { from: pid("author"), seq: 8 });
    expect(ps.seenCache.entries.has("author:8")).toBe(true);
  });
});

describe("registered authors", () => {
  test("knows registered peer ids and refuses others", async () => {
    const ra = createRegisteredAuthors({ getRegisteredNodeIds: () => ["n1", "n2"], derivePeerId: async (id) => `peer-${id}`, refreshMs: 0 });
    await ra.start();
    expect(ra.hasNow("peer-n1")).toBe(true);
    expect(ra.hasNow("peer-n3")).toBe(false);
    ra.stop();
  });

  test("a node registered moments ago is accepted on its first message", async () => {
    const ids = ["n1"];
    const ra = createRegisteredAuthors({ getRegisteredNodeIds: () => ids, derivePeerId: async (id) => `peer-${id}`, refreshMs: 0, unknownRefreshDebounceMs: 0 });
    await ra.start();
    ids.push("n2");
    expect(ra.hasNow("peer-n2")).toBe(false);
    expect(await ra.has("peer-n2")).toBe(true);   // waited for one refresh
    ra.stop();
  });

  test("unknown authors cannot force more than one refresh per debounce window", async () => {
    let reads = 0;
    const ra = createRegisteredAuthors({ getRegisteredNodeIds: () => { reads++; return ["n1"]; }, derivePeerId: async (id) => `peer-${id}`, refreshMs: 0, unknownRefreshDebounceMs: 60000 });
    await ra.start();
    const before = reads;
    for (let i = 0; i < 50; i++) expect(await ra.has(`fake-${i}`)).toBe(false);
    expect(reads - before).toBe(0);
  });

  test("a registry read that throws keeps the last good set", async () => {
    let fail = false;
    const ra = createRegisteredAuthors({ getRegisteredNodeIds: () => { if (fail) throw new Error("db"); return ["n1"]; }, derivePeerId: async (id) => `peer-${id}`, refreshMs: 0 });
    await ra.start();
    fail = true;
    await ra.refresh();
    expect(ra.hasNow("peer-n1")).toBe(true);
  });

  test("without a registry source it allows every author (tools and tests)", async () => {
    const ra = createRegisteredAuthors({ derivePeerId: async (id) => id });
    await ra.start();
    expect(ra.hasNow("anything")).toBe(true);
  });
});

describe("stale filter", () => {
  const authorized = new Set(["neighbor"]);
  const authors = { hasNow: () => true, has: async () => true };
  const msg = { from: pid("author"), seq: 9, topic: "tip/mempool", data: new Uint8Array([1]) };
  function make(ps, check, stale = []) {
    const inner = createGossipValidator({ isAuthorizedSource: (p) => authorized.has(p), authors, pubsub: ps });
    return withStaleFilter(inner, { getStaleCheck: () => check, onStale: (t) => stale.push(t) });
  }

  test("an accepted message consensus calls stale is ignored, counted, and keeps its seen mark", async () => {
    const ps = fakePubsub();
    ps.seenCache.entries.set("author:9", 1);
    const stale = [];
    const asked = [];
    const v = make(ps, (topic, data) => { asked.push([topic, data]); return true; }, stale);
    expect(await v(pid("neighbor"), msg)).toBe("ignore");
    expect(asked).toEqual([["tip/mempool", msg.data]]);
    expect(stale).toEqual(["tip/mempool"]);
    expect(ps.seenCache.entries.has("author:9")).toBe(true);   // later copies stay duplicates
  });

  test("a fresh message is accepted", async () => {
    expect(await make(fakePubsub(), () => false)(pid("neighbor"), msg)).toBe("accept");
  });

  test("a message the trust check ignores is not asked about", async () => {
    const asked = [];
    const v = make(fakePubsub(), () => { asked.push(1); return true; });
    expect(await v(pid("stranger"), msg)).toBe("ignore");
    expect(asked).toEqual([]);
  });

  test("before consensus sets a check, and when the check throws, the message is accepted as before", async () => {
    expect(await make(fakePubsub(), null)(pid("neighbor"), msg)).toBe("accept");
    expect(await make(fakePubsub(), () => { throw new Error("cannot decode"); })(pid("neighbor"), msg)).toBe("accept");
  });
});

describe("gossipsub score window", () => {
  test("an unauthenticated connection scores between graylist and publish thresholds", async () => {
    const { UNAUTHORIZED_APP_SCORE } = require(path.join(SRC, "network", "node"));
    const { defaultPeerScoreParams, defaultPeerScoreThresholds } = await import("@chainsafe/libp2p-gossipsub/score");
    const score = UNAUTHORIZED_APP_SCORE * defaultPeerScoreParams.appSpecificWeight;
    expect(score).toBeLessThan(defaultPeerScoreThresholds.publishThreshold);
    expect(score).toBeGreaterThan(defaultPeerScoreThresholds.graylistThreshold);
  });
});
