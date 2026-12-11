/**
 * @file tests/founding-peers.test.js
 * @description register-node.js writes every active founding node into
 * TIP_BOOTSTRAP_PEERS, so a new node never depends on a single peer to join.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const { collectFoundingPeers, addressOnly } = require(path.resolve(__dirname, "../../scripts/founding-peers"));

const addr = (ip, id) => `/ip4/${ip}/tcp/4001/p2p/${id}`;
const health = (a) => ({ ok: true, data: { status: "ok", p2p: { bootstrap_addr: a } } });
// What register-node writes: the address alone, without the /p2p/<peer id> part.
const out = (ip) => `/ip4/${ip}/tcp/4001`;

const NODES = [
  { node_id: "c", founding: true, status: "active", api_endpoint: "https://node3.example.org" },
  { node_id: "a", founding: true, status: "active", api_endpoint: "https://node.example.org/" },
  { node_id: "b", founding: true, status: "active", api_endpoint: "https://node2.example.org" },
  { node_id: "p", founding: false, status: "active", api_endpoint: "https://partner.example.org" },
  { node_id: "q", founding: false, status: "active", api_endpoint: null },
];

function fakeGet(routes) {
  const calls = [];
  const get = async (url) => {
    calls.push(url);
    const r = routes[url];
    if (r instanceof Error) throw r;
    if (r === undefined) throw new Error(`no route ${url}`);
    return r;
  };
  return { get, calls };
}

const TARGET = "https://node.example.org";
const ROUTES = {
  [`${TARGET}/v1/nodes`]: { ok: true, data: { nodes: NODES } },
  "https://node2.example.org/health": health(addr("2.2.2.2", "B")),
  "https://node3.example.org/health": health(addr("3.3.3.3", "C")),
  "https://partner.example.org/health": health(addr("9.9.9.9", "P")),
};

describe("collectFoundingPeers", () => {
  it("returns every active founding node, the target first, and never a partner node", async () => {
    const { get, calls } = fakeGet(ROUTES);
    const r = await collectFoundingPeers({ nodeUrl: TARGET, targetHealth: health(addr("1.1.1.1", "A")), get });
    expect(r.listed).toBe(true);
    expect(r.peers).toEqual([out("1.1.1.1"), out("2.2.2.2"), out("3.3.3.3")]);
    expect(r.founding).toHaveLength(3);
    expect(r.missing).toEqual([]);
    expect(calls).not.toContain(`${TARGET}/health`);
    expect(calls).not.toContain("https://partner.example.org/health");
  });

  it("reports a founding node that does not answer and keeps the others", async () => {
    const { get } = fakeGet({ ...ROUTES, "https://node3.example.org/health": new Error("timeout") });
    const r = await collectFoundingPeers({ nodeUrl: TARGET, targetHealth: health(addr("1.1.1.1", "A")), get });
    expect(r.peers).toEqual([out("1.1.1.1"), out("2.2.2.2")]);
    expect(r.missing).toEqual(["https://node3.example.org"]);
  });

  it("skips founding nodes that are not active", async () => {
    const nodes = NODES.map((n) => (n.node_id === "b" ? { ...n, status: "inactive" } : n));
    const { get } = fakeGet({ ...ROUTES, [`${TARGET}/v1/nodes`]: { data: { nodes } } });
    const r = await collectFoundingPeers({ nodeUrl: TARGET, targetHealth: health(addr("1.1.1.1", "A")), get });
    expect(r.peers).toEqual([out("1.1.1.1"), out("3.3.3.3")]);
    expect(r.founding).toHaveLength(2);
  });

  it("falls back to the target node alone when /v1/nodes cannot be read", async () => {
    const { get } = fakeGet({ [`${TARGET}/v1/nodes`]: new Error("ECONNRESET") });
    const r = await collectFoundingPeers({ nodeUrl: TARGET, targetHealth: health(addr("1.1.1.1", "A")), get });
    expect(r).toEqual({ peers: [out("1.1.1.1")], founding: [], missing: [], listed: false });
  });

  it("lists the target as missing when its own health carries no address", async () => {
    const { get } = fakeGet(ROUTES);
    const r = await collectFoundingPeers({ nodeUrl: TARGET, targetHealth: { data: { status: "ok", p2p: {} } }, get });
    expect(r.peers).toEqual([out("2.2.2.2"), out("3.3.3.3")]);
    expect(r.missing).toEqual([TARGET]);
  });

  it("does not repeat an address two founding nodes share", async () => {
    const { get } = fakeGet({ ...ROUTES, "https://node3.example.org/health": health(addr("2.2.2.2", "B")) });
    const r = await collectFoundingPeers({ nodeUrl: TARGET, targetHealth: health(addr("1.1.1.1", "A")), get });
    expect(r.peers).toEqual([out("1.1.1.1"), out("2.2.2.2")]);
  });

  it("writes addresses without the peer id, so an entry survives a node's key change", async () => {
    const { get } = fakeGet(ROUTES);
    const r = await collectFoundingPeers({ nodeUrl: TARGET, targetHealth: health(addr("1.1.1.1", "A")), get });
    for (const p of r.peers) expect(p).not.toMatch(/\/p2p\//);
    expect(r.peers.join(",")).toBe("/ip4/1.1.1.1/tcp/4001,/ip4/2.2.2.2/tcp/4001,/ip4/3.3.3.3/tcp/4001");
  });

  it("addressOnly drops only a trailing /p2p part and keeps other address forms", () => {
    expect(addressOnly("/ip4/1.2.3.4/tcp/4001/p2p/12D3KooWAbc")).toBe("/ip4/1.2.3.4/tcp/4001");
    expect(addressOnly("/dns4/node.example.org/tcp/4001/p2p/12D3KooWAbc")).toBe("/dns4/node.example.org/tcp/4001");
    expect(addressOnly("/ip4/1.2.3.4/tcp/4001")).toBe("/ip4/1.2.3.4/tcp/4001");
    expect(addressOnly("")).toBe("");
    expect(addressOnly(undefined)).toBe("");
  });
});

