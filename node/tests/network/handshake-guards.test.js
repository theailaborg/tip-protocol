/**
 * @file tests/network/handshake-guards.test.js
 * @description The rules around the older v1 handshake and connection-bound
 * trust: v1 only on the claimed node's own peer id, never once v2 is required,
 * never from a node that already proved itself with v2; a second connection
 * for an authorized peer is refused while the trusted one answers.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");
const PC = require(path.join(SHARED, "protocol-constants"));
const { getGenesisPayload } = require(path.join(SRC, "genesis"));
try { PC.init(getGenesisPayload().protocol_constants); } catch (_e) { /* already */ }

const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const { loadTypes, encode, hexToBytes } = require(path.join(SRC, "network", "proto"));
const { deriveP2pPeerId } = require(path.join(SRC, "network", "peer-key"));
const { handleIncoming, createPayload } = require(path.join(SRC, "network", "handshake"));
const { createConnectionTrust } = require(path.join(SRC, "network", "connection-trust"));
const { createStreamPair } = require(path.join(__dirname, "..", "helpers", "stream-pair"));

const CHAIN = "tip-test-chain";
const GENESIS = "a".repeat(64);
let A; let B;

beforeAll(async () => {
  await initCrypto(); await loadTypes();
  const mk = async (name) => { const kp = generateMLDSAKeypair(); const id = `tip://node/${name}`; return { id, peer: await deriveP2pPeerId(id), ...kp }; };
  A = await mk("guard-a"); B = await mk("guard-b");
});

function responderCtx(extra = {}) {
  const closed = [];
  return {
    closed,
    ctx: {
      nodeId: B.id, nodePrivateKey: B.privateKey, chainId: CHAIN, genesisHash: GENESIS,
      getNodeKey: (id) => ({ [A.id]: A.publicKey, [B.id]: B.publicKey }[id] || null),
      getLatestRound: () => 5, getMerkleRoot: () => "", authorizedPeers: new Map(),
      peerIdFromString: (s) => s, node: { peerId: { toString: () => B.peer }, getConnections: () => [], peerStore: { get: async () => ({ addresses: [] }) } },
      ...extra,
    },
  };
}

async function v1From(remotePeerId, ctx) {
  const { client, server } = createStreamPair();
  const conn = { id: "c1", remotePeer: { toString: () => remotePeerId }, close: async () => { ctx.__closed = true; }, abort: () => { ctx.__closed = true; } };
  const hs = createPayload(A.id, A.privateKey, CHAIN, GENESIS, () => 5);
  const msg = encode("Handshake", { nodeId: hs.nodeId, publicKey: Buffer.alloc(0), latestRound: hs.round, merkleRoot: Buffer.alloc(0), protocolVersion: "x", chainId: hs.chainId, signature: hexToBytes(hs.signature), genesisHash: hexToBytes(hs.genesisHash) });
  const p = handleIncoming({ stream: server, connection: conn }, ctx);
  await client.sink([msg]);
  await p;
  return ctx.authorizedPeers.get(remotePeerId) || null;
}

describe("v1 handshake guards", () => {
  test("a valid v1 handshake on the node's own peer id is accepted (older release peers)", async () => {
    const { ctx } = responderCtx();
    expect(await v1From(A.peer, ctx)).toBe(A.id);
  });

  test("v1 replayed on a different peer id is refused", async () => {
    const { ctx } = responderCtx();
    expect(await v1From("12D3KooWNotThatNodesPeerId", ctx)).toBe(null);
    expect(ctx.__closed).toBe(true);
  });

  test("v1 is refused once v2 is required", async () => {
    const { ctx } = responderCtx({ requireV2: true });
    expect(await v1From(A.peer, ctx)).toBe(null);
  });

  test("v1 is refused from a node that already completed v2 with us (downgrade guard)", async () => {
    const { ctx } = responderCtx({ v2SeenNodes: new Set([A.id]) });
    expect(await v1From(A.peer, ctx)).toBe(null);
  });
});

describe("connection-bound trust", () => {
  function fakeNode(conns) { return { getConnections: () => conns }; }
  const peerX = { toString: () => "peerX" };

  test("a second connection is refused while the trusted one is open (no probe)", async () => {
    let probed = false;
    const trusted = { id: "t1", status: "open", remotePeer: peerX, newStream: async () => { probed = true; }, close: async () => { } };
    const metrics = {};
    const ct = createConnectionTrust({ getNode: () => fakeNode([trusted]), authorizedPeers: new Map([["peerX", "x"]]), metrics });
    ct.bind("peerX", trusted);
    expect(ct.gater.denyInboundEncryptedConnection(peerX)).toBe(true);
    expect(ct.gater.denyInboundUpgradedConnection(peerX)).toBe(true);
    expect(metrics.duplicate_connections_denied).toBe(2);
    expect(probed).toBe(false);
  });

  test("the gater never closes the trusted connection (a stall cannot be turned into an outage)", async () => {
    let closed = false;
    const trusted = { id: "t1", status: "open", remotePeer: peerX, close: async () => { closed = true; } };
    const ct = createConnectionTrust({ getNode: () => fakeNode([trusted]), authorizedPeers: new Map([["peerX", "x"]]) });
    ct.bind("peerX", trusted);
    for (let i = 0; i < 5; i++) ct.gater.denyInboundEncryptedConnection(peerX);
    expect(closed).toBe(false);
  });

  test("once the trusted connection is no longer open, a newcomer may connect and must handshake", async () => {
    const trusted = { id: "t1", status: "closed", remotePeer: peerX, close: async () => { } };
    const ct = createConnectionTrust({ getNode: () => fakeNode([trusted]), authorizedPeers: new Map([["peerX", "x"]]) });
    ct.bind("peerX", trusted);
    expect(ct.gater.denyInboundEncryptedConnection(peerX)).toBe(false);
  });

  test("a stray connection of an authorized peer is flagged; trust never moves off an open bound connection", async () => {
    const closed = [];
    const mk = (id) => ({ id, status: "open", remotePeer: peerX, close: async () => { closed.push(id); } });
    const bound = mk("b1"); const stray = mk("s1"); const late = mk("l1");
    const conns = [bound];
    const ct = createConnectionTrust({ getNode: () => fakeNode(conns), authorizedPeers: new Map([["peerX", "x"]]) });
    ct.bind("peerX", bound);
    conns.push(stray);
    expect(ct.isStrayConnection(stray)).toBe(true);
    expect(ct.isStrayConnection(bound)).toBe(false);
    expect(ct.bind("peerX", late)).toBe(-1);          // a second handshake elsewhere does not take trust
    await new Promise((r) => setTimeout(r, 0));
    expect(closed).toContain("l1");
    expect(ct.isBound("peerX", "b1")).toBe(true);
  });

  test("an unauthorized peer id is never refused by this rule", async () => {
    const ct = createConnectionTrust({ getNode: () => fakeNode([]), authorizedPeers: new Map() });
    expect(ct.gater.denyInboundEncryptedConnection(peerX)).toBe(false);
  });

  test("binding closes the other connections; closing the bound one is reported", async () => {
    const closed = [];
    const mk = (id) => ({ id, status: "open", remotePeer: peerX, close: async () => { closed.push(id); } });
    const c1 = mk("c1"); const c2 = mk("c2");
    const ct = createConnectionTrust({ getNode: () => fakeNode([c1, c2]), authorizedPeers: new Map() });
    ct.bind("peerX", c2);
    await new Promise((r) => setTimeout(r, 0));
    expect(closed).toEqual(["c1"]);
    expect(ct.isBound("peerX", "c2")).toBe(true);
    expect(ct.onConnectionClose(c1)).toBe(false);
    expect(ct.onConnectionClose(c2)).toBe(true);
    expect(ct.isBound("peerX", "c2")).toBe(false);
  });
});

describe("v2 response lanes", () => {
  const { _admitV2 } = require(require("path").resolve(__dirname, "../../src/network/handshake"));
  const conn = (host) => ({ remoteAddr: { toOptions: () => ({ host }) } });
  const ctxFor = () => ({
    maxConcurrentV2Responses: 8,
    isKnownNodePeer: (pid) => pid === "known-peer",
    acceptHelloBinding: async (b, nodeId, pid) => !!b && b.ok === true && b.peerId === pid,
  });

  test("unknown peers fill only the open lane; a registered node still gets a slot", async () => {
    const ctx = ctxFor();
    const held = [];
    for (let i = 0; i < 8; i++) held.push(await _admitV2(ctx, { remotePeerId: "anon" + i, nodeId: "tip://node/x", binding: null, connection: conn("10.0.0." + i) }));
    expect(held.every(Boolean)).toBe(true);
    expect(await _admitV2(ctx, { remotePeerId: "anon9", nodeId: "tip://node/x", binding: null, connection: conn("10.0.1.1") })).toBe(null);
    expect(await _admitV2(ctx, { remotePeerId: "known-peer", nodeId: "tip://node/k", binding: null, connection: conn("10.0.0.1") })).toBeTruthy();
    expect(await _admitV2(ctx, { remotePeerId: "newkey", nodeId: "tip://node/n", binding: { ok: true, peerId: "newkey" }, connection: conn("10.0.0.2") })).toBeTruthy();
    expect(await _admitV2(ctx, { remotePeerId: "forged", nodeId: "tip://node/n", binding: { ok: false, peerId: "forged" }, connection: conn("10.0.2.2") })).toBe(null);
    held.forEach((r) => r());
    expect(ctx.v2Active).toBe(0);
  });

  test("one address holds at most two open slots, one peer id holds one", async () => {
    const ctx = ctxFor();
    const a = await _admitV2(ctx, { remotePeerId: "p1", nodeId: "n", binding: null, connection: conn("6.6.6.6") });
    const b = await _admitV2(ctx, { remotePeerId: "p2", nodeId: "n", binding: null, connection: conn("6.6.6.6") });
    expect(a && b).toBeTruthy();
    expect(await _admitV2(ctx, { remotePeerId: "p3", nodeId: "n", binding: null, connection: conn("6.6.6.6") })).toBe(null);
    expect(await _admitV2(ctx, { remotePeerId: "p1", nodeId: "n", binding: null, connection: conn("7.7.7.7") })).toBe(null);
    a(); a();                                   // releasing twice is harmless
    expect(ctx.v2ActiveByIp.get("6.6.6.6")).toBe(1);
  });
});
