/**
 * @file tests/network/handshake-v2.test.js
 * @description Handshake v2 (challenge-response) over an in-memory stream pair:
 * the honest exchange, and every way an attacker might try to get authorized
 * without the node's key in the live exchange.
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

const { initCrypto, generateMLDSAKeypair, mldsaSign } = require(path.join(SHARED, "crypto"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));
const { deriveP2pPeerId } = require(path.join(SRC, "network", "peer-key"));
const { respondV2, initiateV2, transcript } = require(path.join(SRC, "network", "handshake-v2"));
const { initiate, handleIncomingV2 } = require(path.join(SRC, "network", "handshake"));
const { nowMs } = require(path.join(SHARED, "time"));
const { createStreamPair } = require(path.join(__dirname, "..", "helpers", "stream-pair"));

const CHAIN = "tip-test-chain";
const GENESIS = "a".repeat(64);
let A; let B; let X;   // honest nodes A, B; attacker X (registered key unknown to it)

function ctxFor(node, extra = {}) {
  return {
    nodeId: node.id, nodePrivateKey: node.privateKey, chainId: CHAIN, genesisHash: GENESIS,
    getNodeKey: (id) => ({ [A.id]: A.publicKey, [B.id]: B.publicKey }[id] || null),
    getLatestRound: () => 100, getMerkleRoot: () => "", handshakeTimeoutMs: 2000,
    node: { peerId: { toString: () => node.peer } }, buildKnownPeers: async () => [],
    ...extra,
  };
}
const pid = (s) => ({ toString: () => s });
function tap(stream, record) {
  return { source: stream.source, close() { }, sink: async (src) => stream.sink((async function* () { for await (const c of src) { record.push(Buffer.from(c)); yield c; } })()) };
}

beforeAll(async () => {
  await initCrypto(); await loadTypes();
  const mk = async (name) => { const kp = generateMLDSAKeypair(); const id = `tip://node/${name}`; return { id, peer: await deriveP2pPeerId(id), ...kp }; };
  A = await mk("hs2-a"); B = await mk("hs2-b"); X = await mk("hs2-x");
});

test("honest exchange: both sides authenticate each other", async () => {
  const { client, server } = createStreamPair();
  const [resp, init] = await Promise.all([
    respondV2({ stream: server, connection: { remotePeer: pid(A.peer) } }, ctxFor(B)),
    initiateV2(client, B.peer, ctxFor(A)),
  ]);
  expect(resp).toEqual({ ok: true, nodeId: A.id });
  expect(init.ok).toBe(true);
  expect(init.nodeId).toBe(B.id);
});

test("responder refuses a node claiming a connection whose peer id it did not sign (impostor on its own key)", async () => {
  const { client, server } = createStreamPair();
  const [resp, init] = await Promise.all([
    respondV2({ stream: server, connection: { remotePeer: pid(X.peer) } }, ctxFor(B)),   // connection is X's
    initiateV2(client, B.peer, ctxFor(A)),                                                // claims A
  ]);
  // Each side signs its own view of the peer ids, so the mismatch is caught by
  // whichever side verifies first; neither side authorizes.
  expect(resp.ok).toBe(false);
  expect(init.ok).toBe(false);
  expect(init.error).toMatch(/Invalid signature/);
});

test("initiator refuses a responder whose signed peer id is not the connection's", async () => {
  const { client, server } = createStreamPair();
  const [, init] = await Promise.all([
    respondV2({ stream: server, connection: { remotePeer: pid(A.peer) } }, ctxFor(B)),
    initiateV2(client, X.peer, ctxFor(A)),   // A thinks it dialed X's peer id, B answers
  ]);
  expect(init.ok).toBe(false);
  expect(init.error).toMatch(/Invalid signature/);
});

test("a different genesis is refused at Hello", async () => {
  const { client, server } = createStreamPair();
  const [resp] = await Promise.all([
    respondV2({ stream: server, connection: { remotePeer: pid(A.peer) } }, ctxFor(B)),
    initiateV2(client, B.peer, ctxFor(A, { genesisHash: "b".repeat(64) })),
  ]);
  expect(resp.ok).toBe(false);
  expect(resp.error).toMatch(/Genesis hash mismatch/);
});

test("an unregistered node is refused", async () => {
  const { client, server } = createStreamPair();
  const [resp] = await Promise.all([
    respondV2({ stream: server, connection: { remotePeer: pid(X.peer) } }, ctxFor(B)),
    initiateV2(client, B.peer, ctxFor(X)),
  ]);
  expect(resp.ok).toBe(false);
  expect(resp.error).toMatch(/not in registry/);
});

test("replay: a recorded honest Hello + Proof does not authenticate in a new exchange", async () => {
  // 1. record what A sends in an honest exchange with B
  const recorded = [];
  { const { client, server } = createStreamPair();
    await Promise.all([
      respondV2({ stream: server, connection: { remotePeer: pid(A.peer) } }, ctxFor(B)),
      initiateV2(tap(client, recorded), B.peer, ctxFor(A)),
    ]); }
  expect(recorded.length).toBeGreaterThanOrEqual(2);
  // 2. an attacker on A's own peer id (keys are derivable) replays those bytes to B
  const { client, server } = createStreamPair();
  const respP = respondV2({ stream: server, connection: { remotePeer: pid(A.peer) } }, ctxFor(B));
  const sinkP = client.sink((async function* () { for (const c of recorded) { yield c; await new Promise((r) => setTimeout(r, 20)); } })());
  const resp = await respP; await sinkP.catch(() => { });
  expect(resp.ok).toBe(false);
  expect(resp.error).toMatch(/Invalid signature/);
});

test("role binding: a responder signature never verifies as an initiator proof", () => {
  const { mldsaVerify } = require(path.join(SHARED, "crypto"));
  const f = { chainId: CHAIN, genesisHash: GENESIS, initNodeId: A.id, initPeerId: A.peer, respNodeId: A.id, respPeerId: A.peer, nonceI: "11".repeat(32), nonceR: "22".repeat(32) };
  expect(transcript("responder", f)).not.toBe(transcript("initiator", f));
  const sigAsResponder = mldsaSign(transcript("responder", f), A.privateKey);
  expect(mldsaVerify(transcript("initiator", f), sigAsResponder, A.publicKey)).toBe(false);
});

test("a node never completes a handshake with itself", async () => {
  const { client, server } = createStreamPair();
  const [resp] = await Promise.all([
    respondV2({ stream: server, connection: { remotePeer: pid(A.peer) } }, ctxFor(A)),
    initiateV2(client, A.peer, ctxFor(A)),
  ]);
  expect(resp.ok).toBe(false);
  expect(resp.error).toMatch(/does not handshake itself/);
});

describe("a stream whose connection is gone never finishes", () => {
  const never = () => new Promise(() => { });
  const dead = () => ({ source: (async function* () { })(), sink: never, close: never });

  test("neither side of the exchange waits on it for ever", async () => {
    const t0 = nowMs();
    const [resp, init] = await Promise.all([
      respondV2({ stream: dead(), connection: { remotePeer: pid(A.peer) } }, ctxFor(B)),
      initiateV2(dead(), B.peer, ctxFor(A)),
    ]);
    expect([resp.ok, init.ok]).toEqual([false, false]);
    expect(nowMs() - t0).toBeLessThan(10000);
  }, 20000);

  test("the next handshake with that peer is a new attempt, and its response slot is free again", async () => {
    let dials = 0; let released = 0;
    const conn = { id: "c", close: async () => { }, newStream: async () => { dials++; return dead(); } };
    const ctx = { ...ctxFor(A), authorizedPeers: new Map(), peerIdFromString: pid, node: { peerId: pid(A.peer), dial: async () => conn } };
    await initiate(B.peer, ctx);
    await initiate(B.peer, ctx);
    expect(dials).toBe(2);
    const hello = createStreamPair();
    const silent = { source: hello.server.source, sink: never, close: never };
    const answer = respondV2({ stream: silent, connection: { remotePeer: pid(A.peer) } }, ctxFor(B, { admitV2: async () => () => { released++; } }));
    initiateV2(hello.client, B.peer, ctxFor(A)).catch(() => { });
    expect((await answer).ok).toBe(false);
    expect(released).toBe(1);
  }, 40000);

  test.each([["open", true], ["closing", false], ["closed", false]])("a handshake that ends on a connection that is %s authorizes: %s", async (status, trusted) => {
    const { client, server } = createStreamPair();
    const a = { ...ctxFor(A), authorizedPeers: new Map(), peerIdFromString: pid };
    const b = { ...ctxFor(B), authorizedPeers: new Map(), peerIdFromString: pid };
    const quiet = { close: async () => { }, abort: () => { } };
    a.node = { peerId: pid(A.peer), dial: async () => ({ id: "a", status, newStream: async () => client, ...quiet }), getConnections: () => [] };
    b.node = { peerId: pid(B.peer), getConnections: () => [], getPeers: () => [] };
    const incoming = { stream: server, connection: { id: "b", status, remotePeer: pid(A.peer), ...quiet } };
    await Promise.all([handleIncomingV2(incoming, b), initiate(B.peer, a)]);
    expect([a.authorizedPeers.has(B.peer), b.authorizedPeers.has(A.peer)]).toEqual([trusted, trusted]);
  }, 20000);
});
