/**
 * @file @tip-protocol/node/src/network/handshake-v2.js
 * @description TIP handshake v2: challenge-response node authentication.
 *
 * One stream, four length-prefixed frames:
 *   1. Hello      initiator -> responder  node id, chain, genesis, round, nonce_i
 *   2. Challenge  responder -> initiator  node id, round, nonce_r, sig_r
 *   3. Proof      initiator -> responder  sig_i
 *   4. Done       responder -> initiator  ok + discovery hints, or an error
 *
 * Each signature (ML-DSA-65, registry key) covers both node ids, both libp2p
 * peer ids as each side sees the connection, both nonces and the signer's
 * role. Each node fills in its OWN peer id, so a valid signature proves the
 * registered node controls the connection's peer id. With secret network keys
 * (p2p-key-store.js) nobody else can present that peer id.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const crypto = require("crypto");
const { mldsaSign, mldsaVerify } = require("../../../shared/crypto");
const { PROTOCOL } = require("../../../shared/constants");
const { encode, decode, bytesToHex, hexToBytes } = require("./proto");
const { deriveP2pPeerId } = require("./peer-key");

const HANDSHAKE_V2_PROTOCOL = "/tip/handshake/2.0.0";
const NONCE_BYTES = 32;
const MAX_FRAME_BYTES = 64 * 1024;   // pre-authentication: keep it small
const PREFIX_BYTES = 4;
const PRE_HELLO_TIMEOUT_MS = 2000;
const PROOF_TIMEOUT_MS = 3000;
const STREAM_END_TIMEOUT_MS = 3000;

/**
 * Wait for a stream to finish, but not for ever: once its connection is gone
 * that promise may never settle, and an attempt that never ends blocks every
 * later handshake with the same peer.
 */
function settled(promise, ms = STREAM_END_TIMEOUT_MS) {
  let timer;
  const limit = new Promise((resolve) => { timer = setTimeout(resolve, ms); });
  return Promise.race([promise, limit]).finally(() => clearTimeout(timer));
}

const _derivedCache = new Map();
async function peerIdForNode(nodeId) {
  let p = _derivedCache.get(nodeId);
  if (!p) { p = await deriveP2pPeerId(nodeId); _derivedCache.set(nodeId, p); }
  return p;
}

/** True when `remotePeerId` is the libp2p peer id derived from `nodeId`. */
async function peerMatchesNode(remotePeerId, nodeId) {
  if (!nodeId || !remotePeerId) return false;
  try { return (await peerIdForNode(nodeId)) === remotePeerId; } catch { return false; }
}

// JSON array encoding: every field is delimited unambiguously, whatever
// characters a node id or chain id contains.
function transcript(role, f) {
  return "tip-handshake-v2\n" + JSON.stringify([
    role, f.chainId, f.genesisHash,
    f.initNodeId, f.initPeerId, f.respNodeId, f.respPeerId,
    f.nonceI, f.nonceR,
  ]);
}

function frame(buf) {
  const out = Buffer.alloc(PREFIX_BYTES + buf.length);
  out.writeUInt32BE(buf.length, 0);
  Buffer.from(buf).copy(out, PREFIX_BYTES);
  return out;
}

/** Pull-based frame reader over a libp2p stream source, with a per-read timeout. */
function frameReader(source) {
  const it = source[Symbol.asyncIterator]();
  let buf = Buffer.alloc(0);
  return async function next(timeoutMs) {
    let timer;
    const timeout = new Promise((_, rej) => { timer = setTimeout(() => rej(new Error("handshake v2: timed out")), timeoutMs); });
    try {
      for (;;) {
        if (buf.length >= PREFIX_BYTES) {
          const len = buf.readUInt32BE(0);
          if (len > MAX_FRAME_BYTES) throw new Error("handshake v2: frame too large");
          if (buf.length >= PREFIX_BYTES + len) {
            const body = buf.subarray(PREFIX_BYTES, PREFIX_BYTES + len);
            buf = buf.subarray(PREFIX_BYTES + len);
            return Buffer.from(body);
          }
        }
        const r = await Promise.race([it.next(), timeout]);
        if (r.done) throw new Error("handshake v2: stream ended");
        const c = r.value.subarray ? r.value.subarray() : r.value;
        buf = buf.length === 0 ? Buffer.from(c) : Buffer.concat([buf, c]);
      }
    } finally { clearTimeout(timer); }
  };
}

let _pushable = null;
async function makeWriter(stream) {
  if (!_pushable) _pushable = (await import("it-pushable")).pushable;
  const out = _pushable();
  const sinkDone = stream.sink(out).catch(() => { });
  return {
    send(msgType, payload) { out.push(frame(encode(msgType, payload))); },
    async end() { out.end(); await settled(sinkDone); },
  };
}

function checkChain(chainId, genesisHash, ctx) {
  if (chainId !== ctx.chainId) return `Chain ID mismatch: ${chainId} !== ${ctx.chainId}`;
  if (!genesisHash || genesisHash !== ctx.genesisHash) return `Genesis hash mismatch: peer=${(genesisHash || "").slice(0, 16)} ours=${(ctx.genesisHash || "").slice(0, 16)}`;
  return null;
}

/**
 * Responder side. Resolves { ok: true, nodeId } after a verified Proof, or
 * { ok: false, error }. The caller authorizes and hangs up.
 */
async function respondV2({ stream, connection }, ctx) {
  let remotePeerId; let myPeerId; let read; let w;
  try {
    remotePeerId = connection.remotePeer.toString();
    myPeerId = ctx.node.peerId.toString();
    read = frameReader(stream.source);
    w = await makeWriter(stream);
  } catch (err) { return { ok: false, error: err.message || String(err) }; }
  let stage = "hello";   // which frame the initiator expects next
  let release = null;    // frees the response slot taken by admitV2
  const fail = async (error) => {
    try {
      if (stage === "hello") w.send("HandshakeV2Challenge", { nodeId: ctx.nodeId || "", latestRound: 0, genesisHash: Buffer.alloc(0), nonce: Buffer.alloc(0), signature: Buffer.alloc(0), error });
      else w.send("HandshakeV2Done", { ok: false, error });
      await w.end();
    } catch { /* best effort */ }
    return { ok: false, error };
  };
  try {
    // A real initiator sends Hello at once; a silent stream is dropped fast.
    const hello = decode("HandshakeV2Hello", await read(Math.min(ctx.handshakeTimeoutMs || 2000, PRE_HELLO_TIMEOUT_MS)));
    const initNodeId = hello.nodeId || "";
    const nonceI = bytesToHex(hello.nonce) || "";
    const chainErr = checkChain(hello.chainId || "", bytesToHex(hello.genesisHash) || "", ctx);
    if (chainErr) return fail(chainErr);
    if (nonceI.length !== NONCE_BYTES * 2) return fail("bad nonce");
    if (initNodeId === ctx.nodeId) return fail("a node does not handshake itself");
    const initKey = ctx.getNodeKey(initNodeId);
    if (!initKey) return fail(`Node ${initNodeId} not in registry`);
    // Take a response slot only now, from what the Hello proves (handshake.js).
    if (typeof ctx.admitV2 === "function") {
      release = await ctx.admitV2({ remotePeerId, nodeId: initNodeId, binding: hello.binding || null, connection });
      if (!release) return fail("busy");
    }

    const nonceR = crypto.randomBytes(NONCE_BYTES).toString("hex");
    const fields = { chainId: ctx.chainId, genesisHash: ctx.genesisHash, initNodeId, initPeerId: remotePeerId, respNodeId: ctx.nodeId, respPeerId: myPeerId, nonceI, nonceR };
    const round = Number(ctx.getLatestRound() || 0);
    stage = "proof";
    w.send("HandshakeV2Challenge", {
      nodeId: ctx.nodeId, latestRound: round, genesisHash: hexToBytes(ctx.genesisHash),
      nonce: hexToBytes(nonceR), signature: hexToBytes(mldsaSign(transcript("responder", fields), ctx.nodePrivateKey)),
    });

    // The initiator answers within one round trip; a slot is not held longer.
    const proof = decode("HandshakeV2Proof", await read(Math.min(ctx.handshakeTimeoutMs || PROOF_TIMEOUT_MS, PROOF_TIMEOUT_MS)));
    if (!mldsaVerify(transcript("initiator", fields), bytesToHex(proof.signature) || "", initKey)) {
      return fail(`Invalid signature from ${initNodeId}`);
    }

    const knownPeers = ctx.buildKnownPeers ? await ctx.buildKnownPeers(remotePeerId) : [];
    w.send("HandshakeV2Done", {
      ok: true, latestRound: round, merkleRoot: hexToBytes(ctx.getMerkleRoot() || ""),
      syncNeeded: Math.abs(Number(hello.latestRound || 0) - round) > 2,
      knownPeers: knownPeers.map((kp) => ({ nodeId: kp.node_id, multiaddrs: kp.multiaddrs })),
    });
    await w.end();
    return { ok: true, nodeId: initNodeId };
  } catch (err) {
    // Internal detail stays in our log; the unauthenticated peer gets a
    // generic refusal in the frame it is waiting for.
    const r = await fail("handshake refused");
    return { ...r, error: err.message || String(err) };
  } finally {
    if (release) release();
  }
}

/**
 * Initiator side over an already-open v2 stream. Resolves
 * { ok: true, nodeId, knownPeers } or { ok: false, error }.
 */
async function initiateV2(stream, remotePeerId, ctx) {
  let w = null;
  try {
    const myPeerId = ctx.node.peerId.toString();
    const read = frameReader(stream.source);
    w = await makeWriter(stream);
    const nonceI = crypto.randomBytes(NONCE_BYTES).toString("hex");
    w.send("HandshakeV2Hello", {
      nodeId: ctx.nodeId, chainId: ctx.chainId, genesisHash: hexToBytes(ctx.genesisHash),
      latestRound: Number(ctx.getLatestRound() || 0), nonce: hexToBytes(nonceI), protocolVersion: PROTOCOL.version,
      binding: _ownBinding(ctx),
    });
    const ch = decode("HandshakeV2Challenge", await read(ctx.handshakeTimeoutMs));
    if (ch.error) { await w.end(); return { ok: false, error: `Rejected: ${ch.error}`, rejected: true, busy: ch.error === "busy" }; }
    const respNodeId = ch.nodeId || "";
    const nonceR = bytesToHex(ch.nonce) || "";
    const chainErr = checkChain(ctx.chainId, bytesToHex(ch.genesisHash) || "", ctx);
    if (chainErr) { await w.end(); return { ok: false, error: chainErr }; }
    if (nonceR.length !== NONCE_BYTES * 2) { await w.end(); return { ok: false, error: "bad nonce" }; }
    if (respNodeId === ctx.nodeId) { await w.end(); return { ok: false, error: "a node does not handshake itself" }; }
    const respKey = ctx.getNodeKey(respNodeId);
    if (!respKey) { await w.end(); return { ok: false, error: `Node ${respNodeId} not in registry` }; }
    const fields = { chainId: ctx.chainId, genesisHash: ctx.genesisHash, initNodeId: ctx.nodeId, initPeerId: myPeerId, respNodeId, respPeerId: remotePeerId, nonceI, nonceR };
    if (!mldsaVerify(transcript("responder", fields), bytesToHex(ch.signature) || "", respKey)) {
      await w.end(); return { ok: false, error: `Invalid signature from ${respNodeId}` };
    }
    w.send("HandshakeV2Proof", { signature: hexToBytes(mldsaSign(transcript("initiator", fields), ctx.nodePrivateKey)) });
    const done = decode("HandshakeV2Done", await read(ctx.handshakeTimeoutMs));
    await w.end();
    if (!done.ok) return { ok: false, error: `Rejected: ${done.error || "no reason"}`, rejected: true };
    const knownPeers = (done.knownPeers || []).map((kp) => ({ node_id: kp.nodeId || "", multiaddrs: Array.isArray(kp.multiaddrs) ? kp.multiaddrs : [] }));
    return { ok: true, nodeId: respNodeId, knownPeers };
  } catch (err) {
    try { if (w) await w.end(); } catch { /* ignore */ }
    return { ok: false, error: err.message || String(err) };
  }
}

function _ownBinding(ctx) {
  try {
    const b = typeof ctx.ownBinding === "function" ? ctx.ownBinding() : null;
    if (!b) return undefined;
    return { nodeId: b.nodeId, peerId: b.peerId, issuedAt: b.issuedAt, signature: hexToBytes(b.signature) };
  } catch { return undefined; }
}

/** Tell an initiator we are at capacity, so it keeps the connection and retries. */
async function refuseBusy(stream) {
  try {
    const w = await makeWriter(stream);
    w.send("HandshakeV2Challenge", { nodeId: "", latestRound: 0, genesisHash: Buffer.alloc(0), nonce: Buffer.alloc(0), signature: Buffer.alloc(0), error: "busy" });
    await w.end();
  } catch { /* best effort */ }
}

module.exports = { HANDSHAKE_V2_PROTOCOL, respondV2, initiateV2, refuseBusy, settled, transcript, peerMatchesNode, NONCE_BYTES };
