/**
 * @file tests/consensus/cert-gate.test.js
 * @description One certificate check for gossip, catch-up sync and the
 * snapshot tail. A pulled certificate is stored only when it would be
 * accepted from gossip; a forged one is refused and never reaches the DAG.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const fs = require("fs");

const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const {
  createBatch, createBatchAck, createCertificate,
} = require(path.join(SRC, "consensus", "certificate"));
const { createCertGate } = require(path.join(SRC, "consensus", "cert-gate"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createSyncHandler } = require(path.join(SRC, "sync", "sync-handler"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));
const { createStreamPair } = require("../helpers/stream-pair");

const N = 6;
let nodes;     // [{ nodeId, publicKey, privateKey }]
let keyOf;     // nodeId -> publicKey

beforeAll(async () => {
  await initCrypto();
  await loadTypes();
  nodes = [];
  for (let i = 0; i < N; i++) {
    const kp = generateMLDSAKeypair();
    nodes.push({
      nodeId: `tip://node/gate${i}`,
      publicKey: kp.publicKey || kp.public_key,
      privateKey: kp.privateKey || kp.private_key,
    });
  }
  keyOf = Object.fromEntries(nodes.map(n => [n.nodeId, n.publicKey]));
});

const committee = () => nodes.map(n => n.nodeId).sort();

function makeCert(round, { authorIdx = 0, ackers = [0, 1, 2, 3], parents = [] } = {}) {
  const author = nodes[authorIdx];
  const batch = createBatch(round, author.nodeId, [], author.privateKey, parents);
  const t0 = 1_800_000_000_000 + round * 1000;
  const acks = ackers.map((i, k) => createBatchAck(batch.hash, nodes[i].nodeId, t0 + k, nodes[i].privateKey));
  return createCertificate(round, author.nodeId, batch, acks, parents, author.privateKey);
}

function gate(extra = {}) {
  return createCertGate({
    getCommittee: () => committee(),
    getNodeKey: (id) => keyOf[id] || null,
    ...extra,
  });
}

describe("cert gate", () => {
  test("accepts a genuine certificate with a full quorum of acks", async () => {
    const g = gate();
    const r = await g.verify(makeCert(5));
    expect(r.valid).toBe(true);
    expect(r.quorum).toBe(4);
    expect(g.stats().verified).toBe(1);
  });

  test("refuses a certificate with too few acks", async () => {
    const r = await gate().verify(makeCert(5, { ackers: [0, 1, 2] }));
    expect(r.valid).toBe(false);
    expect(r.error).toMatch(/Insufficient acks/);
  });

  test("refuses a certificate whose ack signature was forged", async () => {
    const cert = makeCert(5);
    cert.acknowledgments[2] = { ...cert.acknowledgments[2], signature: cert.acknowledgments[1].signature };
    const r = await gate().verify(cert);
    expect(r.valid).toBe(false);
  });

  test("refuses a certificate signed by an unknown author", async () => {
    const stranger = generateMLDSAKeypair();
    const sk = stranger.privateKey || stranger.private_key;
    const batch = createBatch(5, "tip://node/stranger", [], sk);
    const acks = [0, 1, 2, 3].map((i, k) => createBatchAck(batch.hash, nodes[i].nodeId, 1_800_000_000_000 + k, nodes[i].privateKey));
    const cert = createCertificate(5, "tip://node/stranger", batch, acks, [], sk);
    const r = await gate().verify(cert);
    expect(r.valid).toBe(false);
    expect(r.error).toMatch(/not in node registry/);
  });

  test("a batch checked on arrival is not checked again, the hash still is", async () => {
    const g = gate();
    const cert = makeCert(6);
    g.noteVerifiedBatch(cert.batch);
    expect((await g.verify(cert)).valid).toBe(true);
    expect(g.stats().batch_reuse).toBe(1);

    // Same batch hash, different (bad) signature: no reuse, full check, refused.
    const other = makeCert(6);
    other.batch = { ...other.batch, hash: cert.batch.hash, signature: "00".repeat(3309) };
    const r = await g.verify(other);
    expect(r.valid).toBe(false);
  });

  test("a reused batch with tampered transactions is refused by the hash check", async () => {
    const g = gate();
    const cert = makeCert(7);
    g.noteVerifiedBatch(cert.batch);
    cert.batch = { ...cert.batch, txs: [{ tx_id: "injected" }] };
    const r = await g.verify(cert);
    expect(r.valid).toBe(false);
  });

  test("uses the crypto pool when one is given, passing the batch flag", async () => {
    const calls = [];
    const pool = {
      verifyCert: async (cert, pubkeyMap, quorum, opts) => {
        calls.push({ quorum, opts, keys: Object.keys(pubkeyMap).length });
        return { valid: true };
      },
    };
    const g = gate({ cryptoPool: pool });
    const cert = makeCert(8);
    g.noteVerifiedBatch(cert.batch);
    expect((await g.verify(cert)).valid).toBe(true);
    expect(calls).toEqual([{ quorum: 4, opts: { batchVerified: true, parentsBound: false }, keys: 4 }]);
  });
});

describe("catch-up sync stores only certificates that pass the gate", () => {
  test("a forged certificate in a sync response is refused and not stored", async () => {
    const serverDag = initDAG({ dbPath: ":memory:" });
    const clientDag = initDAG({ dbPath: ":memory:" });
    const good = [makeCert(10), makeCert(11, { authorIdx: 1 })];
    const forged = makeCert(12, { authorIdx: 2 });
    // Swap in one ack from another certificate: well formed, wrong signature.
    forged.acknowledgments[0] = { ...good[0].acknowledgments[0], batch_hash: forged.batch.hash };
    for (const c of [...good, forged]) serverDag.saveCertificate(c);

    const serverSync = createSyncHandler({ dag: serverDag, network: { handle: () => { } } });
    const { client, server } = createStreamPair();
    const g = gate();
    const clientSync = createSyncHandler({
      dag: clientDag,
      network: { handle: () => { }, openStream: async () => client },
      verifyCert: (c) => g.verify(c),
    });
    const serverPromise = serverSync.handleIncomingSync(server, "peer");
    const result = await clientSync.syncFromPeer("peer", { fromRound: 10 });
    await serverPromise;

    expect(result.imported).toBe(2);
    expect(clientDag.getCertificate(good[0].hash)).toBeTruthy();
    expect(clientDag.getCertificate(good[1].hash)).toBeTruthy();
    expect(clientDag.getCertificate(forged.hash)).toBeFalsy();
    expect(clientSync.stats().certs_rejected).toBe(1);
  });
});

describe("the node wires the gate into every certificate store path", () => {
  const indexSrc = fs.readFileSync(path.join(SRC, "consensus", "index.js"), "utf8");

  test("sync handler and snapshot handler both receive verifyCert", () => {
    const sync = indexSrc.slice(indexSrc.indexOf("createSyncHandler({"));
    expect(sync.slice(0, sync.indexOf("});"))).toMatch(/verifyCert:\s*\(cert\)\s*=>\s*certGate\.verify\(cert\)/);
    const snap = indexSrc.slice(indexSrc.indexOf("createSnapshotHandler({"));
    expect(snap.slice(0, snap.indexOf("});"))).toMatch(/verifyCert:\s*\(cert\)\s*=>\s*certGate\.verify\(cert\)/);
  });

  test("narwhal receives the same gate", () => {
    const nw = indexSrc.slice(indexSrc.indexOf("createNarwhal({"));
    expect(nw.slice(0, nw.indexOf("});"))).toMatch(/certGate/);
  });

  test("no other source file stores a certificate outside the gated paths", () => {
    const allowed = new Set([
      "consensus/narwhal.js",          // after _certGate.verify, or own sealed cert
      "sync/sync-handler.js",          // after verifyCert
      "sync/snapshot-handler.js",      // after verifyCert (stream); buffered path is test-only
      "dag.js", "db/knex-adapter.js",  // the stores themselves
    ]);
    const offenders = [];
    const walk = (dir) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, e.name);
        if (e.isDirectory()) walk(p);
        else if (e.name.endsWith(".js")) {
          const rel = path.relative(SRC, p).split(path.sep).join("/");
          if (/\.saveCertificate\(/.test(fs.readFileSync(p, "utf8")) && !allowed.has(rel)) offenders.push(rel);
        }
      }
    };
    walk(SRC);
    expect(offenders).toEqual([]);
  });
});

