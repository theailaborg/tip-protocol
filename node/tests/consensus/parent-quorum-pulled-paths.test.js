/**
 * @file tests/consensus/parent-quorum-pulled-paths.test.js
 * @description From the deterministic-commit activation, a certificate short of
 * a quorum of previous-round committee parents is refused on catch-up sync as
 * it is on gossip, so a pull can never put into a node's DAG what gossip
 * refused. Before the activation nothing changes.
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
const { createBatch, createBatchAck, createCertificate } = require(path.join(SRC, "consensus", "certificate"));
const { parentQuorumRefusal, hasParentQuorum } = require(path.join(SRC, "consensus", "parent-quorum"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createSyncHandler } = require(path.join(SRC, "sync", "sync-handler"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));
const { createStreamPair } = require("../helpers/stream-pair");

const N = 6; // quorum 4
const T0 = 1_800_000_000_000;
let nodes;

beforeAll(async () => {
  await initCrypto();
  await loadTypes();
  nodes = [];
  for (let i = 0; i < N; i++) {
    const kp = generateMLDSAKeypair();
    nodes.push({ nodeId: `tip://node/pq${i}`, privateKey: kp.privateKey || kp.private_key });
  }
});

const committee = () => nodes.map((n) => n.nodeId).sort();

function makeCert(round, authorIdx, parents = [], ackers = [0, 1, 2, 3]) {
  const author = nodes[authorIdx];
  const batch = createBatch(round, author.nodeId, [], author.privateKey, parents.map((p) => p.hash));
  const acks = ackers.map((i, k) => createBatchAck(batch.hash, nodes[i].nodeId, T0 + round * 1000 + k, nodes[i].privateKey));
  return createCertificate(round, author.nodeId, batch, acks, parents.map((p) => p.hash), author.privateKey);
}

// The activation is a DAG round (TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND): 0 here means
// "on from round 1", Number.MAX_SAFE_INTEGER "never".
const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
afterEach(() => { delete process.env[ENV]; });
function rule(dag, activation) {
  if (activation === Number.MAX_SAFE_INTEGER) delete process.env[ENV]; else process.env[ENV] = "1";
  return { getCertificate: (h) => dag.getCertificate(h), committeeAt: committee };
}

describe("parentQuorumRefusal", () => {
  test("refuses, from the activation, a cert whose stored parents are short of the quorum", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const r1 = [0, 1, 2, 3, 4, 5].map((i) => makeCert(1, i));
    r1.forEach((c) => dag.saveCertificate(c));
    const short = makeCert(2, 0, r1.slice(0, 3));
    const full = makeCert(2, 1, r1.slice(0, 4));
    expect(parentQuorumRefusal(short, rule(dag, 0))).toMatch(/fewer/);
    expect(parentQuorumRefusal(full, rule(dag, 0))).toBeNull();
    expect(hasParentQuorum(2, r1.slice(0, 4), committee)).toBe(true);
  });

  test("four parent hashes from only three committee authors are refused once all are stored", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const r1 = [0, 1, 2].map((i) => makeCert(1, i));
    const twin = makeCert(1, 0, [], [0, 1, 2, 4]);   // a second round-1 cert by the same author
    [...r1, twin].forEach((c) => dag.saveCertificate(c));
    expect(parentQuorumRefusal(makeCert(2, 3, [...r1, twin]), rule(dag, 0))).toMatch(/fewer than a quorum/);
  });

  test("before the activation nothing is refused", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const r1 = [0, 1, 2].map((i) => makeCert(1, i));
    r1.forEach((c) => dag.saveCertificate(c));
    expect(parentQuorumRefusal(makeCert(2, 0, r1), rule(dag, Number.MAX_SAFE_INTEGER))).toBeNull();
  });

  test("four parent hashes with one parent missing are accepted (not decidable here)", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const r1 = [0, 1, 2, 3].map((i) => makeCert(1, i));
    r1.slice(0, 3).forEach((c) => dag.saveCertificate(c));
    expect(parentQuorumRefusal(makeCert(2, 0, r1), rule(dag, 0))).toBeNull();
  });

  test("fewer parent hashes than the quorum are refused even with no parent stored", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const r1 = [0, 1, 2].map((i) => makeCert(1, i));
    expect(parentQuorumRefusal(makeCert(2, 0, r1), rule(dag, 0))).toMatch(/references 3 parents/);
  });
});

describe("catch-up sync applies the parent-quorum rule", () => {
  async function pull(activationMs) {
    const serverDag = initDAG({ dbPath: ":memory:" });
    const clientDag = initDAG({ dbPath: ":memory:" });
    const r1 = [0, 1, 2, 3, 4, 5].map((i) => makeCert(1, i));
    const good = makeCert(2, 1, r1.slice(0, 4));
    const short = makeCert(2, 0, [...r1.slice(0, 2), r1[2], r1[2]]); // 3 distinct parents
    const twin = makeCert(1, 0, [], [0, 1, 2, 4]);          // a second round-1 cert by node 0
    const twoByOne = makeCert(2, 2, [r1[0], twin, r1[1], r1[2]]);  // 4 parents, 3 authors
    for (const c of [...r1, twin, good, short, twoByOne]) serverDag.saveCertificate(c);

    const serverSync = createSyncHandler({ dag: serverDag, network: { handle: () => { } } });
    const { client, server } = createStreamPair();
    const clientSync = createSyncHandler({
      dag: clientDag,
      network: { handle: () => { }, openStream: async () => client },
      verifyCert: async () => ({ valid: true }),
      admitCert: (c) => parentQuorumRefusal(c, rule(clientDag, activationMs)),
    });
    const serverPromise = serverSync.handleIncomingSync(server, "peer");
    const result = await clientSync.syncFromPeer("peer", { fromRound: 1 });
    await serverPromise;
    return { result, clientDag, good, short, twoByOne, clientSync };
  }

  test("from the activation the short cert is refused and the rest stored", async () => {
    const { result, clientDag, good, short, twoByOne, clientSync } = await pull(0);
    expect(result.imported).toBe(8);
    expect(clientDag.getCertificate(good.hash)).toBeTruthy();
    expect(clientDag.getCertificate(short.hash)).toBeFalsy();
    expect(clientDag.getCertificate(twoByOne.hash)).toBeFalsy();
    expect(clientSync.stats().certs_rejected).toBe(2);
  });

  test("before the activation the short cert is stored as today", async () => {
    const { result, clientDag, short } = await pull(Number.MAX_SAFE_INTEGER);
    expect(result.imported).toBe(10);
    expect(clientDag.getCertificate(short.hash)).toBeTruthy();
  });
});

describe("the node wires the rule into both pulled paths", () => {
  const indexSrc = fs.readFileSync(path.join(SRC, "consensus", "index.js"), "utf8");
  test("sync handler and snapshot handler both receive admitCert", () => {
    for (const ctor of ["createSyncHandler({", "createSnapshotHandler({"]) {
      const s = indexSrc.slice(indexSrc.indexOf(ctor));
      expect(s.slice(0, s.indexOf("});"))).toMatch(/admitCert:\s*\(cert\)\s*=>\s*_admitCert\(cert\)/);
    }
    // and _admitCert is the parent-quorum rule itself.
    expect(indexSrc).toMatch(/const _admitCert = \(cert\) => parentQuorumRefusal\(cert, \{/);
  });
});
