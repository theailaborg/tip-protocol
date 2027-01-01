/**
 * @file tests/consensus/partial-mesh-relay.test.js
 * @description Consensus simulation of partial meshes (the 2026-12-10 case).
 *
 * Real Narwhal + Bullshark nodes over an in-memory bus that models the
 * network layer faithfully:
 *   - links: which node pairs hold a direct, handshake-authorized connection.
 *   - gossip: every node forwards what it receives, so a message reaches every
 *     node connected to its author through any chain of links.
 *   - acceptance rule at the receiver:
 *       "author"   (2.9.20) accept only if the AUTHOR is a direct link,
 *       "neighbor" (2.9.21) accept if a direct link DELIVERED it.
 *   - direct acks need a link; without one narwhal falls back to gossip.
 *
 * Properties checked: liveness (certs seal, anchors commit), agreement (same
 * order everywhere) and no-loss (every tx exactly once) across topologies and
 * mixed versions. The bus is an idealised model (no handshake windows, no
 * first-arrival races); real-socket behaviour, including "relay only when
 * needed" and the trust checks, is exercised by tests/sim/relay-libp2p-sim.js.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

jest.resetModules();
const PC = require(path.join(SHARED, "protocol-constants"));
const { getGenesisPayload } = require(path.join(SRC, "genesis"));
const _pc = JSON.parse(JSON.stringify(getGenesisPayload().protocol_constants));
_pc.consensus.round_timeout_ms = 50;
_pc.consensus.batch_wait_ms = 5;
PC.init(_pc);

const H = require(path.join(__dirname, "..", "helpers", "partial-mesh-harness"));
const { createTopologyNet, makeNode, waitFor, expectOneOrder, generateMLDSAKeypair, shake256, computeTxId } = H;
beforeAll(async () => { await H.init(); });
const T0 = 1767225600000;

// Production-shaped cluster: a,b,c (cloud), r,s (home, linked to each other),
// i (home on another subnet, linked only to the cloud nodes).
const NAMES = ["a", "b", "c", "r", "s", "i"];
const id = (n) => `tip://node/${n}`;
function boot({ links, rule, committee = ["a", "b", "c", "r", "s"], firstCommitRound = 0 }) {
  const net = createTopologyNet({ links: links.map(([x, y]) => [id(x), id(y)]), rule: typeof rule === "function" ? (nid) => rule(nid.split("/").pop()) : rule });
  const all = NAMES.map((n) => ({ nodeId: id(n), ...generateMLDSAKeypair() }));
  const committeeIds = committee.map(id);
  const nodes = Object.fromEntries(all.map((m) => [m.nodeId.split("/").pop(), makeNode(m.nodeId, m, all, committeeIds, net, { firstCommitRound })]));
  Object.values(nodes).forEach((n) => n.narwhal.start());
  return { net, nodes };
}
function stopAll(nodes) {
  for (const n of Object.values(nodes)) { try { n.narwhal.stop(); } catch (_e) { /* */ } }
  for (const n of Object.values(nodes)) { try { n.dag.close && n.dag.close(); } catch (_e) { /* */ } }
}
function submitTx(node, i) {
  const body = { tx_type: "REGISTER_CONTENT", timestamp: T0 + i, prev: [], data: { ctid: `tip://content/pm-${i}`, content_hash: shake256(`pm-${i}`), seq: i } };
  body.tx_id = computeTxId(body);
  node.mempool.add(body);
  return body.tx_id;
}
const PROD_LINKS = [
  ["a", "b"], ["a", "c"], ["b", "c"],
  ["a", "r"], ["b", "r"], ["c", "r"], ["a", "s"], ["b", "s"], ["c", "s"], ["r", "s"],
  ["a", "i"], ["b", "i"], ["c", "i"],
];
function fullMesh() { const l = []; for (let x = 0; x < NAMES.length; x++) for (let y = x + 1; y < NAMES.length; y++) l.push([NAMES[x], NAMES[y]]); return l; }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

describe("partial mesh, production topology", () => {
  test("2.9.20 rule: the under-linked node never seals a certificate (reproduces 2026-12-10)", async () => {
    const { net, nodes } = boot({ links: PROD_LINKS, rule: "author" });
    try {
      await waitFor(() => ["a", "b", "c", "r", "s"].every((n) => nodes[n].bullshark.lastCommittedRound() >= 6), { timeoutMs: 40000 });
      await sleep(1500);
      expect(nodes.i.sealed()).toBe(0);
      expect(net.stats.dropped).toBeGreaterThan(0);
    } finally { stopAll(nodes); }
  }, 60000);

  test("2.9.21 rule: it seals certificates and its txs commit identically everywhere", async () => {
    const { net, nodes } = boot({ links: PROD_LINKS, rule: "neighbor" });
    try {
      const K = 10; const submitted = [];
      for (let k = 0; k < K; k++) submitted.push(submitTx(k % 2 ? nodes.i : nodes.r, k));
      const set = new Set(submitted);
      await waitFor(() => Object.values(nodes).every((n) => new Set(n.orderedTxIds.filter((t) => set.has(t))).size === K), { timeoutMs: 45000 });
      expect(nodes.i.sealed()).toBeGreaterThan(0);
      expectOneOrder(nodes, submitted);
      expect(net.stats.relayed.consensus).toBeGreaterThan(0); // acks between i and r/s took the relay path
    } finally { stopAll(nodes); }
  }, 70000);
});

describe("a slow machine", () => {
  test("the first commit comes after more than 30 rounds: the records are sent again, and there is still one order", async () => {
    const { nodes } = boot({ links: PROD_LINKS, rule: "neighbor", firstCommitRound: 36 });
    try {
      const K = 10; const submitted = [];
      for (let k = 0; k < K; k++) submitted.push(submitTx(k % 2 ? nodes.i : nodes.r, 9000 + k));
      const set = new Set(submitted);
      await waitFor(() => Object.values(nodes).every((n) => new Set(n.orderedTxIds.filter((t) => set.has(t))).size === K), { timeoutMs: 150000 });
      expect(expectOneOrder(nodes, submitted)).toBeGreaterThan(0);   // they really were sent again
    } finally { stopAll(nodes); }
  }, 180000);
});

describe("relay only when needed", () => {
  test("full mesh: nothing is relayed and every node seals", async () => {
    const { net, nodes } = boot({ links: fullMesh(), rule: "neighbor" });
    try {
      await waitFor(() => Object.values(nodes).every((n) => n.bullshark.lastCommittedRound() >= 6), { timeoutMs: 40000 });
      expect(net.stats.relayed).toEqual({ mempool: 0, consensus: 0, certificates: 0 });
      for (const n of ["a", "b", "c", "r", "s"]) expect(nodes[n].sealed()).toBeGreaterThan(0);
    } finally { stopAll(nodes); }
  }, 60000);
});

describe("random partial meshes (seeded)", () => {
  // Deterministic LCG so a failure is reproducible.
  function rng(seed) { let s = seed >>> 0; return () => ((s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32); }
  function randomConnected(seed) {
    const r = rng(seed); const links = [];
    for (let x = 0; x < NAMES.length; x++) for (let y = x + 1; y < NAMES.length; y++) if (r() < 0.45) links.push([NAMES[x], NAMES[y]]);
    // guarantee connectivity with a random spanning chain
    const order = [...NAMES].sort(() => r() - 0.5);
    for (let k = 1; k < order.length; k++) links.push([order[k - 1], order[k]]);
    return links;
  }
  for (const seed of [11, 23, 37, 41]) {
    test(`seed ${seed}: with 2.9.21 every committee node seals and orders agree`, async () => {
      const links = randomConnected(seed);
      const { nodes } = boot({ links, rule: "neighbor" });
      try {
        const K = 6; const submitted = [];
        for (let k = 0; k < K; k++) submitted.push(submitTx(nodes[NAMES[k % NAMES.length]], 1000 * seed + k));
        const set = new Set(submitted);
        await waitFor(() => Object.values(nodes).every((n) => new Set(n.orderedTxIds.filter((t) => set.has(t))).size === K), { timeoutMs: 50000 });
        for (const n of ["a", "b", "c", "r", "s"]) expect(nodes[n].sealed()).toBeGreaterThan(0);
        expectOneOrder(nodes, submitted);
      } finally { stopAll(nodes); }
    }, 70000);
  }
});

describe("mixed versions during rollout", () => {
  test("cloud upgraded first, home nodes still 2.9.20: safety holds; i stays stuck until r and s upgrade", async () => {
    const { nodes } = boot({ links: PROD_LINKS, rule: (n) => (["a", "b", "c", "i"].includes(n) ? "neighbor" : "author") });
    try {
      const K = 6; const submitted = [];
      for (let k = 0; k < K; k++) submitted.push(submitTx(nodes.a, 5000 + k));
      const set = new Set(submitted);
      await waitFor(() => Object.values(nodes).every((n) => new Set(n.orderedTxIds.filter((t) => set.has(t))).size === K), { timeoutMs: 45000 });
      expectOneOrder(nodes, submitted);
      expect(nodes.i.sealed()).toBe(0); // r and s still drop i's forwarded batches
    } finally { stopAll(nodes); }
  }, 60000);
});
