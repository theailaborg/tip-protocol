/**
 * @file tests/consensus/partial-mesh-scale.test.js
 * @description Partial meshes at larger sizes, the shape the network grows
 * into: a few cloud nodes reachable by everyone, and many nodes behind home or
 * office routers in separate groups (linked inside a group, never across).
 *
 * Checks liveness, identical order and no loss at 10 and 16 nodes, a thin
 * bridge (groups that meet through ONE cloud node), and safety when that
 * bridge fails (the minority side stalls, nobody commits a different order).
 * Prints delivery and relay counts so cost can be compared across sizes.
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
beforeAll(async () => { await H.init(); });

const T0 = 1767225600000;
const id = (n) => `tip://node/${n}`;

/** cloud: names linked to everyone; groups: arrays of names linked inside only. */
function groupTopology({ cloud, groups, bridgeOnly = null }) {
  const links = [];
  const all = [...cloud, ...groups.flat()];
  for (let x = 0; x < cloud.length; x++) for (let y = x + 1; y < cloud.length; y++) links.push([cloud[x], cloud[y]]);
  for (const g of groups) {
    for (let x = 0; x < g.length; x++) for (let y = x + 1; y < g.length; y++) links.push([g[x], g[y]]);
    for (const n of g) for (const c of (bridgeOnly ? [bridgeOnly] : cloud)) links.push([n, c]);
  }
  return { all, links };
}

function boot({ all, links, rule = "neighbor", committee = all }) {
  const net = H.createTopologyNet({ links: links.map(([a, b]) => [id(a), id(b)]), rule });
  const members = all.map((n) => ({ nodeId: id(n), ...H.generateMLDSAKeypair() }));
  const committeeIds = committee.map(id);
  const nodes = Object.fromEntries(members.map((m) => [m.nodeId.split("/").pop(), H.makeNode(m.nodeId, m, members, committeeIds, net)]));
  Object.values(nodes).forEach((n) => n.narwhal.start());
  return { net, nodes };
}
function stopAll(nodes) {
  for (const n of Object.values(nodes)) { try { n.narwhal.stop(); } catch (_e) { /* */ } }
  for (const n of Object.values(nodes)) { try { n.dag.close && n.dag.close(); } catch (_e) { /* */ } }
}
function submitTx(node, i) {
  const body = { tx_type: "REGISTER_CONTENT", timestamp: T0 + i, prev: [], data: { ctid: `tip://content/sc-${i}`, content_hash: H.shake256(`sc-${i}`), seq: i } };
  body.tx_id = H.computeTxId(body);
  node.mempool.add(body);
  return body.tx_id;
}
async function runAgreement({ nodes, K, seed, timeoutMs }) {
  const names = Object.keys(nodes);
  const submitted = [];
  for (let k = 0; k < K; k++) submitted.push(submitTx(nodes[names[(k * 7) % names.length]], seed + k));
  const set = new Set(submitted);
  const t0 = H.nowMs();
  await H.waitFor(() => Object.values(nodes).every((n) => new Set(n.orderedTxIds.filter((t) => set.has(t))).size === K), { timeoutMs });
  const seqs = Object.values(nodes).map((n) => n.orderedTxIds.filter((t) => set.has(t)));
  for (const s of seqs) { expect(s.length).toBe(K); expect(new Set(s).size).toBe(K); expect(s).toEqual(seqs[0]); }
  return H.nowMs() - t0;
}
const report = {};
afterAll(() => { console.log("PARTIAL-MESH-SCALE " + JSON.stringify(report)); }); // eslint-disable-line no-console

describe("scale: cloud + separate home groups", () => {
  test("10 nodes (3 cloud, home groups of 3/2/2): all seal, identical order, no loss", async () => {
    const topo = groupTopology({ cloud: ["c1", "c2", "c3"], groups: [["h1", "h2", "h3"], ["h4", "h5"], ["h6", "h7"]] });
    const { net, nodes } = boot(topo);
    try {
      const ms = await runAgreement({ nodes, K: 12, seed: 100, timeoutMs: 90000 });
      for (const n of Object.values(nodes)) expect(n.sealed()).toBeGreaterThan(0);
      report.n10 = { ms, links: topo.links.length, delivered: net.stats.delivered, relayed: net.stats.relayed, relayShare: +(Object.values(net.stats.relayed).reduce((a, b) => a + b, 0) / net.stats.delivered).toFixed(3) };
    } finally { stopAll(nodes); }
  }, 150000);

  test("16 nodes (4 cloud, four home groups of 3): all seal, identical order, no loss", async () => {
    const topo = groupTopology({ cloud: ["c1", "c2", "c3", "c4"], groups: [["a1", "a2", "a3"], ["b1", "b2", "b3"], ["d1", "d2", "d3"], ["e1", "e2", "e3"]] });
    const { net, nodes } = boot(topo);
    try {
      const ms = await runAgreement({ nodes, K: 12, seed: 200, timeoutMs: 180000 });
      for (const n of Object.values(nodes)) expect(n.sealed()).toBeGreaterThan(0);
      report.n16 = { ms, links: topo.links.length, delivered: net.stats.delivered, relayed: net.stats.relayed, relayShare: +(Object.values(net.stats.relayed).reduce((a, b) => a + b, 0) / net.stats.delivered).toFixed(3) };
    } finally { stopAll(nodes); }
  }, 240000);

  test("16 nodes, 2.9.20 rule for comparison: home nodes cannot seal (the failure scales)", async () => {
    const topo = groupTopology({ cloud: ["c1", "c2", "c3", "c4"], groups: [["a1", "a2", "a3"], ["b1", "b2", "b3"], ["d1", "d2", "d3"], ["e1", "e2", "e3"]] });
    const { nodes } = boot({ ...topo, rule: "author" });
    try {
      await new Promise((r) => setTimeout(r, 15000));
      const homeSealed = ["a1", "b1", "d1", "e1"].map((n) => nodes[n].sealed());
      report.n16_old_rule_home_sealed = homeSealed;
      // A home node sees 4 cloud + 2 group peers + itself = 7 committee acks at
      // most, quorum for 16 is 11: it never seals under the old rule.
      for (const s of homeSealed) expect(s).toBe(0);
    } finally { stopAll(nodes); }
  }, 60000);
});

describe("thin bridge and its failure", () => {
  test("home groups that meet only through ONE cloud node still agree", async () => {
    const topo = groupTopology({ cloud: ["c1", "c2"], groups: [["h1", "h2", "h3"], ["h4", "h5", "h6"]], bridgeOnly: "c1" });
    const { net, nodes } = boot(topo);
    try {
      const ms = await runAgreement({ nodes, K: 8, seed: 300, timeoutMs: 90000 });
      report.thin_bridge = { ms, relayed: net.stats.relayed };
    } finally { stopAll(nodes); }
  }, 120000);

  test("bridge node lost: the majority side keeps committing, the minority stalls, orders never conflict", async () => {
    // Group A (5 nodes) also reaches cloud c2; group B (2 nodes) reaches only c1.
    // Committee 9, quorum 6. Without c1: side A = 5 + c2 = 6 (quorum), side B = 2.
    const all = ["c1", "c2", "a1", "a2", "a3", "a4", "a5", "b1", "b2"];
    const links = [["c1", "c2"]];
    const A = ["a1", "a2", "a3", "a4", "a5"]; const B = ["b1", "b2"];
    for (let x = 0; x < A.length; x++) for (let y = x + 1; y < A.length; y++) links.push([A[x], A[y]]);
    links.push(["b1", "b2"]);
    for (const n of A) links.push([n, "c1"], [n, "c2"]);
    for (const n of B) links.push([n, "c1"]);
    const { net, nodes } = boot({ all, links });
    try {
      await runAgreement({ nodes, K: 4, seed: 400, timeoutMs: 90000 });
      net.down(id("c1")); nodes.c1.narwhal.stop();
      const extraA = [0, 1, 2, 3].map((k) => submitTx(nodes.a1, 600 + k));
      const extraB = [0, 1].map((k) => submitTx(nodes.b1, 700 + k));
      await H.waitFor(() => ["c2", ...A].every((n) => extraA.every((t) => nodes[n].orderedTxIds.includes(t))), { timeoutMs: 60000 });
      await new Promise((r) => setTimeout(r, 3000));
      for (const n of B) for (const t of extraA) expect(nodes[n].orderedTxIds).not.toContain(t);  // minority stalls
      const live = Object.entries(nodes).filter(([n]) => n !== "c1").map(([, v]) => v.orderedTxIds);
      for (let x = 0; x < live.length; x++) for (let y = x + 1; y < live.length; y++) {
        const common = live[x].filter((t) => live[y].includes(t));
        expect(live[y].filter((t) => common.includes(t))).toEqual(common);   // never a conflicting order
      }
      report.bridge_failure = {
        majority_committed_new: ["c2", ...A].map((n) => extraA.filter((t) => nodes[n].orderedTxIds.includes(t)).length),
        minority_committed_new: B.map((n) => [...extraA, ...extraB].filter((t) => nodes[n].orderedTxIds.includes(t)).length),
      };
    } finally { stopAll(nodes); }
  }, 150000);
});
