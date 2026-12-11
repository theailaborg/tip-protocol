/**
 * @file tests/sim/relay-scale-sim.js
 * @description Real-libp2p scale and churn simulation for gossip relay.
 *
 * Ten real network nodes on 127.0.0.1: three cloud nodes reachable by all,
 * and three home groups (3, 2, 2 nodes) linked inside a group only. Home
 * nodes bootstrap from one cloud node and discover the rest.
 *
 * Measures, then checks:
 *   delivery    every message reaches every node (no loss across groups)
 *   latency     direct vs relayed delivery delay (p50, p95, max)
 *   cost        gossip messages actually received vs the per-link bound
 *   relay use   cloud nodes (linked to all) relay ~nothing; relay tracks the
 *               missing links
 *   churn       a home node restarts; time until it is re-authorized and its
 *               messages cross the groups again
 *
 * Run: node tests/sim/relay-scale-sim.js   (prints JSON, exits 1 on failure)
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
PC.init(getGenesisPayload().protocol_constants);

const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const { nowMs } = require(path.join(SHARED, "time"));
const { createNetworkNode } = require(path.join(SRC, "network", "node"));
const { deriveP2pPeerId } = require(path.join(SRC, "network", "peer-key"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));
const { checkGossipsubInternals } = require(path.join(SRC, "network", "gossip-trust"));

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const BASE = Number(process.env.SIM_BASE_PORT || 47200);
async function waitFor(fn, ms) { const t0 = nowMs(); while (nowMs() - t0 < ms) { if (await fn()) return nowMs() - t0; await sleep(100); } return -1; }
const pct = (arr, p) => { if (!arr.length) return null; const s = [...arr].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))]; };

const CLOUD = ["c1", "c2", "c3"];
const GROUPS = [["h1", "h2", "h3"], ["h4", "h5"], ["h6", "h7"]];
const NAMES = [...CLOUD, ...GROUPS.flat()];
const groupOf = (n) => GROUPS.findIndex((g) => g.includes(n));
const linked = (a, b) => a !== b && (CLOUD.includes(a) || CLOUD.includes(b) || groupOf(a) === groupOf(b));

async function main() {
  await initCrypto(); await loadTypes();
  const ids = Object.fromEntries(NAMES.map((n) => [n, `tip://node/scale-${n}`]));
  const keys = Object.fromEntries(NAMES.map((n) => [n, generateMLDSAKeypair()]));
  const getNodeKey = (nid) => { const n = NAMES.find((x) => ids[x] === nid); return n ? keys[n].publicKey : null; };
  const peer = {}; for (const n of NAMES) peer[n] = await deriveP2pPeerId(ids[n]);
  const nameOfPeer = Object.fromEntries(NAMES.map((n) => [peer[n], n]));
  const port = Object.fromEntries(NAMES.map((n, i) => [n, BASE + i]));
  const addr = (n) => `/ip4/127.0.0.1/tcp/${port[n]}/p2p/${peer[n]}`;
  const gaterFor = (self) => ({
    denyDialPeer: async (remote) => { const r = nameOfPeer[remote.toString()]; return !!r && !linked(self, r); },
    denyInboundEncryptedConnection: async (remote) => { const r = nameOfPeer[remote.toString()]; return !!r && !linked(self, r); },
  });

  const nets = {}; const recv = {}; const rpcMsgs = {};
  async function start(n) {
    recv[n] = recv[n] || [];
    const boot = CLOUD.includes(n) ? CLOUD.filter((c) => c !== n).map(addr) : [addr("c1")];
    const net = await createNetworkNode({
      port: port[n], listenHost: "127.0.0.1", bootstrapPeers: boot, enableMdns: false,
      nodeId: ids[n], nodePrivateKey: keys[n].privateKey, getNodeKey,
      connectionGater: gaterFor(n), getRegisteredNodeIds: () => NAMES.map((x) => ids[x]),
    });
    net.setTopicHandlers({ onConsensus: (data) => { const [a, seq, ts] = Buffer.from(data).toString().split("|"); recv[n].push({ a, seq: +seq, delay: nowMs() - Number(ts) }); } });
    const ps = net.node.services.pubsub; rpcMsgs[n] = rpcMsgs[n] || 0;
    const orig = ps.handleReceivedRpc.bind(ps);
    ps.handleReceivedRpc = (from, rpc) => { rpcMsgs[n] += (rpc.messages || []).length; return orig(from, rpc); };
    nets[n] = net;
  }
  const expectedPeers = (n) => NAMES.filter((x) => linked(n, x)).length;

  // Rediscovery backstop, as anti-entropy provides in production: a linked
  // peer that is not authorized gets redialed every few seconds.
  let backstopDials = 0;
  const { multiaddr } = await import("@multiformats/multiaddr");
  const backstop = setInterval(() => {
    for (const n of NAMES) {
      if (!nets[n]) continue;
      const auth = new Set(Object.keys(nets[n].authorizedPeers()));
      for (const m of NAMES) if (m !== n && linked(n, m) && nets[m] && !auth.has(peer[m])) { backstopDials++; nets[n].node.dial(multiaddr(addr(m))).catch(() => { }); }
    }
  }, 3000);
  if (backstop.unref) backstop.unref();

  const t0 = nowMs();
  for (const n of NAMES) await start(n);
  const meshMs = await waitFor(() => NAMES.every((n) => nets[n].peerCount() >= expectedPeers(n)), 45000);
  const report = { nodes: NAMES.length, links: NAMES.reduce((s, n) => s + expectedPeers(n), 0) / 2, mesh_ms: meshMs, boot_ms: nowMs() - t0 };
  report.backstop_dials_until_mesh = backstopDials;
  report.internals_ok = NAMES.every((n) => checkGossipsubInternals(nets[n].node.services.pubsub).length === 0);
  if (meshMs < 0) { report.authorized = Object.fromEntries(NAMES.map((n) => [n, nets[n].peerCount()])); console.log(JSON.stringify(report, null, 2)); process.exit(2); }
  await sleep(3000);
  for (const n of NAMES) rpcMsgs[n] = 0;

  const PER = 10;
  for (let s = 0; s < PER; s++) {
    for (const n of NAMES) await nets[n].publish(nets[n].TOPICS.CONSENSUS, Buffer.from(`${n}|${s}|${nowMs()}`));
    await sleep(60);
  }
  await sleep(4000);

  const missing = [];
  const direct = []; const relayed = [];
  for (const r of NAMES) for (const a of NAMES) {
    if (a === r) continue;
    const got = recv[r].filter((x) => x.a === a);
    if (got.length !== PER) missing.push(`${a}->${r}:${got.length}`);
    for (const g of got) (linked(a, r) ? direct : relayed).push(g.delay);
  }
  const published = NAMES.length * PER;
  const totalRpc = Object.values(rpcMsgs).reduce((x, y) => x + y, 0);
  report.delivery = { published, receipts_expected: published * (NAMES.length - 1), missing: missing.length, missing_sample: missing.slice(0, 5) };
  report.latency_ms = { direct: { p50: pct(direct, 50), p95: pct(direct, 95), max: Math.max(...direct) }, relayed: { p50: pct(relayed, 50), p95: pct(relayed, 95), max: Math.max(...relayed) } };
  report.cost = { gossip_messages_received: totalRpc, per_published: +(totalRpc / published).toFixed(1), per_link_bound: 2 * report.links, note: "each node forwards to its direct peers once; bound = 2 x links per message" };
  report.relay = Object.fromEntries(NAMES.map((n) => [n, nets[n].metrics().gossip_relayed]));

  // ── churn: h1 restarts ──
  const before = nets.h1;
  await before.stop();
  await waitFor(() => !NAMES.some((n) => n !== "h1" && Object.keys(nets[n].authorizedPeers()).includes(peer.h1)), 15000);
  const tRestart = nowMs();
  await start("h1");
  const reauthMs = await waitFor(() => NAMES.filter((n) => n !== "h1" && linked(n, "h1")).every((n) => Object.keys(nets[n].authorizedPeers()).includes(peer.h1)), 30000);
  await sleep(2500);
  const mark = recv.h7.length;
  await nets.h1.publish(nets.h1.TOPICS.CONSENSUS, Buffer.from(`h1|99|${nowMs()}`));
  const crossMs = await waitFor(() => recv.h7.slice(mark).some((x) => x.a === "h1" && x.seq === 99), 10000);
  report.churn = { reauthorized_by_all_linked_ms: reauthMs, h1_to_h7_after_restart_ms: crossMs, since_restart_ms: nowMs() - tRestart,
    handshakes_initiated: NAMES.reduce((s, n) => s + nets[n].metrics().handshakes_initiated, 0),
    fallback_initiations: NAMES.reduce((s, n) => s + nets[n].metrics().handshake_fallback_initiations, 0) };

  const failures = [];
  const expect = (ok, what) => { if (!ok) failures.push(what); };
  expect(report.internals_ok, "gossipsub internals present");
  expect(report.delivery.missing === 0, "every message reached every node");
  // A relayed copy can beat a direct one under load, so "almost nothing" is a
  // share, not zero. Home nodes must relay at least every message from an
  // author they cannot reach (PER per unreachable author).
  const received = (NAMES.length - 1) * PER;
  expect(CLOUD.every((c) => report.relay[c] <= received * 0.1), "cloud nodes (linked to all) relay at most 10% of what they receive");
  expect(GROUPS.flat().every((h) => report.relay[h] >= NAMES.filter((a) => a !== h && !linked(a, h)).length * PER), "home nodes relay every message from authors they cannot reach");
  expect(report.cost.gossip_messages_received <= report.cost.per_link_bound * published, "gossip traffic within the per-link bound");
  expect(report.churn.reauthorized_by_all_linked_ms >= 0, "restarted node re-authorized by all its peers");
  expect(report.churn.h1_to_h7_after_restart_ms >= 0, "restarted node's messages cross groups again");
  report.failures = failures;
  clearInterval(backstop);
  for (const n of NAMES) { try { await nets[n].stop(); } catch (_e) { /* ignore */ } }
  console.log(JSON.stringify(report, null, 2));
  process.exit(failures.length ? 1 : 0);
}

main().catch((e) => { console.error("SIM FAILED:", e); process.exit(1); });
