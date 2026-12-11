/**
 * @file tests/sim/relay-mixed-version-sim.js
 * @description Rolling-upgrade simulation: 2.9.20 and 2.9.21 network code in
 * one network, on real sockets.
 *
 * Needs a checkout of the previous release: OLD_REPO=/path/to/old/tip-protocol
 * (its node/src is loaded as the old network layer).
 *
 * The hard case from review: the OLD node has the lower peer id. On a quick
 * reconnect 2.9.20 restores authorization without a handshake and waits; the
 * new node must not sit unauthorized until the 20 s backstop. Checks:
 *   1. old and new authorize each other and gossip flows both ways
 *   2. after a flap, the new node re-authorizes the old one within seconds
 *   3. gossip flows both ways again after the flap
 *
 * Run: OLD_REPO=... node tests/sim/relay-mixed-version-sim.js
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const OLD_REPO = process.env.OLD_REPO;
const REQUIRE_V2 = process.env.SIM_REQUIRE_V2 === "1";   // after rollout: new nodes refuse v1
if (!OLD_REPO) { console.error("set OLD_REPO to a checkout of the previous release"); process.exit(2); }

function loadTree(repo) {
  const SHARED = path.join(repo, "shared"); const SRC = path.join(repo, "node", "src");
  const PC = require(path.join(SHARED, "protocol-constants"));
  const { getGenesisPayload } = require(path.join(SRC, "genesis"));
  try { PC.init(getGenesisPayload().protocol_constants); } catch (_e) { /* already */ }
  return {
    crypto: require(path.join(SHARED, "crypto")),
    time: require(path.join(SHARED, "time")),
    createNetworkNode: require(path.join(SRC, "network", "node")).createNetworkNode,
    deriveP2pPeerId: require(path.join(SRC, "network", "peer-key")).deriveP2pPeerId,
    loadTypes: require(path.join(SRC, "network", "proto")).loadTypes,
  };
}

const NEW = loadTree(path.resolve(__dirname, "../../.."));
const OLD = loadTree(path.resolve(OLD_REPO));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const nowMs = NEW.time.nowMs;
async function waitFor(fn, ms) { const t0 = nowMs(); while (nowMs() - t0 < ms) { if (await fn()) return nowMs() - t0; await sleep(50); } return -1; }

async function main() {
  await NEW.crypto.initCrypto(); await OLD.crypto.initCrypto();
  await NEW.loadTypes(); await OLD.loadTypes();
  // Pick ids so the OLD node's peer id sorts lower (the review's hard case).
  let oldId; let newId; let k = 0;
  do { oldId = `tip://node/mix-old-${k}`; newId = `tip://node/mix-new-${k}`; k++; }
  while (!((await NEW.deriveP2pPeerId(oldId)) < (await NEW.deriveP2pPeerId(newId))));
  const new2Id = `tip://node/mix-new2-${k}`;
  const ids = { O: oldId, N: newId, M: new2Id };
  const keys = { O: NEW.crypto.generateMLDSAKeypair(), N: NEW.crypto.generateMLDSAKeypair(), M: NEW.crypto.generateMLDSAKeypair() };
  const getNodeKey = (nid) => { const n = Object.keys(ids).find((x) => ids[x] === nid); return n ? keys[n].publicKey : null; };
  const peer = {}; for (const n of Object.keys(ids)) peer[n] = await NEW.deriveP2pPeerId(ids[n]);
  const BASE = Number(process.env.SIM_BASE_PORT || 47300);
  const port = { O: BASE, N: BASE + 1, M: BASE + 2 };
  const addr = (n) => `/ip4/127.0.0.1/tcp/${port[n]}/p2p/${peer[n]}`;
  const got = { O: [], N: [], M: [] };
  const common = (n) => ({ port: port[n], enableMdns: false, nodeId: ids[n], nodePrivateKey: keys[n].privateKey, getNodeKey });

  const nets = {};
  nets.O = await OLD.createNetworkNode({ ...common("O"), bootstrapPeers: [] });
  const fs = require("fs"); const os = require("os");
  const dataDirN = fs.mkdtempSync(path.join(os.tmpdir(), "tip-sim-n-"));
  nets.N = await NEW.createNetworkNode({ ...common("N"), listenHost: "127.0.0.1", bootstrapPeers: [addr("O")], getRegisteredNodeIds: () => Object.values(ids), requireHandshakeV2: REQUIRE_V2, dataDir: dataDirN });
  nets.M = await NEW.createNetworkNode({ ...common("M"), listenHost: "127.0.0.1", bootstrapPeers: [addr("O"), addr("N")], getRegisteredNodeIds: () => Object.values(ids), requireHandshakeV2: REQUIRE_V2 });
  for (const n of Object.keys(nets)) nets[n].setTopicHandlers({ onConsensus: (d) => got[n].push(Buffer.from(d).toString()) });

  const report = { old_peer_sorts_lower: peer.O < peer.N, require_v2: REQUIRE_V2 };
  if (REQUIRE_V2) {
    // After rollout: new nodes mesh with each other over v2 and refuse the old node.
    report.new_mesh_ms = await waitFor(() => Object.keys(nets.N.authorizedPeers()).includes(peer.M) && Object.keys(nets.M.authorizedPeers()).includes(peer.N), 20000);
    await sleep(6000);
    report.old_authorized_at_new = Object.keys(nets.N.authorizedPeers()).includes(peer.O) || Object.keys(nets.M.authorizedPeers()).includes(peer.O);
    report.v1_refused = nets.N.metrics().handshakes_v1_refused + nets.M.metrics().handshakes_v1_refused;
    const failures = [];
    if (report.new_mesh_ms < 0) failures.push("new nodes mesh over v2");
    if (report.old_authorized_at_new) failures.push("old node refused once v2 is required");
    if (!(report.v1_refused >= 1)) failures.push("v1 refusals counted");
    report.failures = failures;
    for (const n of Object.keys(nets)) { try { await nets[n].stop(); } catch (_e) { /* ignore */ } }
    fs.rmSync(dataDirN, { recursive: true, force: true });
    console.log(JSON.stringify(report, null, 2));
    process.exit(failures.length ? 1 : 0);
  }
  report.mesh_ms = await waitFor(() => nets.O.peerCount() >= 2 && nets.N.peerCount() >= 2 && nets.M.peerCount() >= 2, 30000);
  await sleep(2500);
  async function exchange(tag) {
    await nets.O.publish(nets.O.TOPICS.CONSENSUS, Buffer.from(`${tag}-fromO`));
    await nets.N.publish(nets.N.TOPICS.CONSENSUS, Buffer.from(`${tag}-fromN`));
    await sleep(2000);
    return { O_to_N: got.N.includes(`${tag}-fromO`), N_to_O: got.O.includes(`${tag}-fromN`), O_to_M: got.M.includes(`${tag}-fromO`) };
  }
  report.before_flap = await exchange("a");

  // Flap: N drops its connections to O; N's bootstrap chain redials O.
  await nets.N.hangUp(peer.O);
  await waitFor(() => !Object.keys(nets.N.authorizedPeers()).includes(peer.O), 5000);
  const tFlap = nowMs();
  let reconnectAt = -1;
  nets.N.node.addEventListener("peer:connect", (e) => { if (e.detail.toString() === peer.O && reconnectAt < 0) reconnectAt = nowMs() - tFlap; });
  const reauthN = await waitFor(() => Object.keys(nets.N.authorizedPeers()).includes(peer.O), 30000);
  const reauthO = await waitFor(() => Object.keys(nets.O.authorizedPeers()).includes(peer.N), 30000);
  report.after_flap = { reconnect_ms: reconnectAt, new_reauthorizes_old_ms: reauthN, old_reauthorizes_new_ms: reauthO, since_flap_ms: nowMs() - tFlap, new_fallback_initiations: nets.N.metrics().handshake_fallback_initiations };
  await sleep(1500);
  report.after_flap_gossip = await exchange("b");
  await sleep(2500);   // the v2-seen list is saved on a short debounce
  try { report.v2_seen_saved = JSON.parse(fs.readFileSync(path.join(dataDirN, "handshake-v2-nodes.json"), "utf8")).includes(ids.M); } catch (_e) { report.v2_seen_saved = false; }
  report.handshake_versions = {
    N: { v2: nets.N.metrics().handshakes_v2_completed, v1: nets.N.metrics().handshakes_v1_completed, v1_refused: nets.N.metrics().handshakes_v1_refused },
    M: { v2: nets.M.metrics().handshakes_v2_completed, v1: nets.M.metrics().handshakes_v1_completed, v1_refused: nets.M.metrics().handshakes_v1_refused },
  };

  const failures = [];
  const expect = (ok, what) => { if (!ok) failures.push(what); };
  expect(report.mesh_ms >= 0, "old and new nodes mesh");
  expect(report.before_flap.O_to_N && report.before_flap.N_to_O && report.before_flap.O_to_M, "gossip flows both ways before the flap");
  expect(reauthN >= 0 && reconnectAt >= 0 && reauthN - reconnectAt <= 3000, "after reconnecting, the new node re-authorizes the old one within 3 s (not the 20 s+ backstop)");
  expect(report.after_flap_gossip.O_to_N && report.after_flap_gossip.N_to_O, "gossip flows both ways after the flap");
  expect(report.handshake_versions.N.v2 >= 1 && report.handshake_versions.M.v2 >= 1, "new nodes authenticate each other with v2");
  expect(report.handshake_versions.N.v1 >= 1, "new node still authenticates the old node with v1 during rollout");
  expect(report.v2_seen_saved === true, "node ids that completed v2 are saved for after a restart");
  report.failures = failures;
  for (const n of Object.keys(nets)) { try { await nets[n].stop(); } catch (_e) { /* ignore */ } }
  fs.rmSync(dataDirN, { recursive: true, force: true });
  console.log(JSON.stringify(report, null, 2));
  process.exit(failures.length ? 1 : 0);
}

main().catch((e) => { console.error("SIM FAILED:", e); process.exit(1); });
