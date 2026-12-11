/**
 * @file tests/sim/relay-secret-keys-sim.js
 * @description Real-libp2p simulation of secret network keys.
 *
 * Four real nodes, the 2026-12-10 layout (B hub; C<->D; A reaches only B):
 *   K1 secret mesh   every node on a secret key, peer lists by ADDRESS ONLY;
 *                    v2 handshakes; relay A->C, A->D, C->A works, which needs
 *                    the signed bindings (C and D never meet A).
 *   K2 old identity  an attacker holding A's old derived key reaches B: never
 *                    authorized, its gossip ignored, a replayed v1 claim refused.
 *   K3 restart       A restarts and keeps its peer id (key file in its data dir).
 *   K5 fresh node    a new derived-key node joining through B learns A's binding
 *                    at once (pushed on trust) and refuses a replayed, fully
 *                    valid v1 hello of A on A's derived id.
 *   K4 migration     a fifth node E starts on its derived key, then restarts in
 *                    secret mode: new peer id, peers re-authorize it over v2,
 *                    its binding reaches nodes it never meets.
 *
 * Run: node tests/sim/relay-secret-keys-sim.js   (JSON report, exit 1 on failure)
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");
const PC = require(path.join(SHARED, "protocol-constants"));
const { getGenesisPayload } = require(path.join(SRC, "genesis"));
PC.init(getGenesisPayload().protocol_constants);

const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const { nowMs } = require(path.join(SHARED, "time"));
const { createNetworkNode } = require(path.join(SRC, "network", "node"));
const { deriveP2pPrivateKey, deriveP2pPeerId } = require(path.join(SRC, "network", "peer-key"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const BASE = Number(process.env.SIM_BASE_PORT || 47400);
async function waitFor(fn, ms) { const t0 = nowMs(); while (nowMs() - t0 < ms) { if (await fn()) return nowMs() - t0; await sleep(100); } return -1; }

const { GENESIS_CHAIN_ID, getGenesisHash } = require(path.join(SRC, "genesis"));
function validV1(nodeId, privateKey) {
  const { createPayload } = require(path.join(SRC, "network", "handshake"));
  const { encode, hexToBytes } = require(path.join(SRC, "network", "proto"));
  const hs = createPayload(nodeId, privateKey, GENESIS_CHAIN_ID || "tip-mainnet-v2", getGenesisHash(), () => 1);
  return encode("Handshake", { nodeId: hs.nodeId, publicKey: Buffer.alloc(0), latestRound: hs.round, merkleRoot: Buffer.alloc(0), protocolVersion: "x", chainId: hs.chainId, signature: hexToBytes(hs.signature), genesisHash: hexToBytes(hs.genesisHash) });
}

/** An attacker on A's derived key replays a valid v1 hello of A at a target. */
async function replayV1AsDerived(nodeIdA, privA, targetAddr) {
  const { createLibp2p } = await import("libp2p");
  const { tcp } = await import("@libp2p/tcp");
  const { noise } = await import("@chainsafe/libp2p-noise");
  const { yamux } = await import("@chainsafe/libp2p-yamux");
  const { multiaddr } = await import("@multiformats/multiaddr");
  const X = await createLibp2p({ privateKey: await deriveP2pPrivateKey(nodeIdA), transports: [tcp()], connectionEncrypters: [noise()], streamMuxers: [yamux()] });
  await X.start();
  try {
    const st = await X.dialProtocol(multiaddr(targetAddr), "/tip/handshake/1.0.0");
    await st.sink([validV1(nodeIdA, privA)]);
  } catch (_e) { /* refused */ }
  await sleep(1500);
  await X.stop();
}

async function main() {
  await initCrypto(); await loadTypes();
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "tip-sim-secret-"));
  const names = ["A", "B", "C", "D", "E", "F"];
  const ids = Object.fromEntries(names.map((n) => [n, `tip://node/sk-${n}`]));
  const keys = Object.fromEntries(names.map((n) => [n, generateMLDSAKeypair()]));
  const getNodeKey = (id) => { const n = names.find((x) => ids[x] === id); return n ? keys[n].publicKey : null; };
  const port = Object.fromEntries(names.map((n, i) => [n, BASE + i]));
  const addrOnly = (n) => `/ip4/127.0.0.1/tcp/${port[n]}`;
  const dir = Object.fromEntries(names.map((n) => [n, path.join(root, n)]));
  for (const n of names) fs.mkdirSync(dir[n]);

  // Router model by LISTEN PORT (peer ids are secret and not known up front):
  // A cannot reach C or D, and they cannot reach A.
  const blockedPorts = { A: [port.C, port.D], C: [port.A], D: [port.A] };
  const peerName = {};   // peer id -> name, filled as nodes start
  const gaterFor = (self) => ({
    denyDialMultiaddr: async (ma) => { const p = Number(ma.toOptions ? ma.toOptions().port : 0); return (blockedPorts[self] || []).includes(p); },
    denyInboundEncryptedConnection: async (remote) => { const r = peerName[remote.toString()]; return !!r && ((blockedPorts[self] || []).includes(port[r])); },
  });
  const boot = { A: ["B"], B: [], C: ["B", "D"], D: ["B"], E: ["B"], F: ["B"] };
  const nets = {}; const got = Object.fromEntries(names.map((n) => [n, []]));
  async function start(n, mode) {
    const net = await createNetworkNode({
      port: port[n], listenHost: "127.0.0.1", bootstrapPeers: boot[n].map(addrOnly), enableMdns: false,
      nodeId: ids[n], nodePrivateKey: keys[n].privateKey, getNodeKey, connectionGater: gaterFor(n),
      getRegisteredNodeIds: () => names.map((x) => ids[x]), dataDir: dir[n], p2pKeyMode: mode,
    });
    peerName[net.peerId] = n;
    net.setTopicHandlers({ onConsensus: (data) => got[n].push(Buffer.from(data).toString()) });
    nets[n] = net;
    return net;
  }
  const report = {};
  const failures = [];
  const expect = (ok, what) => { if (!ok) failures.push(what); };
  const countTag = (n, tag) => got[n].filter((m) => m.startsWith(tag + "-")).length;
  async function burst(from, tag, count = 20) { for (let i = 0; i < count; i++) { await nets[from].publish(nets[from].TOPICS.CONSENSUS, Buffer.from(`${tag}-${i}`)); await sleep(20); } await sleep(2500); }

  try {
    // ── K1 secret mesh, address-only peer lists ──
    for (const n of ["A", "B", "C", "D"]) await start(n, "secret");
    const derived = {}; for (const n of names) derived[n] = await deriveP2pPeerId(ids[n]);
    report.K1_peer_ids_not_derived = ["A", "B", "C", "D"].every((n) => nets[n].peerId !== derived[n]);
    const expectAuth = { A: 1, B: 3, C: 2, D: 2 };
    report.K1_mesh_ms = await waitFor(() => ["A", "B", "C", "D"].every((n) => nets[n].peerCount() >= expectAuth[n]), 30000);
    await waitFor(() => ["C", "D"].every((n) => nets[n].bindings().some((b) => b.nodeId === ids.A)), 20000);
    await sleep(1500);
    await burst("A", "fromA"); await burst("C", "fromC");
    report.K1_relay = { A_to_C: countTag("C", "fromA"), A_to_D: countTag("D", "fromA"), C_to_A: countTag("A", "fromC"), of: 20 };
    report.K1_bindings_known = Object.fromEntries(["A", "B", "C", "D"].map((n) => [n, nets[n].bindings().length]));
    report.K1_v2 = Object.fromEntries(["A", "B", "C", "D"].map((n) => [n, nets[n].metrics().handshakes_v2_completed]));
    expect(report.K1_peer_ids_not_derived, "K1: secret peer ids are not the derived ones");
    expect(report.K1_mesh_ms >= 0, "K1: secret-key mesh forms from address-only peer lists");
    expect(report.K1_relay.A_to_C === 20 && report.K1_relay.A_to_D === 20 && report.K1_relay.C_to_A === 20, "K1: relay crosses missing links between secret-key nodes (bindings)");
    expect(["A", "B", "C", "D"].every((n) => nets[n].metrics().handshakes_v1_completed === 0), "K1: no v1 handshakes between secret-key nodes");

    // ── K2 attacker holding A's OLD derived key ──
    {
      const { createLibp2p } = await import("libp2p");
      const { tcp } = await import("@libp2p/tcp");
      const { noise } = await import("@chainsafe/libp2p-noise");
      const { yamux } = await import("@chainsafe/libp2p-yamux");
      const { gossipsub } = await import("@chainsafe/libp2p-gossipsub");
      const { identify } = await import("@libp2p/identify");
      const { multiaddr } = await import("@multiformats/multiaddr");
      const { encode, hexToBytes } = require(path.join(SRC, "network", "proto"));
      void encode; void hexToBytes;
      const X = await createLibp2p({
        privateKey: await deriveP2pPrivateKey(ids.A), addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
        transports: [tcp()], connectionEncrypters: [noise()], streamMuxers: [yamux()],
        services: { identify: identify(), pubsub: gossipsub({ allowPublishToZeroTopicPeers: true }) },
      });
      await X.start();
      const before = got.B.length;
      try { await X.dial(multiaddr(addrOnly("B"))); } catch (_e) { /* refused */ }
      await sleep(1500);
      // a v1 claim to be A (as a captured payload would be) on the derived id
      let v1Authorized = false;
      try {
        // A fully valid v1 hello from A (as one captured before A moved would be).
        const hs = validV1(ids.A, keys.A.privateKey);
        const st = await X.dialProtocol(multiaddr(addrOnly("B")), "/tip/handshake/1.0.0");
        await st.sink([hs]);
      } catch (_e) { /* refused */ }
      await sleep(1000);
      X.services.pubsub.subscribe("tip/consensus");
      await sleep(800);
      for (let i = 0; i < 5; i++) { try { await X.services.pubsub.publish("tip/consensus", Buffer.from(`old-${i}`)); } catch (_e) { /* no peers */ } }
      await sleep(1500);
      v1Authorized = Object.keys(nets.B.authorizedPeers()).includes(derived.A);
      report.K2_old_identity = { authorized_at_B: v1Authorized, accepted_at_B: got.B.slice(before).filter((m) => m.startsWith("old-")).length, A_still_authorized: Object.keys(nets.B.authorizedPeers()).includes(nets.A.peerId) };
      expect(!report.K2_old_identity.authorized_at_B && report.K2_old_identity.accepted_at_B === 0 && report.K2_old_identity.A_still_authorized, "K2: A's old derived identity gets nowhere and A keeps its link");
      await X.stop();
    }

    // ── K3 restart keeps the peer id ──
    const aPeer = nets.A.peerId;
    await nets.A.stop();
    await waitFor(() => !Object.keys(nets.B.authorizedPeers()).includes(aPeer), 10000);
    await start("A", "secret");
    report.K3_restart = { same_peer_id: nets.A.peerId === aPeer, reauthorized_ms: await waitFor(() => Object.keys(nets.B.authorizedPeers()).includes(nets.A.peerId), 20000) };
    expect(report.K3_restart.same_peer_id && report.K3_restart.reauthorized_ms >= 0, "K3: restart keeps the secret peer id and re-authorizes");

    // ── K4 live migration of E: derived -> secret ──
    await start("E", "derived");
    const ePeerDerived = nets.E.peerId;
    await waitFor(() => Object.keys(nets.B.authorizedPeers()).includes(ePeerDerived), 20000);
    await nets.E.stop();
    await waitFor(() => !Object.keys(nets.B.authorizedPeers()).includes(ePeerDerived), 10000);
    await start("E", "secret");
    const ePeerSecret = nets.E.peerId;
    const reauth = await waitFor(() => Object.keys(nets.B.authorizedPeers()).includes(ePeerSecret), 20000);
    const bindingAtA = await waitFor(() => nets.A.bindings().some((b) => b.nodeId === ids.E && b.peerId === ePeerSecret), 20000);
    await sleep(500);
    await burst("E", "fromE", 10);
    report.K4_migration = { was_derived: ePeerDerived === derived.E, new_peer_id: ePeerSecret !== ePeerDerived, reauthorized_ms: reauth, binding_reached_A_ms: bindingAtA, E_to_A_relayed: countTag("A", "fromE"), of: 10 };
    expect(report.K4_migration.was_derived && report.K4_migration.new_peer_id && reauth >= 0, "K4: a node moves from derived to secret and peers re-authorize it");
    expect(bindingAtA >= 0 && report.K4_migration.E_to_A_relayed === 10, "K4: the moved node's binding reaches a node it never meets and its gossip is accepted there");

    // ── K5 fresh node, derived key, never met A: learns A moved from its first peer ──
    await start("F", "derived");
    await waitFor(() => Object.keys(nets.F.authorizedPeers()).length > 0, 20000);
    const learned = await waitFor(() => nets.F.bindings().some((b) => b.nodeId === ids.A && b.peerId === nets.A.peerId), 10000);
    const refusedBefore = nets.F.metrics().handshakes_v1_refused;
    await replayV1AsDerived(ids.A, keys.A.privateKey, addrOnly("F"));
    report.K5_fresh_node = { learned_binding_ms: learned, impostor_authorized: Object.keys(nets.F.authorizedPeers()).includes(derived.A), v1_refused: nets.F.metrics().handshakes_v1_refused - refusedBefore };
    expect(learned >= 0 && learned < 3000, "K5: a fresh node learns moved keys from its first trusted peer (binding push)");
    expect(!report.K5_fresh_node.impostor_authorized && report.K5_fresh_node.v1_refused >= 1, "K5: a replayed valid v1 hello on a moved node's derived id is refused");
  } finally {
    for (const n of Object.keys(nets)) { try { await nets[n].stop(); } catch (_e) { /* ignore */ } }
    fs.rmSync(root, { recursive: true, force: true });
  }
  report.failures = failures;
  console.log(JSON.stringify(report, null, 2));
  process.exit(failures.length ? 1 : 0);
}

main().catch((e) => { console.error("SIM FAILED:", e); process.exit(1); });
