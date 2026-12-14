/**
 * @file tests/sim/relay-libp2p-sim.js
 * @description Real-libp2p simulation of the 2026-12-10 partial-mesh case.
 *
 * Four real network nodes on 127.0.0.1, laid out like production:
 *   B = hub with a public address (seed), C and D = two home nodes that reach
 *   each other, A = a home node on another subnet that reaches only B.
 * A connection gater blocks A<->C and A<->D both ways, the way a router does.
 *
 * Scenarios:
 *   S1a relay   : messages A publishes reach C and D through B; C's reach A.
 *   S1b control : B's messages reach everyone (direct path).
 *   S1c spoof   : an unauthenticated peer E publishes gossip signed as A.
 *   S1d reauth  : after A drops off B, a peer presenting A's peer id within
 *                 the re-auth grace window tries to be treated as A.
 *
 * Run: node tests/sim/relay-libp2p-sim.js   (prints a JSON report)
 * Not a jest test: libp2p is ESM-only and this drives real sockets.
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
const { createNetworkNode } = require(path.join(SRC, "network", "node"));
const { deriveP2pPrivateKey, deriveP2pPeerId } = require(path.join(SRC, "network", "peer-key"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));

const { nowMs } = require(path.join(SHARED, "time"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const BASE = Number(process.env.SIM_BASE_PORT || 47100);

async function waitFor(fn, ms = 15000) {
  const t0 = nowMs();
  while (nowMs() - t0 < ms) { if (await fn()) return true; await sleep(100); }
  return false;
}

async function main() {
  await initCrypto();
  await loadTypes();
  const names = ["A", "B", "C", "D"];
  const ids = Object.fromEntries(names.map((n) => [n, `tip://node/sim${n}`]));
  const keys = Object.fromEntries(names.map((n) => [n, generateMLDSAKeypair()]));
  const getNodeKey = (id) => { const n = names.find((x) => ids[x] === id); return n ? keys[n].publicKey : null; };
  const peer = {};
  for (const n of names) peer[n] = await deriveP2pPeerId(ids[n]);
  const port = Object.fromEntries(names.map((n, i) => [n, BASE + i]));
  const addr = (n) => `/ip4/127.0.0.1/tcp/${port[n]}/p2p/${peer[n]}`;

  // Router model: A cannot reach C or D, and they cannot reach A.
  const blocked = new Set([`${peer.A}|${peer.C}`, `${peer.C}|${peer.A}`, `${peer.A}|${peer.D}`, `${peer.D}|${peer.A}`]);
  const gaterFor = (self) => ({
    denyDialPeer: async (remote) => blocked.has(`${self}|${remote.toString()}`),
    denyInboundEncryptedConnection: async (remote) => blocked.has(`${remote.toString()}|${self}`),
  });
  const boot = { A: [addr("B")], B: [], C: [addr("B"), addr("D")], D: [addr("B")] };

  const nets = {};
  const got = Object.fromEntries(names.map((n) => [n, []]));
  for (const n of names) {
    nets[n] = await createNetworkNode({
      port: port[n], listenHost: "127.0.0.1", bootstrapPeers: boot[n], enableMdns: false,
      nodeId: ids[n], nodePrivateKey: keys[n].privateKey, getNodeKey,
      connectionGater: gaterFor(peer[n]),
      getRegisteredNodeIds: () => names.map((x) => ids[x]),
    });
    nets[n].setTopicHandlers({ onConsensus: (data) => got[n].push(Buffer.from(data).toString()) });
  }

  const report = { topology: "B hub; C<->D; A only reaches B", authorized: {} };
  const expectAuth = { A: 1, B: 3, C: 2, D: 2 };
  const meshed = await waitFor(() => names.every((n) => nets[n].peerCount() >= expectAuth[n]), 30000);
  for (const n of names) report.authorized[n] = nets[n].peerCount();
  report.meshed = meshed;
  if (!meshed) { console.log(JSON.stringify(report, null, 2)); console.error("SIM FAILED: mesh did not form"); process.exit(2); }
  await sleep(2500); // gossipsub heartbeat settles the mesh

  async function burst(from, tag, count = 20) {
    for (let i = 0; i < count; i++) { await nets[from].publish(nets[from].TOPICS.CONSENSUS, Buffer.from(`${tag}-${i}`)); await sleep(20); }
    await sleep(2500);
  }
  const countTag = (n, tag) => got[n].filter((m) => m.startsWith(tag + "-")).length;

  await burst("A", "fromA");
  await burst("C", "fromC");
  await burst("B", "fromB");
  report.S1a_relay = { A_to_C: countTag("C", "fromA"), A_to_D: countTag("D", "fromA"), C_to_A: countTag("A", "fromC"), of: 20 };
  report.S1b_control = { B_to_A: countTag("A", "fromB"), B_to_C: countTag("C", "fromB"), B_to_D: countTag("D", "fromB"), of: 20 };

  // ── S1c spoof: E connects to B under its own identity, signs gossip as A ──
  const { createLibp2p } = await import("libp2p");
  const { tcp } = await import("@libp2p/tcp");
  const { noise } = await import("@chainsafe/libp2p-noise");
  const { yamux } = await import("@chainsafe/libp2p-yamux");
  const { gossipsub } = await import("@chainsafe/libp2p-gossipsub");
  const { identify } = await import("@libp2p/identify");
  const { publicKeyToProtobuf } = await import("@libp2p/crypto/keys");
  const { peerIdFromString } = await import("@libp2p/peer-id");
  const E = await createLibp2p({
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()], connectionEncrypters: [noise()], streamMuxers: [yamux()],
    services: { identify: identify(), pubsub: gossipsub({ allowPublishToZeroTopicPeers: true, emitSelf: false }) },
  });
  await E.start();
  const keyA = await deriveP2pPrivateKey(ids.A);
  E.services.pubsub.publishConfig = { type: 0, author: peerIdFromString(peer.A), key: publicKeyToProtobuf(keyA.publicKey), privateKey: keyA };
  E.services.pubsub.subscribe("tip/consensus");
  await E.dial((await import("@multiformats/multiaddr")).multiaddr(addr("B")));
  await sleep(3000);
  const before = got.B.length;
  for (let i = 0; i < 10; i++) { try { await E.services.pubsub.publish("tip/consensus", Buffer.from(`spoof-${i}`)); } catch (_e) { /* no peers */ } await sleep(30); }
  await sleep(2500);
  report.S1c_spoof = { accepted_at_B: countTag("B", "spoof"), forwarded_to_C: countTag("C", "spoof"), forwarded_to_D: countTag("D", "spoof"), of: 10, B_messages_during: got.B.length - before };
  // ── S1f seen-cache: the same signed message, unauthenticated copy first ──
  // E delivers message M (a genuine A-signed message) to B first; B ignores it.
  // Then C, an authorized neighbor, delivers the very same bytes. B must still
  // accept M: the ignored copy must not have used up M's dedup slot.
  {
    const GS = path.resolve(__dirname, "../../../node_modules/@chainsafe/libp2p-gossipsub/dist/src/utils");
    const { buildRawMessage } = await import("file://" + path.join(GS, "buildRawMessage.js"));
    const { createGossipRpc } = await import("file://" + path.join(GS, "create-gossip-rpc.js"));
    const data = Buffer.from("seen-genuine");
    const { raw } = await buildRawMessage(E.services.pubsub.publishConfig, "tip/consensus", data, data);
    E.services.pubsub.sendRpc(peer.B, createGossipRpc([raw]));
    await sleep(700);
    const ignoredFirst = !got.B.includes("seen-genuine");
    nets.C.node.services.pubsub.sendRpc(peer.B, createGossipRpc([raw]));
    await sleep(1200);
    report.S1f_seen_cache = { unauthenticated_copy_ignored: ignoredFirst, genuine_copy_accepted_after: got.B.filter((m) => m === "seen-genuine").length };
  }
  await E.stop();

  // ── S1e handshake replay ──
  // G connects to A with its own key and offers only v1. A must not send it a
  // v1 handshake (G is no registered node); if anything is captured, D must
  // refuse it: the peer id is not A's.
  {
    const { encode, decode } = require(path.join(SRC, "network", "proto"));
    const G = await createLibp2p({
      addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
      transports: [tcp()], connectionEncrypters: [noise()], streamMuxers: [yamux()],
      services: { identify: identify() },
    });
    let captured = null;
    await G.handle("/tip/handshake/1.0.0", async ({ stream }) => {
      for await (const chunk of stream.source) { captured = Buffer.from(chunk.subarray()); break; }
      try { await stream.close(); } catch (_e) { /* ignore */ }
    }, { runOnLimitedConnection: true });
    await G.start();
    const { multiaddr } = await import("@multiformats/multiaddr");
    await G.dial(multiaddr(addr("A")));
    await waitFor(() => captured !== null, 8000);
    let replayAuthorizedAtD = false;
    if (captured) {
      try {
        const s = await G.dialProtocol(multiaddr(addr("D")), "/tip/handshake/1.0.0");
        await s.sink([captured]);
        await sleep(1500);
        replayAuthorizedAtD = Object.entries(nets.D.authorizedPeers()).some(([p, n]) => n === ids.A && p === G.peerId.toString());
      } catch (_e) { /* refused */ }
    }
    report.S1e_replay_probe = { captured: !!captured, replay_authorized_at_D: replayAuthorizedAtD };
    void encode; void decode;
    await G.stop();
  }

  // ── S1g duplicate connection: while A is authorized at B, a second
  // connection on A's (derivable) peer id must be refused, and A's link kept.
  {
    const { multiaddr } = await import("@multiformats/multiaddr");
    const keyA2 = await deriveP2pPrivateKey(ids.A);
    const F2 = await createLibp2p({
      privateKey: keyA2, addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
      transports: [tcp()], connectionEncrypters: [noise()], streamMuxers: [yamux()],
      services: { identify: identify(), pubsub: gossipsub({ allowPublishToZeroTopicPeers: true }) },
    });
    await F2.start();
    const discBefore = nets.B.metrics().disconnects;
    let dialed = true;
    try { await F2.dial(multiaddr(addr("B"))); } catch (_e) { dialed = false; }
    await sleep(1500);
    let accepted = 0;
    if (dialed) {
      F2.services.pubsub.subscribe("tip/consensus");
      await sleep(1000);
      for (let i = 0; i < 5; i++) { try { await F2.services.pubsub.publish("tip/consensus", Buffer.from(`dup-${i}`)); } catch (_e) { /* no peers */ } }
      await sleep(1500);
      accepted = countTag("B", "dup");
    }
    report.S1g_duplicate_connection = {
      dial_succeeded: dialed, accepted_at_B: accepted,
      A_still_authorized_at_B: Object.keys(nets.B.authorizedPeers()).includes(peer.A),
      B_disconnects_during: nets.B.metrics().disconnects - discBefore,
      B_duplicate_denied: nets.B.metrics().duplicate_connections_denied,
    };
    await F2.stop();
  }

  // ── S1h junk frame: a stranger sends a junk v2 Hello to B; only the
  // stranger's own connection may close, never A's link.
  {
    const { multiaddr } = await import("@multiformats/multiaddr");
    const H = await createLibp2p({
      addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
      transports: [tcp()], connectionEncrypters: [noise()], streamMuxers: [yamux()],
      services: { identify: identify() },
    });
    await H.start();
    const discBefore = nets.B.metrics().disconnects;
    try {
      const st = await H.dialProtocol(multiaddr(addr("B")), "/tip/handshake/2.0.0");
      await st.sink([Buffer.from([0, 0, 0, 4, 1, 2, 3, 4])]);
    } catch (_e) { /* refused */ }
    await sleep(1500);
    report.S1h_junk_frame = {
      A_still_authorized_at_B: Object.keys(nets.B.authorizedPeers()).includes(peer.A),
      A_link_disconnects: (nets.B.metrics().disconnects_by_peer || {})[ids.A] || 0,
      B_disconnects_during: nets.B.metrics().disconnects - discBefore,
    };
    await H.stop();
  }

  // ── S1d reauth: A leaves; within the grace window F presents A's peer id ──
  await nets.A.stop();
  await waitFor(() => !Object.keys(nets.B.authorizedPeers()).includes(peer.A), 10000);
  const F = await createLibp2p({
    privateKey: keyA,
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0"] },
    transports: [tcp()], connectionEncrypters: [noise()], streamMuxers: [yamux()],
    services: { identify: identify() },
  });
  await F.start();
  await F.dial((await import("@multiformats/multiaddr")).multiaddr(addr("B")));
  await sleep(4000);
  const authAtB = nets.B.authorizedPeers();
  report.S1d_reauth = { impersonator_authorized_as_A: authAtB[peer.A] === ids.A, fast_reauths_at_B: nets.B.metrics().fast_reauths };
  await F.stop();

  report.relay_metrics = Object.fromEntries(names.filter((n) => n !== "A").map((n) => [n, {
    gossip_relayed: nets[n].metrics().gossip_relayed, gossip_unauthorized_source_ignored: nets[n].metrics().gossip_unauthorized_source_ignored,
  }]));
  for (const n of ["B", "C", "D"]) { try { await nets[n].stop(); } catch (_e) { /* ignore */ } }
  // Expected behaviour from 2.9.21 on. A failed expectation exits 1.
  const failures = [];
  const expect = (ok, what) => { if (!ok) failures.push(what); };
  expect(report.S1a_relay.A_to_C === 20 && report.S1a_relay.A_to_D === 20 && report.S1a_relay.C_to_A === 20, "relay: every message crosses the missing links");
  expect(report.S1b_control.B_to_A === 20 && report.S1b_control.B_to_C === 20 && report.S1b_control.B_to_D === 20, "control: direct delivery intact");
  expect(report.S1c_spoof.accepted_at_B === 0 && report.S1c_spoof.forwarded_to_C === 0 && report.S1c_spoof.forwarded_to_D === 0, "spoof: nothing from an unauthenticated connection is accepted or forwarded");
  expect(report.S1d_reauth.impersonator_authorized_as_A === false, "reauth: a reconnect without the handshake is never authorized");
  expect(report.S1g_duplicate_connection.accepted_at_B === 0 && report.S1g_duplicate_connection.A_still_authorized_at_B && report.S1g_duplicate_connection.B_duplicate_denied >= 1, "duplicate connection: a second connection on an authorized peer id is refused and A keeps its link");
  expect(report.S1h_junk_frame.A_still_authorized_at_B && report.S1h_junk_frame.A_link_disconnects === 0, "junk frame: a stranger's junk handshake never cuts A's link");
  // From the secret-keys release a node never sends its v1 hello to a peer id
  // that is not a registered node's, so usually nothing is captured at all.
  expect(report.S1e_replay_probe.replay_authorized_at_D === false, "replay: a captured handshake does not authorize anyone else");
  expect(report.S1f_seen_cache.unauthenticated_copy_ignored && report.S1f_seen_cache.genuine_copy_accepted_after === 1, "seen-cache: an ignored copy does not block the genuine one");
  // A relayed copy can occasionally beat a direct one under load, so allow a
  // little slack; the point is that relay traffic tracks the missing links.
  expect(report.relay_metrics.B.gossip_relayed <= 2, "relay only when needed: the hub, linked to everyone, relays (almost) nothing");
  expect(report.relay_metrics.D.gossip_relayed >= 20 && report.relay_metrics.D.gossip_relayed <= 24, "relay only when needed: D relays the 20 messages from unlinked A and little else");
  report.failures = failures;
  console.log(JSON.stringify(report, null, 2));
  process.exit(failures.length ? 1 : 0);
}

main().catch((e) => { console.error("SIM FAILED:", e); process.exit(1); });
