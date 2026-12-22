/**
 * @file tests/consensus/anti-entropy.test.js
 * @description §28 anti-entropy reconciliation tests.
 *
 * Covers:
 *   1. `checkAndReconcile` decision logic — self behind vs ahead vs equal
 *      vs divergent; correct syncFromPeer invocation on behind; no pull
 *      on ahead/equal; divergence metric + WARN on equal-round-different-root
 *   2. `_handleIncomingSyncStatus` server-side — replies with correct
 *      state payload; round-trip through proto; error isolation
 *   3. `queryPeer` client-side — round-trips via a fake stream; timeout
 *      path increments peer_rpc_timeouts; decode error increments
 *      peer_rpc_failures; null return on network unavailable
 *   4. `getStatus` — REST-endpoint feed shape; in_sync aggregation
 *      matches per-peer comparison
 *   5. Background loop — start/stop semantics, queries all authorized
 *      peers per cycle, stops cleanly mid-cycle
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { nowMs, nowIso, toIso } = require("../../../shared/time");

const path = require("path");
const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { initCrypto } = require(path.join(SHARED, "crypto"));
const { createAntiEntropy } = require(path.join(SRC, "consensus", "anti-entropy"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));
const { createStreamPair } = require("../helpers/stream-pair");
const { CONSENSUS } = require(path.join(SHARED, "protocol-constants"));

beforeAll(async () => {
  await initCrypto();
  await loadTypes();
});

// ── Test harness ─────────────────────────────────────────────────────────

function silentLog() {
  return { info: () => { }, debug: () => { }, warn: () => { }, error: () => { }, notice: () => { } };
}

function fakeNetwork({ authorized = {}, openStreamImpl, handleImpl } = {}) {
  return {
    authorizedPeers: () => ({ ...authorized }),
    openStream: openStreamImpl || (async () => { throw new Error("no openStream"); }),
    handle: handleImpl || (async () => { }),
  };
}

function fakeSyncHandler({ syncImpl } = {}) {
  const calls = [];
  return {
    syncFromPeer: async (peerId, opts) => {
      calls.push({ peerId, opts });
      if (syncImpl) return syncImpl(peerId, opts);
      return { imported: 0, fromRound: 0, toRound: 0, peerLatestRound: 0 };
    },
    _calls: calls,
  };
}

function selfState({
  round = 10,
  committed_round = 10,
  consensus_index = 5,
  state_merkle_root = "aabbcc",
  txs_merkle_root = "ddeeff",
  cert_merkle_root = "112233",
} = {}) {
  return { round, committed_round, consensus_index, state_merkle_root, txs_merkle_root, cert_merkle_root };
}

function peerStatus({
  node_id = "tip://node/peer",
  round = 10,
  committed_round = 10,
  consensus_index = 5,
  state_merkle_root = "aabbcc",
  txs_merkle_root = "ddeeff",
  cert_merkle_root = "112233",
  join_state = "ready",
  checked_at = nowMs(),
} = {}) {
  return { node_id, round, committed_round, consensus_index, state_merkle_root, txs_merkle_root, cert_merkle_root, join_state, checked_at };
}

// ═══════════════════════════════════════════════════════════════════════════
// checkAndReconcile decision logic
// ═══════════════════════════════════════════════════════════════════════════
describe("checkAndReconcile", () => {
  test("self behind peer → pulls gap via syncFromPeer with correct fromRound", async () => {
    const sync = fakeSyncHandler();
    const ae = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: sync,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 5 }),
      log: silentLog(),
    });

    const result = await ae.checkAndReconcile("peer-id", peerStatus({ committed_round: 12 }), selfState({ committed_round: 5 }));

    expect(result).toBe("behind");
    expect(sync._calls).toHaveLength(1);
    expect(sync._calls[0]).toEqual({ peerId: "peer-id", opts: { fromRound: 6 } });
    expect(ae.stats().metrics.gaps_pulled).toBe(1);
  });

  test("self ahead of peer → no pull, returns 'ahead'", async () => {
    const sync = fakeSyncHandler();
    const ae = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: sync,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 20 }),
      log: silentLog(),
    });

    const result = await ae.checkAndReconcile("peer-id", peerStatus({ committed_round: 15 }), selfState({ committed_round: 20 }));

    expect(result).toBe("ahead");
    expect(sync._calls).toHaveLength(0);
  });

  test("equal round + equal root → 'equal', no divergence metric", async () => {
    const sync = fakeSyncHandler();
    const ae = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: sync,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });

    const result = await ae.checkAndReconcile("peer-id", peerStatus(), selfState());

    expect(result).toBe("equal");
    expect(sync._calls).toHaveLength(0);
    expect(ae.stats().metrics.consensus_divergence_total).toBe(0);
  });

  test("equal round + DIFFERENT root → 'divergent', increments divergence metric, no pull", async () => {
    const sync = fakeSyncHandler();
    const warnMsgs = [];
    const ae = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: sync,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ state_merkle_root: "aaaaaa" }),
      log: { info: () => { }, debug: () => { }, warn: (msg) => warnMsgs.push(msg) },
    });

    const result = await ae.checkAndReconcile(
      "peer-id",
      peerStatus({ state_merkle_root: "bbbbbb" }),
      selfState({ state_merkle_root: "aaaaaa" })
    );

    expect(result).toBe("divergent");
    expect(sync._calls).toHaveLength(0);  // CRITICAL: never auto-resolve
    expect(ae.stats().metrics.consensus_divergence_total).toBe(1);
    expect(warnMsgs.some(m => m.includes("DIVERGENCE"))).toBe(true);
  });

  test("divergence requires BOTH roots non-empty — missing root → 'equal'", async () => {
    // Early in a node's life (no commits yet) roots are empty strings.
    // We shouldn't false-positive as divergence when we simply haven't
    // committed anything.
    const ae = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ state_merkle_root: "" }),
      log: silentLog(),
    });

    const result = await ae.checkAndReconcile(
      "peer-id",
      peerStatus({ state_merkle_root: "bbbbbb", committed_round: 10 }),
      selfState({ state_merkle_root: "", committed_round: 10 })
    );

    expect(result).toBe("equal");
    expect(ae.stats().metrics.consensus_divergence_total).toBe(0);
  });

  test("syncFromPeer throw on behind → returns 'pull_failed', doesn't crash loop", async () => {
    const sync = fakeSyncHandler({ syncImpl: async () => { throw new Error("stream refused"); } });
    const ae = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: sync,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 5 }),
      log: silentLog(),
    });

    const result = await ae.checkAndReconcile("peer-id", peerStatus({ committed_round: 12 }), selfState({ committed_round: 5 }));
    expect(result).toBe("pull_failed");
    expect(ae.stats().metrics.gaps_pulled).toBe(0);
  });

  test("null peerStatus → 'ahead' (conservative no-op)", async () => {
    const sync = fakeSyncHandler();
    const ae = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: sync,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });

    const result = await ae.checkAndReconcile("peer-id", null, selfState());
    expect(result).toBe("ahead");
    expect(sync._calls).toHaveLength(0);
  });

  test("stores latest status in per-peer cache keyed by node_id", async () => {
    const ae = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });

    await ae.checkAndReconcile("peer-id", peerStatus({ node_id: "tip://node/A", committed_round: 9 }), selfState());
    const status = ae.getStatus();
    expect(status.peers).toHaveLength(1);
    expect(status.peers[0].node_id).toBe("tip://node/A");
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// _handleIncomingSyncStatus — server-side proto round-trip
// ═══════════════════════════════════════════════════════════════════════════
describe("_handleIncomingSyncStatus (server)", () => {
  test("replies with current state from getConsensusState", async () => {
    const { loadTypes, encode, decode } = require(path.join(SRC, "network", "proto"));
    await loadTypes();

    const ae = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/server",
      getConsensusState: () => selfState({
        round: 42,
        committed_round: 40,
        consensus_index: 20,
        state_merkle_root: "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
      }),
      log: silentLog(),
    });

    const { client, server } = createStreamPair();
    const handlerPromise = ae._handleIncomingSyncStatus({ stream: server });

    // Send the (empty) request.
    await client.sink((async function* () {
      yield encode("SyncStatusRequest", {});
    })());

    // Collect response.
    const chunks = [];
    for await (const chunk of client.source) chunks.push(chunk);
    await handlerPromise;

    const decoded = decode("SyncStatusResponse", Buffer.concat(chunks));
    expect(decoded.nodeId).toBe("tip://node/server");
    expect(Number(decoded.round)).toBe(42);
    expect(Number(decoded.committedRound)).toBe(40);
    expect(Number(decoded.consensusIndex)).toBe(20);
    expect(Buffer.from(decoded.stateMerkleRoot).toString("hex")).toBe("aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899");
  });

  test("rejects unauthorized peer — gate closes stream + metric", async () => {
    // Server should only serve sync-status to peers that completed TIP
    // handshake. An unauthorized caller (TCP-connected but not handshook)
    // gets the stream closed with no response body.
    const ae = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/server",
      getConsensusState: () => selfState(),
      isAuthorizedPeer: (_peerId) => false,
      log: silentLog(),
    });

    let closed = false;
    const stream = {
      sink: async () => { },
      source: (async function* () { /* peer never writes */ })(),
      close: async () => { closed = true; },
    };
    const connection = { remotePeer: { toString: () => "unauthorized-peer-id" } };

    await ae._handleIncomingSyncStatus({ stream, connection });
    expect(closed).toBe(true);
    expect(ae.stats().metrics.peer_unauthorized_inbound).toBe(1);
  });

  test("authorized peer passes the gate and gets a reply", async () => {
    const { loadTypes, encode, decode } = require(path.join(SRC, "network", "proto"));
    await loadTypes();

    const ae = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/server",
      getConsensusState: () => selfState({ round: 99, committed_round: 99 }),
      isAuthorizedPeer: (peerId) => peerId === "authorized-peer",
      log: silentLog(),
    });

    const { client, server } = createStreamPair();
    const connection = { remotePeer: { toString: () => "authorized-peer" } };
    const handlerPromise = ae._handleIncomingSyncStatus({ stream: server, connection });

    await client.sink((async function* () {
      yield encode("SyncStatusRequest", {});
    })());

    const chunks = [];
    for await (const chunk of client.source) chunks.push(chunk);
    await handlerPromise;

    const decoded = decode("SyncStatusResponse", Buffer.concat(chunks));
    expect(Number(decoded.round)).toBe(99);
    expect(ae.stats().metrics.peer_unauthorized_inbound).toBe(0);
  });

  test("gate opens when isAuthorizedPeer not wired (no-op for tests without gate)", async () => {
    // Backward-compat: if no authorizer is passed, every caller is served
    // (matches prior behavior). This lets unit tests that build streams
    // directly keep working without boilerplate.
    const { loadTypes, encode } = require(path.join(SRC, "network", "proto"));
    await loadTypes();

    const ae = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/server",
      getConsensusState: () => selfState(),
      // no isAuthorizedPeer
      log: silentLog(),
    });

    const { client, server } = createStreamPair();
    const handlerPromise = ae._handleIncomingSyncStatus({ stream: server, connection: {} });

    await client.sink((async function* () {
      yield encode("SyncStatusRequest", {});
    })());

    const chunks = [];
    for await (const chunk of client.source) chunks.push(chunk);
    await handlerPromise;

    expect(chunks.length).toBeGreaterThan(0);
    expect(ae.stats().metrics.peer_unauthorized_inbound).toBe(0);
  });

  test("handler doesn't throw on malformed request — catches internally", async () => {
    const ae = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/server",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });

    const brokenStream = {
      source: (async function* () { throw new Error("boom"); })(),
      sink: async () => { },
      close: async () => { },
    };

    await expect(ae._handleIncomingSyncStatus({ stream: brokenStream })).resolves.not.toThrow();
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// queryPeer — client-side round-trip via fake stream
// ═══════════════════════════════════════════════════════════════════════════
describe("queryPeer (client)", () => {
  test("round-trips request → response and parses fields correctly", async () => {
    // Build a fake network where openStream returns one side of a pair
    // wired to a server-side handler running in parallel.
    const { client, server } = createStreamPair();

    // Server: replies with a canned SyncStatusResponse.
    const serverAE = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/server",
      getConsensusState: () => selfState({ round: 77, committed_round: 75, state_merkle_root: "deadbeef" }),
      log: silentLog(),
    });
    const serverPromise = serverAE._handleIncomingSyncStatus({ stream: server });

    // Client: queryPeer with openStream returning the client half.
    // Peer must be in authorized map so identity check passes.
    const clientAE = createAntiEntropy({
      network: fakeNetwork({
        authorized: { "peer-id": "tip://node/server" },
        openStreamImpl: async () => client,
      }),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/client",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });

    const status = await clientAE.queryPeer("peer-id");
    await serverPromise;

    expect(status).not.toBeNull();
    expect(status.node_id).toBe("tip://node/server");
    expect(status.round).toBe(77);
    expect(status.committed_round).toBe(75);
    expect(status.state_merkle_root).toBe("deadbeef");
    expect(typeof status.checked_at).toBe("number");
  });

  test("returns null + increments peer_rpc_failures on openStream throw", async () => {
    const ae = createAntiEntropy({
      network: fakeNetwork({ openStreamImpl: async () => { throw new Error("dial failed"); } }),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/client",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });
    const status = await ae.queryPeer("peer-id");
    expect(status).toBeNull();
    expect(ae.stats().metrics.peer_rpc_failures).toBe(1);
  });

  test("returns null when network has no openStream", async () => {
    const ae = createAntiEntropy({
      network: { authorizedPeers: () => ({}) },  // no openStream method
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/client",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });
    expect(await ae.queryPeer("peer-id")).toBeNull();
  });

  test("metric counts the attempt regardless of success", async () => {
    const ae = createAntiEntropy({
      network: fakeNetwork({ openStreamImpl: async () => { throw new Error("x"); } }),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/client",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });
    await ae.queryPeer("p1");
    await ae.queryPeer("p2");
    expect(ae.stats().metrics.peers_queried).toBe(2);
  });

  test("real timeout fires when peer accepts stream but never replies", async () => {
    // Build a stream whose source never yields and never closes — simulating
    // a peer that went dark after accepting the stream. queryPeer's setTimeout
    // must tear down the stream, increment peer_rpc_timeouts, and return null.
    const hangingStream = {
      _closed: false,
      sink: async (_src) => {
        // Consume the request silently but never respond.
        for await (const _ of _src) { /* drain request */ }
      },
      source: (async function* () {
        // Hang forever unless closed. Use a long-interval poll that the
        // timeout can interrupt via close().
        await new Promise((resolve) => {
          const check = setInterval(() => {
            if (hangingStream._closed) { clearInterval(check); resolve(); }
          }, 10);
        });
      })(),
      close: () => { hangingStream._closed = true; },
    };

    // Override the peer-timeout to a short value so the test runs fast.
    // Runs at the real default (10s, sized for bloated links), so the test gets its own budget.
    const ae = createAntiEntropy({
      network: fakeNetwork({ openStreamImpl: async () => hangingStream }),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/client",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });

    const started = nowMs();
    const status = await ae.queryPeer("peer-id");
    const elapsed = nowMs() - started;

    expect(status).toBeNull();
    expect(ae.stats().metrics.peer_rpc_timeouts).toBe(1);
    expect(ae.stats().metrics.peer_rpc_failures).toBe(0);
    // Sanity: the timeout actually triggered (not an instant error).
    expect(elapsed).toBeGreaterThanOrEqual(500);
  }, 20_000);

  test("identity mismatch: peer claims wrong node_id → rejected, increments peer_identity_mismatch", async () => {
    const { encode } = require(path.join(SRC, "network", "proto"));
    // Server replies with a DIFFERENT node_id than the one we authorized.
    const mockStream = {
      sink: async (src) => { for await (const _ of src) { /* drain */ } },
      source: (async function* () {
        yield encode("SyncStatusResponse", {
          nodeId: "tip://node/IMPOSTER",
          round: 10,
          committedRound: 10,
          consensusIndex: 5,
          stateMerkleRoot: Buffer.alloc(0),
          txsMerkleRoot: Buffer.alloc(0),
          certMerkleRoot: Buffer.alloc(0),
        });
      })(),
      close: () => { },
    };

    const ae = createAntiEntropy({
      network: fakeNetwork({
        authorized: { "peer-libp2p-id": "tip://node/HONEST" },  // we authorized HONEST
        openStreamImpl: async () => mockStream,
      }),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/client",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });

    const status = await ae.queryPeer("peer-libp2p-id");
    expect(status).toBeNull();
    expect(ae.stats().metrics.peer_identity_mismatch).toBe(1);
  }, 20_000);

  test("identity match: peer claims correct node_id → accepted", async () => {
    const { encode } = require(path.join(SRC, "network", "proto"));
    const mockStream = {
      sink: async (src) => { for await (const _ of src) { /* drain */ } },
      source: (async function* () {
        yield encode("SyncStatusResponse", {
          nodeId: "tip://node/HONEST",
          round: 10,
          committedRound: 10,
          consensusIndex: 5,
          stateMerkleRoot: Buffer.alloc(0),
          txsMerkleRoot: Buffer.alloc(0),
          certMerkleRoot: Buffer.alloc(0),
        });
      })(),
      close: () => { },
    };

    const ae = createAntiEntropy({
      network: fakeNetwork({
        authorized: { "peer-libp2p-id": "tip://node/HONEST" },
        openStreamImpl: async () => mockStream,
      }),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/client",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });

    const status = await ae.queryPeer("peer-libp2p-id");
    expect(status).not.toBeNull();
    expect(status.node_id).toBe("tip://node/HONEST");
    expect(ae.stats().metrics.peer_identity_mismatch).toBe(0);
  });

  test("peer NOT in authorized map at query time → rejected (race-safety)", async () => {
    // Covers the race between _runOnce's peer-list snapshot and the actual
    // query: if the peer got deauthorized in between (disconnect, revoke),
    // we must NOT cache their response. Also covers caller-bug case where
    // someone passes an unauthorized peerId directly. Both paths reach
    // queryPeer with expectedNodeId empty.
    const { encode } = require(path.join(SRC, "network", "proto"));
    const mockStream = {
      sink: async (src) => { for await (const _ of src) { /* drain */ } },
      source: (async function* () {
        yield encode("SyncStatusResponse", {
          nodeId: "tip://node/unknown",
          round: 10,
          committedRound: 10,
          consensusIndex: 5,
          stateMerkleRoot: Buffer.alloc(0),
          txsMerkleRoot: Buffer.alloc(0),
          certMerkleRoot: Buffer.alloc(0),
        });
      })(),
      close: () => { },
    };

    const ae = createAntiEntropy({
      network: fakeNetwork({
        authorized: {},  // no entry for this peer — race or caller bug
        openStreamImpl: async () => mockStream,
      }),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/client",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });

    const status = await ae.queryPeer("peer-libp2p-id");
    expect(status).toBeNull();
    expect(ae.stats().metrics.peer_unauthorized_query).toBe(1);
    expect(ae.stats().metrics.peer_identity_mismatch).toBe(0);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// getStatus — REST endpoint feed shape
// ═══════════════════════════════════════════════════════════════════════════
describe("getStatus (REST feed)", () => {
  test("empty peer list returns in_sync=false (no data to verify)", () => {
    const ae = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });
    const s = ae.getStatus();
    expect(s.peers).toHaveLength(0);
    expect(s.in_sync).toBe(false);
    expect(s.self.node_id).toBe("tip://node/self");
  });

  test("in_sync=true when every peer matches self on both round and root", async () => {
    const ae = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });

    await ae.checkAndReconcile("p1", peerStatus({ node_id: "tip://node/A" }), selfState());
    await ae.checkAndReconcile("p2", peerStatus({ node_id: "tip://node/B" }), selfState());

    const s = ae.getStatus();
    expect(s.peers).toHaveLength(2);
    expect(s.peers.every(p => p.in_sync)).toBe(true);
    expect(s.in_sync).toBe(true);
  });

  test("in_sync=false if ANY peer diverges", async () => {
    const ae = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });

    await ae.checkAndReconcile("p1", peerStatus({ node_id: "tip://node/A" }), selfState());
    await ae.checkAndReconcile("p2", peerStatus({ node_id: "tip://node/B", state_merkle_root: "xxxxxx" }), selfState());

    const s = ae.getStatus();
    const a = s.peers.find(p => p.node_id === "tip://node/A");
    const b = s.peers.find(p => p.node_id === "tip://node/B");
    expect(a.in_sync).toBe(true);
    expect(b.in_sync).toBe(false);
    expect(s.in_sync).toBe(false);
  });

  test("each peer entry carries round, committed_round, state_merkle_root, checked_at", async () => {
    const ae = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });

    await ae.checkAndReconcile("p1", peerStatus({ node_id: "tip://node/A", round: 50, committed_round: 48, consensus_index: 30 }), selfState());

    const s = ae.getStatus();
    const a = s.peers[0];
    expect(a).toMatchObject({
      node_id: "tip://node/A",
      round: 50,
      committed_round: 48,
      consensus_index: 30,
    });
    expect(typeof a.checked_at).toBe("number");
    expect(a.checked_at).toBeGreaterThan(1735689600000); // 2025-01-01 UTC
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// registerProtocol — idempotency + no-op on missing handle
// ═══════════════════════════════════════════════════════════════════════════
describe("registerProtocol", () => {
  test("no-op when network has no handle function", async () => {
    const ae = createAntiEntropy({
      network: { authorizedPeers: () => ({}), openStream: async () => { } },
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });
    await expect(ae.registerProtocol()).resolves.toBeUndefined();
  });

  test("idempotent — calling twice only registers once", async () => {
    const calls = [];
    const ae = createAntiEntropy({
      network: {
        authorizedPeers: () => ({}),
        openStream: async () => { },
        handle: async (protocol) => { calls.push(protocol); },
      },
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });
    await ae.registerProtocol();
    await ae.registerProtocol();
    expect(calls).toHaveLength(1);
    expect(calls[0]).toBe("/tip/sync-status/1.0.0");
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// Loop lifecycle — start / stop / mid-cycle interrupt
// ═══════════════════════════════════════════════════════════════════════════
describe("start/stop", () => {
  test("stop() clears the timer — loops_run stops incrementing", async () => {
    const ae = createAntiEntropy({
      network: fakeNetwork(),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });

    await ae.start();
    ae.stop();
    const before = ae.stats().metrics.loops_run;
    await new Promise(r => setTimeout(r, 50));
    expect(ae.stats().metrics.loops_run).toBe(before);
  });

  test("parallel peer queries: slow peer does NOT block fast peers", async () => {
    // The full cycle should take ~max(slowest peer, interval), not sum of
    // all peers. A 600ms peer + three 10ms peers should complete in
    // ~600ms, not ~630ms — AND critically, the fast peers' cache entries
    // must land well before the slow peer finishes.
    const { encode } = require(path.join(SRC, "network", "proto"));

    const authorized = {
      "libp2p-fast-A": "tip://node/FAST-A",
      "libp2p-fast-B": "tip://node/FAST-B",
      "libp2p-fast-C": "tip://node/FAST-C",
      "libp2p-slow": "tip://node/SLOW",
    };

    const openStreamImpl = async (peerId) => {
      const tipId = authorized[peerId];
      const delayMs = peerId === "libp2p-slow" ? 400 : 5;
      return {
        sink: async (src) => { for await (const _ of src) { /* drain */ } },
        source: (async function* () {
          await new Promise(r => setTimeout(r, delayMs));
          yield encode("SyncStatusResponse", {
            nodeId: tipId,
            round: 10,
            committedRound: 10,
            consensusIndex: 5,
            stateMerkleRoot: Buffer.from("aabbcc", "hex"),
            txsMerkleRoot: Buffer.alloc(0),
            certMerkleRoot: Buffer.alloc(0),
          });
        })(),
        close: () => { },
      };
    };

    const ae = createAntiEntropy({
      network: fakeNetwork({ authorized, openStreamImpl }),
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 10, state_merkle_root: "aabbcc" }),
      log: silentLog(),
    });

    await ae.registerProtocol();

    // Fire all probes in parallel (mirrors what _runOnce does now) and
    // check timing + completion together.
    const selfS = selfState({ committed_round: 10, state_merkle_root: "aabbcc" });
    const startedAt = nowMs();

    await Promise.all(Object.keys(authorized).map(async (peerId) => {
      const status = await ae.queryPeer(peerId);
      if (status) await ae.checkAndReconcile(peerId, status, selfS);
    }));

    const elapsed = nowMs() - startedAt;

    // All 4 peers cached.
    const s = ae.getStatus();
    expect(s.peers).toHaveLength(4);

    // Critical timing assertion: total time should be close to the slow
    // peer's 400ms, not the sum (400 + 3*5 = 415ms).  The key test is
    // that elapsed is well under the SERIAL worst case — i.e. not so
    // much longer than 400 that fast peers were queued behind the slow
    // one. 700ms bound is generous; observed ~405-430ms in practice.
    expect(elapsed).toBeLessThan(700);
    // A 400ms timer can read 399 on the millisecond clock; the fast peers answer at 5ms.
    expect(elapsed).toBeGreaterThanOrEqual(390);  // slow peer did fire

    // Sanity: every fast peer is in_sync (matches self).
    expect(s.peers.filter(p => p.in_sync)).toHaveLength(4);
  }, 3000);

  test("_runOnce integration: one cycle probes every authorized peer and populates _lastStatus", async () => {
    // Three authorized peers. Each responds with its own sync status.
    // After one cycle:
    //   - queryPeer fires 3x
    //   - checkAndReconcile runs 3x
    //   - _lastStatus has 3 entries keyed by TIP node_id
    //   - getStatus().peers reflects all three
    const { encode } = require(path.join(SRC, "network", "proto"));

    const authorized = {
      "libp2p-A": "tip://node/A",
      "libp2p-B": "tip://node/B",
      "libp2p-C": "tip://node/C",
    };

    const responsesByPeer = {
      "libp2p-A": { nodeId: "tip://node/A", round: 10, committedRound: 10, consensusIndex: 5 },
      "libp2p-B": { nodeId: "tip://node/B", round: 12, committedRound: 12, consensusIndex: 6 },  // ahead
      "libp2p-C": { nodeId: "tip://node/C", round: 10, committedRound: 10, consensusIndex: 5 },
    };

    const openedPeers = [];
    const openStreamImpl = async (peerId) => {
      openedPeers.push(peerId);
      const r = responsesByPeer[peerId];
      return {
        sink: async (src) => { for await (const _ of src) { /* drain */ } },
        source: (async function* () {
          yield encode("SyncStatusResponse", {
            nodeId: r.nodeId,
            round: r.round,
            committedRound: r.committedRound,
            consensusIndex: r.consensusIndex,
            stateMerkleRoot: Buffer.from("aabbcc", "hex"),
            txsMerkleRoot: Buffer.alloc(0),
            certMerkleRoot: Buffer.alloc(0),
          });
        })(),
        close: () => { },
      };
    };

    const sync = fakeSyncHandler();
    const ae = createAntiEntropy({
      network: fakeNetwork({ authorized, openStreamImpl }),
      syncHandler: sync,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({
        committed_round: 10,
        state_merkle_root: "aabbcc",
      }),
      log: silentLog(),
    });

    // Don't start the background loop — manually invoke what the loop does.
    // This tests the loop body without the setTimeout complication.
    // We call start() then immediately stop() to install the protocol only,
    // then exercise via the per-peer machinery.
    await ae.registerProtocol();

    // Manually iterate peers like _runOnce does, but without waiting for timer.
    const selfS = selfState({ committed_round: 10, state_merkle_root: "aabbcc" });
    for (const peerId of Object.keys(authorized)) {
      const status = await ae.queryPeer(peerId);
      if (status) await ae.checkAndReconcile(peerId, status, selfS);
    }

    // Every authorized peer got probed.
    expect(openedPeers.sort()).toEqual(["libp2p-A", "libp2p-B", "libp2p-C"]);

    // _lastStatus populated — getStatus returns all three.
    const s = ae.getStatus();
    expect(s.peers).toHaveLength(3);
    expect(s.peers.map(p => p.node_id).sort()).toEqual(["tip://node/A", "tip://node/B", "tip://node/C"]);

    // Peer B was ahead → syncFromPeer called with fromRound = selfCommitted + 1 = 11.
    expect(sync._calls).toHaveLength(1);
    expect(sync._calls[0]).toEqual({ peerId: "libp2p-B", opts: { fromRound: 11 } });
    expect(ae.stats().metrics.gaps_pulled).toBe(1);

    // A and C matched → in_sync=true for them, B was ahead so in_sync=false (different round).
    expect(s.peers.find(p => p.node_id === "tip://node/A").in_sync).toBe(true);
    expect(s.peers.find(p => p.node_id === "tip://node/B").in_sync).toBe(false);
    expect(s.peers.find(p => p.node_id === "tip://node/C").in_sync).toBe(true);
    expect(s.in_sync).toBe(false);  // one peer out of sync → cluster not in sync
  });

  test("double start() is a no-op", async () => {
    const handleCalls = [];
    const ae = createAntiEntropy({
      network: {
        authorizedPeers: () => ({}),
        openStream: async () => { },
        handle: async (p) => { handleCalls.push(p); },
      },
      syncHandler: fakeSyncHandler(),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState(),
      log: silentLog(),
    });
    await ae.start();
    await ae.start();  // second call must not re-register or re-schedule
    ae.stop();
    expect(handleCalls).toHaveLength(1);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// #46 — snapshot fallback when syncFromPeer signals snapshot_required
// ═══════════════════════════════════════════════════════════════════════════
//
// Recovery scenario: an authorized peer drifts past gc_depth rounds behind
// without disconnecting (slow link, paused VM, transient network). On the
// next anti-entropy cycle:
//   1. syncFromPeer({ fromRound: self+1 }) → peer prunes that range, replies
//      { snapshotRequired: true, earliestAvailableRound: N }
//   2. AE invokes snapshotHandler.requestSnapshotFromPeer(peer, { minRound })
//   3. Snapshot installs derived state + tx + commit history atomically
//   4. AE marks the install round via narwhal.exitSyncMode so round
//      production resumes at the right place
//
// Pre-#46 step 2 was missing — AE just retried cert sync forever.
//
// Required behavior of the fallback path:
//   - Suspend round production via narwhal.enterSyncMode BEFORE the install
//     starts (so consensus doesn't try to commit at the old round mid-install)
//   - Exit sync mode AFTER install with target = snapshot.round (the round
//     the install is anchored at). narwhal.exitSyncMode is round-monotonic
//     and floors via dag.getLatestRound, so passing a stale value is safe.
//   - On snapshot failure: leave node alone. Don't false-ready-claim, don't
//     loop. Next AE cycle (4s later) retries.

function fakeNarwhal({ joinState = "ready", catchUpTarget = 0 } = {}) {
  const calls = { enter: 0, exit: [], markSnapshotInstalled: [], markCaughtUp: [] };
  let _state = joinState;
  let _target = catchUpTarget;
  return {
    enterSyncMode: () => { calls.enter++; _state = "syncing"; },
    exitSyncMode: (round) => { calls.exit.push(round); _state = "ready"; _target = 0; },
    markSnapshotInstalled: (round, peerCommitted) => {
      calls.markSnapshotInstalled.push({ round, peerCommitted });
      _state = "catching_up"; _target = peerCommitted || round;
    },
    markCaughtUp: (round) => { calls.markCaughtUp.push(round); _state = "ready"; _target = 0; },
    joinState: () => _state,
    catchUpTarget: () => _target,
    _calls: calls,
  };
}

function fakeSnapshotHandler({ snapImpl } = {}) {
  const calls = [];
  return {
    requestSnapshotFromPeer: async (peerId, opts) => {
      calls.push({ peerId, opts });
      if (snapImpl) return snapImpl(peerId, opts);
      return { round: 5000, consensus_index: 42, rows_installed: 100, state_merkle_root: "deadbeef" };
    },
    _calls: calls,
  };
}

// ═══════════════════════════════════════════════════════════════════════════
// Stuck-syncing install-marker resolution (2026-07-19 wedge).
// A wiped node whose failed install leaked `in_progress:<round>` has no attested
// commit → resolveStaleInstallMarker returns "no_commit". Anti-entropy must
// escalate to a real resync, NOT call exitSyncMode (which the narwhal marker
// gate blocks → fake-ready loop forever).
// ═══════════════════════════════════════════════════════════════════════════
describe("checkAndReconcile stuck-syncing install-marker resolution", () => {
  const snapHandler = (marker) => ({ resolveStaleInstallMarker: async () => marker });
  const escalated = (warns) => warns.some(m => /state inconsistent.*snapshot resync/i.test(m));

  async function runBehindStateMatch(marker) {
    const warns = [];
    const narwhal = fakeNarwhal({ joinState: "syncing" });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(),
      narwhal, snapshotHandler: snapHandler(marker),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 5, state_merkle_root: "abc" }),
      log: { info: () => { }, debug: () => { }, warn: (m) => warns.push(String(m)) },
    });
    await ae.checkAndReconcile(
      "peer-id",
      peerStatus({ committed_round: 100, state_merkle_root: "abc", join_state: "ready" }),
      selfState({ committed_round: 5, state_merkle_root: "abc" })
    );
    return { narwhal, warns };
  }

  test("no_commit marker (wiped node) → escalates to resync, not a fake-ready", async () => {
    const { warns } = await runBehindStateMatch("no_commit");
    expect(escalated(warns)).toBe(true);
  });

  test("inconsistent marker → escalates to resync", async () => {
    const { warns } = await runBehindStateMatch("inconsistent");
    expect(escalated(warns)).toBe(true);
  });

  test("no marker ('none') → normal escape via exitSyncMode, no resync escalation", async () => {
    const { narwhal, warns } = await runBehindStateMatch("none");
    expect(narwhal._calls.exit).toEqual([5]);
    expect(escalated(warns)).toBe(false);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// catching_up → ready promotion via markCaughtUp.
//
// This is the second half of the tri-state contract: after snapshot-handler
// fires markSnapshotInstalled (syncing → catching_up), AE drives the final
// promotion to ready when an authorized peer confirms our state_merkle_root
// at our current committed_round AND we've reached the snapshot's recorded
// peer head (catchUpTarget). Without this gate the joiner could "go ready"
// with a half-closed cert tail and produce certs against unreachable
// parents — same fingerprint as the round-2477→2928 zombie state.
// ═══════════════════════════════════════════════════════════════════════════
describe("checkAndReconcile catching_up → ready promotion", () => {
  test("catching_up + peer agrees on root + tail closed → fires markCaughtUp", async () => {
    const narwhal = fakeNarwhal({ joinState: "catching_up", catchUpTarget: 100 });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 100, state_merkle_root: "abc" }),
      log: silentLog(),
    });

    const result = await ae.checkAndReconcile(
      "peer-id",
      peerStatus({ committed_round: 100, state_merkle_root: "abc" }),
      selfState({ committed_round: 100, state_merkle_root: "abc" })
    );

    expect(result).toBe("equal");
    expect(narwhal._calls.markCaughtUp).toHaveLength(1);
    expect(narwhal._calls.markCaughtUp[0]).toBe(100);
    expect(narwhal.joinState()).toBe("ready");
  });

  test("catching_up + roots match but tail NOT yet closed → does NOT fire markCaughtUp", async () => {
    const narwhal = fakeNarwhal({ joinState: "catching_up", catchUpTarget: 200 });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 100, state_merkle_root: "abc" }),
      log: silentLog(),
    });

    await ae.checkAndReconcile(
      "peer-id",
      peerStatus({ committed_round: 100, state_merkle_root: "abc" }),
      selfState({ committed_round: 100, state_merkle_root: "abc" })
    );

    expect(narwhal._calls.markCaughtUp).toHaveLength(0);
    expect(narwhal.joinState()).toBe("catching_up");
  });

  test("catching_up + roots DIFFER → does NOT fire markCaughtUp (catch-up race guard skips divergence)", async () => {
    // While self is catching_up, AE-fresh state-root reflects partial mirror
    // (snapshot install or gap-sync still in flight). The catch-up race
    // guard skips divergence flagging entirely while either side isn't
    // "ready" — otherwise a fresh-DB joiner would false-halt itself
    // within seconds of restart. The promotion to "ready" still doesn't
    // fire because the path requires equal roots.
    const narwhal = fakeNarwhal({ joinState: "catching_up", catchUpTarget: 100 });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 100, state_merkle_root: "aaa" }),
      log: silentLog(),
    });

    const result = await ae.checkAndReconcile(
      "peer-id",
      peerStatus({ committed_round: 100, state_merkle_root: "bbb" }),
      selfState({ committed_round: 100, state_merkle_root: "aaa" })
    );

    expect(result).toBe("equal");  // guard suppresses divergence flagging
    expect(narwhal._calls.markCaughtUp).toHaveLength(0);  // KEY: no promotion
    expect(narwhal.joinState()).toBe("catching_up");
    expect(ae.stats().metrics.consensus_divergence_total).toBe(0);  // not counted
  });

  test("ready state ignores promotion path (no-op when already ready)", async () => {
    const narwhal = fakeNarwhal({ joinState: "ready" });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 100, state_merkle_root: "abc" }),
      log: silentLog(),
    });

    await ae.checkAndReconcile(
      "peer-id",
      peerStatus({ committed_round: 100, state_merkle_root: "abc" }),
      selfState({ committed_round: 100, state_merkle_root: "abc" })
    );

    expect(narwhal._calls.markCaughtUp).toHaveLength(0);
  });

  test("syncing state + peer agrees on root + round → exits via override (no install needed)", async () => {
    // Recovery path: enterSyncMode fired unnecessarily (peer-auth churn,
    // already-caught-up joiner). When AE confirms peer agreement, the
    // override exitSyncMode unblocks production directly. Without this
    // branch a node sits in syncing until syncWithRetry's 60-90s budget
    // exhausts and even then re-enters on the next reconnect.
    const narwhal = fakeNarwhal({ joinState: "syncing" });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 100, state_merkle_root: "abc" }),
      log: silentLog(),
    });

    await ae.checkAndReconcile(
      "peer-id",
      peerStatus({ committed_round: 100, state_merkle_root: "abc" }),
      selfState({ committed_round: 100, state_merkle_root: "abc" })
    );

    expect(narwhal._calls.markCaughtUp).toHaveLength(0);   // not the catching_up path
    expect(narwhal._calls.exit).toEqual([100]);            // override fired with peer's round
    expect(narwhal.joinState()).toBe("ready");
  });

  test("syncing state + roots DIFFER → does NOT exit (catch-up race guard skips divergence)", async () => {
    // Same race guard as catching_up: while self is in syncing state,
    // mirror is being populated atomically by snapshot install — any
    // computed state_merkle_root mid-install is partial. AE skips the
    // divergence path so a fresh-DB joiner isn't halted on its own
    // partial-state derivation.
    const narwhal = fakeNarwhal({ joinState: "syncing" });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 100, state_merkle_root: "aaa" }),
      log: silentLog(),
    });

    const result = await ae.checkAndReconcile(
      "peer-id",
      peerStatus({ committed_round: 100, state_merkle_root: "bbb" }),
      selfState({ committed_round: 100, state_merkle_root: "aaa" })
    );

    expect(result).toBe("equal");  // guard suppresses divergence flagging
    expect(narwhal._calls.exit).toHaveLength(0);
    expect(narwhal.joinState()).toBe("syncing");
  });
});

describe("#46 anti-entropy snapshot fallback", () => {
  test("snapshot_required → requests the peer's LATEST snapshot (minRound 0), not the cert horizon", async () => {
    // earliestAvailableRound is the peer's oldest surviving CERT (post-GC), a
    // different round from the snapshot's latest COMMIT. On a long-idle
    // federation the committed-round counter races ahead on empty rounds while
    // the last state-changing commit stays put, so latest_commit can be far
    // below earliestAvailableRound and the serve rejects "no commit at or after
    // round N". Requesting minRound 0 gets the peer's latest (state-current)
    // commit; ahead-peer selection + the receiver's peer_committed_round check
    // keep it safe.
    const sync = fakeSyncHandler({
      syncImpl: async () => ({ imported: 0, fromRound: 6, toRound: 6, peerLatestRound: 5000, snapshotRequired: true, earliestAvailableRound: 4500 }),
    });
    const snap = fakeSnapshotHandler();
    const narwhal = fakeNarwhal();
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: sync, snapshotHandler: snap, narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 5 }),
      log: silentLog(),
    });

    const result = await ae.checkAndReconcile("peer-id", peerStatus({ committed_round: 5000 }), selfState({ committed_round: 5 }));

    expect(result).toBe("snapshot_installed");
    expect(snap._calls).toHaveLength(1);
    expect(snap._calls[0].peerId).toBe("peer-id");
    expect(snap._calls[0].opts.minRound).toBe(0);
    expect(snap._calls[0].opts.allowRegression).toBe(false);   // only a majority-confirmed recovery may regress
  });

  test("snapshot install enters sync mode BEFORE install; promotion to ready is owned by snapshot-handler / catch-up flow, not AE", async () => {
    // AE's responsibility on success ends at "trigger the install." The
    // snapshot-handler's success path fires narwhal.markSnapshotInstalled
    // (syncing → catching_up); a later AE tick promotes to ready via
    // markCaughtUp once state-roots agree. AE must NOT call exitSyncMode
    // on success — that would bypass the catch-up gate.
    const order = [];
    const sync = fakeSyncHandler({
      syncImpl: async () => ({ imported: 0, fromRound: 6, toRound: 6, peerLatestRound: 5000, snapshotRequired: true, earliestAvailableRound: 4500 }),
    });
    const snap = {
      requestSnapshotFromPeer: async () => {
        order.push("install");
        return { round: 4900, consensus_index: 42, rows_installed: 100 };
      },
    };
    const narwhal = {
      enterSyncMode: () => order.push("enterSyncMode"),
      exitSyncMode: (round) => order.push(`exitSyncMode(${round})`),
      markSnapshotInstalled: (round) => order.push(`markSnapshotInstalled(${round})`),
      markCaughtUp: (round) => order.push(`markCaughtUp(${round})`),
    };
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: sync, snapshotHandler: snap, narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 5 }),
      log: silentLog(),
    });

    await ae.checkAndReconcile("peer-id", peerStatus({ committed_round: 5000 }), selfState({ committed_round: 5 }));

    // AE no longer calls exitSyncMode on success. The mock snapshot doesn't
    // fire markSnapshotInstalled (that's the real handler's job); so we
    // simply assert AE got as far as kicking off the install.
    expect(order).toEqual(["enterSyncMode", "install"]);
  });

  test("snapshot install also fails → no false-ready, exits sync mode at self's pre-install round", async () => {
    // Belt-and-braces for #45: if the snapshot fallback ALSO can't help
    // (e.g. peer has no commit row, network failure mid-install), AE must
    // NOT call exitSyncMode with a fake round. Either don't exit at all
    // (next cycle retries) or exit at our own current round (stay put).
    // What we MUST avoid: claiming to be "ready at round N" when we have
    // no data backing N.
    const sync = fakeSyncHandler({
      syncImpl: async () => ({ imported: 0, fromRound: 6, toRound: 6, peerLatestRound: 5000, snapshotRequired: true, earliestAvailableRound: 4500 }),
    });
    const snap = {
      requestSnapshotFromPeer: async () => { throw new Error("peer has no commit"); },
    };
    const narwhal = fakeNarwhal();
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: sync, snapshotHandler: snap, narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 5, round: 7 }),
      log: silentLog(),
    });

    const result = await ae.checkAndReconcile("peer-id", peerStatus({ committed_round: 5000 }), selfState({ committed_round: 5, round: 7 }));

    expect(result).toBe("snapshot_failed");
    expect(narwhal._calls.enter).toBe(1);
    // exitSyncMode must NOT be called with peer's far-ahead round (5000).
    // If called at all, it must be with our current round or lower so
    // narwhal's monotonic guard keeps us where we were.
    for (const round of narwhal._calls.exit) {
      expect(round).toBeLessThanOrEqual(7);
    }
  });

  test("snapshot success increments gaps_pulled metric (cumulative with cert-sync gap pulls)", async () => {
    const sync = fakeSyncHandler({
      syncImpl: async () => ({ imported: 0, fromRound: 6, toRound: 6, peerLatestRound: 5000, snapshotRequired: true, earliestAvailableRound: 4500 }),
    });
    const snap = fakeSnapshotHandler();
    const narwhal = fakeNarwhal();
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: sync, snapshotHandler: snap, narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 5 }),
      log: silentLog(),
    });

    await ae.checkAndReconcile("peer-id", peerStatus({ committed_round: 5000 }), selfState({ committed_round: 5 }));

    expect(ae.stats().metrics.gaps_pulled).toBe(1);
  });

  test("backward-compat: AE created without snapshotHandler/narwhal still handles snapshot_required gracefully", async () => {
    // Existing wiring (consensus/index.js pre-#46) doesn't pass
    // snapshotHandler or narwhal. Don't crash if they're absent — fall
    // through to the old behavior (return as if snapshot_required was a
    // pull failure; next AE cycle retries; halt-gate eventually catches it).
    const sync = fakeSyncHandler({
      syncImpl: async () => ({ imported: 0, fromRound: 6, toRound: 6, peerLatestRound: 5000, snapshotRequired: true, earliestAvailableRound: 4500 }),
    });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: sync,    // no snapshotHandler, no narwhal
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 5 }),
      log: silentLog(),
    });

    const result = await ae.checkAndReconcile("peer-id", peerStatus({ committed_round: 5000 }), selfState({ committed_round: 5 }));
    expect(["pull_failed", "snapshot_required_no_handler"]).toContain(result);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// Byzantine-fork halt: divergence accumulator + threshold trigger
// ═══════════════════════════════════════════════════════════════════════════
describe("byzantine-fork halt", () => {
  function fakeNarwhal({ committee = 4, alreadyHalted = null, joinState = "ready" } = {}) {
    let halt = alreadyHalted;
    const haltCalls = [];
    return {
      committeeSize: () => committee,
      joinState: () => joinState,
      byzantineForkHalt: () => (halt ? { ...halt } : null),
      haltDueToByzantineFork: (args) => {
        haltCalls.push(args);
        if (!halt) halt = { ...args, since: nowMs() };
      },
      _haltCalls: haltCalls,
    };
  }

  test("single peer disagreement in n=4 stays below threshold (f+1=2) → no halt", async () => {
    const narwhal = fakeNarwhal({ committee: 4 });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ state_merkle_root: "aaaaaa" }),
      log: silentLog(),
    });

    const result = await ae.checkAndReconcile(
      "peer-id-A",
      peerStatus({ node_id: "tip://node/A", state_merkle_root: "bbbbbb" }),
      selfState({ state_merkle_root: "aaaaaa" })
    );

    expect(result).toBe("divergent");
    expect(narwhal._haltCalls).toHaveLength(0);
    expect(ae.stats().metrics.byzantine_fork_halts_triggered).toBe(0);
    expect(ae.stats().metrics.consensus_divergence_distinct_peers).toBe(1);
  });

  test("two distinct peers disagree in n=4 → threshold reached → halt called once", async () => {
    const narwhal = fakeNarwhal({ committee: 4 });
    const errs = [];
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ state_merkle_root: "aaaaaa" }),
      log: { info: () => { }, debug: () => { }, warn: () => { }, error: (m) => errs.push(m), notice: () => { } },
    });

    await ae.checkAndReconcile("peer-A", peerStatus({ node_id: "tip://node/A", state_merkle_root: "bbbbbb" }), selfState({ state_merkle_root: "aaaaaa" }));
    expect(narwhal._haltCalls).toHaveLength(0);

    await ae.checkAndReconcile("peer-B", peerStatus({ node_id: "tip://node/B", state_merkle_root: "cccccc" }), selfState({ state_merkle_root: "aaaaaa" }));

    expect(narwhal._haltCalls).toHaveLength(1);
    expect(narwhal._haltCalls[0].atRound).toBe(10);
    expect(narwhal._haltCalls[0].reason).toMatch(/2\/2 peers disagree/);
    expect(narwhal._haltCalls[0].peerNodeId).toBe("tip://node/B");
    expect(ae.stats().metrics.byzantine_fork_halts_triggered).toBe(1);
    expect(ae.stats().metrics.consensus_divergence_distinct_peers).toBe(2);
    expect(errs.some(m => /byzantine-fork halt threshold/.test(m))).toBe(true);
  });

  test("same peer disagreeing twice does NOT double-count (Set semantics)", async () => {
    const narwhal = fakeNarwhal({ committee: 4 });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ state_merkle_root: "aaaaaa" }),
      log: silentLog(),
    });

    const peer = peerStatus({ node_id: "tip://node/A", state_merkle_root: "bbbbbb" });
    await ae.checkAndReconcile("peer-A", peer, selfState({ state_merkle_root: "aaaaaa" }));
    await ae.checkAndReconcile("peer-A", peer, selfState({ state_merkle_root: "aaaaaa" }));
    await ae.checkAndReconcile("peer-A", peer, selfState({ state_merkle_root: "aaaaaa" }));

    expect(narwhal._haltCalls).toHaveLength(0);
    expect(ae.stats().metrics.consensus_divergence_distinct_peers).toBe(1);
  });

  test("already-halted narwhal → AE does NOT re-call halt (idempotent)", async () => {
    const narwhal = fakeNarwhal({
      committee: 4,
      alreadyHalted: { reason: "manual halt", atRound: 5, peerNodeId: "tip://node/X", since: nowMs() },
    });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ state_merkle_root: "aaaaaa" }),
      log: silentLog(),
    });

    await ae.checkAndReconcile("peer-A", peerStatus({ node_id: "tip://node/A", state_merkle_root: "bbbbbb" }), selfState({ state_merkle_root: "aaaaaa" }));
    await ae.checkAndReconcile("peer-B", peerStatus({ node_id: "tip://node/B", state_merkle_root: "cccccc" }), selfState({ state_merkle_root: "aaaaaa" }));

    expect(narwhal._haltCalls).toHaveLength(0);
    expect(ae.stats().metrics.byzantine_fork_halts_triggered).toBe(0);
  });

  test("round advance prunes old-round observations", async () => {
    const narwhal = fakeNarwhal({ committee: 4 });
    let curRound = 10;
    let curRoot = "aaaaaa";
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: curRound, state_merkle_root: curRoot }),
      log: silentLog(),
    });

    await ae.checkAndReconcile("peer-A", peerStatus({ node_id: "tip://node/A", state_merkle_root: "bbbbbb", committed_round: 10 }), selfState({ state_merkle_root: "aaaaaa", committed_round: 10 }));
    expect(ae.getStatus().divergence.distinct_peers_observed).toBe(1);

    curRound = 11;
    curRoot = "ddddee";
    await ae.checkAndReconcile("peer-B", peerStatus({ node_id: "tip://node/B", state_merkle_root: "cccccc", committed_round: 11 }), selfState({ state_merkle_root: "ddddee", committed_round: 11 }));

    expect(narwhal._haltCalls).toHaveLength(0);
    expect(ae.getStatus().divergence.distinct_peers_observed).toBe(1);
  });

  test("n=3 committee → threshold=2 (floored) → single disagreement does NOT halt", async () => {
    // Formal f+1 for n=3 is 1, but floor of 2 means single disagreement
    // is treated as undetermined: could be us wrong, could be them wrong.
    // Need both other peers to disagree to be certain we're the byzantine
    // minority. Until then, ack-filter excludes the disagreer and the
    // remaining honest pair forms quorum=2.
    const narwhal = fakeNarwhal({ committee: 3 });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ state_merkle_root: "aaaaaa" }),
      log: silentLog(),
    });

    await ae.checkAndReconcile("peer-A", peerStatus({ node_id: "tip://node/A", state_merkle_root: "bbbbbb" }), selfState({ state_merkle_root: "aaaaaa" }));
    expect(narwhal._haltCalls).toHaveLength(0);

    await ae.checkAndReconcile("peer-B", peerStatus({ node_id: "tip://node/B", state_merkle_root: "cccccc" }), selfState({ state_merkle_root: "aaaaaa" }));
    expect(narwhal._haltCalls).toHaveLength(1);
  });

  test("n=2 committee → threshold=2 (unreachable with only 1 other peer; ack-filter handles)", async () => {
    const narwhal = fakeNarwhal({ committee: 2 });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ state_merkle_root: "aaaaaa" }),
      log: silentLog(),
    });

    // Same peer disagreeing N times still only counts once (Set semantics).
    // With 2 distinct peers required and only 1 ever available, threshold
    // is unreachable → halt never fires. Ack-filter is the active defense
    // at n=2 (each peer refuses divergent peer's batches → no quorum).
    await ae.checkAndReconcile("peer-A", peerStatus({ node_id: "tip://node/A", state_merkle_root: "bbbbbb" }), selfState({ state_merkle_root: "aaaaaa" }));
    await ae.checkAndReconcile("peer-A", peerStatus({ node_id: "tip://node/A", state_merkle_root: "bbbbbb" }), selfState({ state_merkle_root: "aaaaaa" }));

    expect(narwhal._haltCalls).toHaveLength(0);
    expect(ae.getStatus().divergence.threshold).toBe(2);
  });

  test("n=7 committee → threshold=3 → halts on third distinct peer", async () => {
    const narwhal = fakeNarwhal({ committee: 7 });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ state_merkle_root: "aaaaaa" }),
      log: silentLog(),
    });

    for (const id of ["A", "B"]) {
      await ae.checkAndReconcile(`peer-${id}`, peerStatus({ node_id: `tip://node/${id}`, state_merkle_root: "bbbbbb" }), selfState({ state_merkle_root: "aaaaaa" }));
    }
    expect(narwhal._haltCalls).toHaveLength(0);

    await ae.checkAndReconcile("peer-C", peerStatus({ node_id: "tip://node/C", state_merkle_root: "bbbbbb" }), selfState({ state_merkle_root: "aaaaaa" }));
    expect(narwhal._haltCalls).toHaveLength(1);
  });

  test("unknown committee size (committeeSize=0) → threshold=Infinity → never halts", async () => {
    const narwhal = fakeNarwhal({ committee: 0 });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ state_merkle_root: "aaaaaa" }),
      log: silentLog(),
    });

    for (const id of ["A", "B", "C", "D", "E"]) {
      await ae.checkAndReconcile(`peer-${id}`, peerStatus({ node_id: `tip://node/${id}`, state_merkle_root: "bbbbbb" }), selfState({ state_merkle_root: "aaaaaa" }));
    }

    expect(narwhal._haltCalls).toHaveLength(0);
    expect(ae.getStatus().divergence.threshold).toBe(Infinity);
  });

  test("isPeerDivergent: same round + different non-empty roots → true", async () => {
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal: fakeNarwhal(),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 10, state_merkle_root: "aaaa" }),
      log: silentLog(),
    });
    await ae.checkAndReconcile("peer-X", peerStatus({ node_id: "tip://node/X", committed_round: 10, state_merkle_root: "bbbb" }), selfState({ committed_round: 10, state_merkle_root: "aaaa" }));
    expect(ae.isPeerDivergent("tip://node/X")).toBe(true);
  });

  test("isPeerDivergent: same root → false", async () => {
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal: fakeNarwhal(),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 10, state_merkle_root: "aaaa" }),
      log: silentLog(),
    });
    await ae.checkAndReconcile("peer-X", peerStatus({ node_id: "tip://node/X", committed_round: 10, state_merkle_root: "aaaa" }), selfState({ committed_round: 10, state_merkle_root: "aaaa" }));
    expect(ae.isPeerDivergent("tip://node/X")).toBe(false);
  });

  test("isPeerDivergent: peer never polled → false (default trust)", () => {
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal: fakeNarwhal(),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 10, state_merkle_root: "aaaa" }),
      log: silentLog(),
    });
    expect(ae.isPeerDivergent("tip://node/Unknown")).toBe(false);
  });

  test("isPeerDivergent: different committed_round → false (round skew, not divergence)", async () => {
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal: fakeNarwhal(),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 10, state_merkle_root: "aaaa" }),
      log: silentLog(),
    });
    await ae.checkAndReconcile("peer-X", peerStatus({ node_id: "tip://node/X", committed_round: 9, state_merkle_root: "bbbb" }), selfState({ committed_round: 10, state_merkle_root: "aaaa" }));
    expect(ae.isPeerDivergent("tip://node/X")).toBe(false);
  });

  test("isPeerDivergent: either root empty → false (no commits yet on one side)", async () => {
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal: fakeNarwhal(),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 10, state_merkle_root: "" }),
      log: silentLog(),
    });
    await ae.checkAndReconcile("peer-X", peerStatus({ node_id: "tip://node/X", committed_round: 10, state_merkle_root: "bbbb" }), selfState({ committed_round: 10, state_merkle_root: "" }));
    expect(ae.isPeerDivergent("tip://node/X")).toBe(false);
  });

  test("isPeerDivergent: empty/null peerNodeId → false", () => {
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal: fakeNarwhal(),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 10, state_merkle_root: "aaaa" }),
      log: silentLog(),
    });
    expect(ae.isPeerDivergent("")).toBe(false);
    expect(ae.isPeerDivergent(null)).toBe(false);
    expect(ae.isPeerDivergent(undefined)).toBe(false);
  });

  test("divergentPeers + getStatus.filtered_peers: lists exactly the divergent ones", async () => {
    const narwhal = fakeNarwhal({ committee: 4 });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 10, state_merkle_root: "aaaa" }),
      log: silentLog(),
    });
    await ae.checkAndReconcile("peer-A", peerStatus({ node_id: "tip://node/A", committed_round: 10, state_merkle_root: "aaaa" }), selfState({ committed_round: 10, state_merkle_root: "aaaa" }));  // agree
    await ae.checkAndReconcile("peer-B", peerStatus({ node_id: "tip://node/B", committed_round: 10, state_merkle_root: "bbbb" }), selfState({ committed_round: 10, state_merkle_root: "aaaa" }));  // diverge
    await ae.checkAndReconcile("peer-C", peerStatus({ node_id: "tip://node/C", committed_round: 10, state_merkle_root: "cccc" }), selfState({ committed_round: 10, state_merkle_root: "aaaa" }));  // diverge

    expect(ae.divergentPeers().sort()).toEqual(["tip://node/B", "tip://node/C"]);
    expect(ae.getStatus().divergence.filtered_peers.sort()).toEqual(["tip://node/B", "tip://node/C"]);
  });

  test("guard: peer in syncing state → divergence flagging skipped, no halt", async () => {
    const narwhal = fakeNarwhal({ committee: 4, joinState: "ready" });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ state_merkle_root: "aaaaaa" }),
      log: silentLog(),
    });

    // Peer reports join_state=syncing — its mirror is partial. Its
    // root will not match ours, but we MUST NOT flag divergence or halt
    // because the partial state is expected during sync.
    await ae.checkAndReconcile("peer-A", peerStatus({
      node_id: "tip://node/A",
      state_merkle_root: "bbbbbb",
      join_state: "syncing",
    }), selfState({ state_merkle_root: "aaaaaa" }));

    expect(narwhal._haltCalls).toHaveLength(0);
    expect(ae.stats().metrics.consensus_divergence_total).toBe(0);
  });

  test("guard: peer in catching_up → divergence flagging skipped", async () => {
    const narwhal = fakeNarwhal({ committee: 4, joinState: "ready" });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ state_merkle_root: "aaaaaa" }),
      log: silentLog(),
    });

    await ae.checkAndReconcile("peer-A", peerStatus({
      node_id: "tip://node/A",
      state_merkle_root: "bbbbbb",
      join_state: "catching_up",
    }), selfState({ state_merkle_root: "aaaaaa" }));

    expect(narwhal._haltCalls).toHaveLength(0);
    expect(ae.stats().metrics.consensus_divergence_total).toBe(0);
  });

  test("guard: self in syncing → divergence flagging skipped against ready peer", async () => {
    const narwhal = fakeNarwhal({ committee: 4, joinState: "syncing" });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ state_merkle_root: "aaaaaa" }),
      log: silentLog(),
    });

    // Two ready peers disagreeing — would normally trip threshold=2 in n=4.
    // But self is syncing → partial mirror → must not flag against own state.
    await ae.checkAndReconcile("peer-A", peerStatus({
      node_id: "tip://node/A", state_merkle_root: "bbbbbb", join_state: "ready",
    }), selfState({ state_merkle_root: "aaaaaa" }));
    await ae.checkAndReconcile("peer-B", peerStatus({
      node_id: "tip://node/B", state_merkle_root: "cccccc", join_state: "ready",
    }), selfState({ state_merkle_root: "aaaaaa" }));

    expect(narwhal._haltCalls).toHaveLength(0);
    expect(ae.stats().metrics.consensus_divergence_total).toBe(0);
  });

  test("guard: legacy peer (empty join_state) treated as ready (backward compat)", async () => {
    const narwhal = fakeNarwhal({ committee: 4, joinState: "ready" });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ state_merkle_root: "aaaaaa" }),
      log: silentLog(),
    });

    // Peer omits join_state — pre-guard wire format. Must still fire.
    await ae.checkAndReconcile("peer-A", peerStatus({
      node_id: "tip://node/A", state_merkle_root: "bbbbbb", join_state: undefined,
    }), selfState({ state_merkle_root: "aaaaaa" }));
    expect(ae.stats().metrics.consensus_divergence_total).toBe(1);
  });

  test("getStatus surfaces halt + threshold + observed count", async () => {
    const narwhal = fakeNarwhal({ committee: 4 });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ state_merkle_root: "aaaaaa" }),
      log: silentLog(),
    });

    let status = ae.getStatus();
    expect(status.byzantine_fork_halt).toBeNull();
    expect(status.divergence).toEqual({ threshold: 2, distinct_peers_observed: 0, filtered_peers: [] });

    await ae.checkAndReconcile("peer-A", peerStatus({ node_id: "tip://node/A", state_merkle_root: "bbbbbb" }), selfState({ state_merkle_root: "aaaaaa" }));
    status = ae.getStatus();
    expect(status.divergence.distinct_peers_observed).toBe(1);
    expect(status.byzantine_fork_halt).toBeNull();

    await ae.checkAndReconcile("peer-B", peerStatus({ node_id: "tip://node/B", state_merkle_root: "cccccc" }), selfState({ state_merkle_root: "aaaaaa" }));
    status = ae.getStatus();
    expect(status.divergence.distinct_peers_observed).toBe(2);
    expect(status.byzantine_fork_halt).not.toBeNull();
    expect(status.byzantine_fork_halt.atRound).toBe(10);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// Recovery: resync-from-behind guard + stuck-ahead syncing escape.
//
// A 2-node committee (quorum 2-of-2, zero fault tolerance) that desyncs by a
// few rounds wedged live: the behind node's escape installed an OLDER snapshot
// checkpoint (committed 1292 → checkpoint 1272), throwing away 20 rounds, then
// re-replayed and re-wedged in a tight loop; meanwhile the ahead node sat stuck
// in syncing because the equal-round promotion never fires when every peer is
// behind. These cover both halves.
// ═══════════════════════════════════════════════════════════════════════════
describe("recovery: resync-from-behind guard", () => {
  test("triggerSnapshotResync skips when no peer is ahead (no regression)", async () => {
    const snap = fakeSnapshotHandler();
    const narwhal = fakeNarwhal({ joinState: "ready" });
    const ae = createAntiEntropy({
      network: fakeNetwork({ authorized: { "peer-A": "tip://node/A" } }),
      syncHandler: fakeSyncHandler(), snapshotHandler: snap, narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 1292 }),
      log: silentLog(),
    });

    // Cache a peer at the SAME committed round — not ahead of us.
    await ae.checkAndReconcile(
      "peer-A",
      peerStatus({ node_id: "tip://node/A", committed_round: 1292, state_merkle_root: "aabbcc" }),
      selfState({ committed_round: 1292 })
    );

    const result = await ae.triggerSnapshotResync(0, 0);
    expect(result).toBe("no_peer_ahead");
    expect(snap._calls).toHaveLength(0); // never installed → cannot regress
  });

  test("triggerSnapshotResync proceeds when a peer is genuinely ahead", async () => {
    const snap = fakeSnapshotHandler();
    const narwhal = fakeNarwhal({ joinState: "ready" });
    const ae = createAntiEntropy({
      network: fakeNetwork({ authorized: { "peer-A": "tip://node/A" } }),
      syncHandler: fakeSyncHandler(), snapshotHandler: snap, narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 1250 }),
      log: silentLog(),
    });

    // Cache a peer AHEAD of us — a legitimate resync source.
    await ae.checkAndReconcile(
      "peer-A",
      peerStatus({ node_id: "tip://node/A", committed_round: 1292, state_merkle_root: "aabbcc" }),
      selfState({ committed_round: 1250 })
    );

    const result = await ae.triggerSnapshotResync(0, 0);
    expect(result).not.toBe("no_peer_ahead"); // guard must NOT false-skip a real catch-up
  });
});

describe("recovery: a halted minority's resync may regress only with a committee majority", () => {
  // Each opened stream is answered by a responder holding that peer's status, as a live peer would.
  function statusNetwork(authorized, statuses) {
    return fakeNetwork({
      authorized,
      openStreamImpl: async (peerId) => {
        const { client, server } = createStreamPair();
        const st = statuses[peerId];
        const responder = createAntiEntropy({
          network: fakeNetwork(), syncHandler: fakeSyncHandler(),
          getSelfNodeId: () => authorized[peerId],
          getConsensusState: () => selfState(st),
          log: silentLog(),
        });
        responder._handleIncomingSyncStatus({ stream: server });
        return client;
      },
    });
  }
  async function run({ halted, peersOnB }) {
    const ids = ["A", "B", "C", "D"];
    const authorized = Object.fromEntries(ids.map((x) => [`peer-${x}`, `tip://node/${x}`]));
    const rootOf = (i) => (i < peersOnB ? "bbbbbb" : `other${i}`);
    const statuses = Object.fromEntries(ids.map((x, i) => [`peer-${x}`, { committed_round: 120, state_merkle_root: rootOf(i) }]));
    const opts = [];
    let halt = halted ? { reason: "2/2 peers disagree", atRound: 100, since: 1 } : null;
    const narwhal = {
      joinState: () => "ready", committeeSize: () => 5,
      byzantineForkHalt: () => halt, clearByzantineForkHalt: () => { halt = null; },
      haltDueToByzantineFork: (a) => { halt = a; }, enterSyncMode: () => { }, exitSyncMode: () => { },
    };
    const ae = createAntiEntropy({
      network: statusNetwork(authorized, statuses), syncHandler: fakeSyncHandler(), narwhal,
      snapshotHandler: { isInstalling: () => false, requestSnapshotFromPeer: async (p, o) => { opts.push(o); return null; } },
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 100, state_merkle_root: "aaaaaa" }),
      log: silentLog(),
    });
    for (const [i, x] of ids.entries()) {
      await ae.checkAndReconcile(`peer-${x}`, peerStatus({ node_id: `tip://node/${x}`, committed_round: 120, state_merkle_root: rootOf(i) }),
        selfState({ committed_round: 100, state_merkle_root: "aaaaaa" }));
    }
    if (halted) halt = { reason: "2/2 peers disagree", atRound: 100, since: 1 };
    opts.length = 0;
    await ae.triggerSnapshotResync(100, 0);
    return opts;
  }

  test("our fork halt and three of five peers on one root: the install may regress", async () => {
    const opts = await run({ halted: true, peersOnB: 3 });
    expect(opts.length).toBeGreaterThan(0);
    expect(opts[0].allowRegression).toBe(true);
  });

  test("without our halt, or without a majority on that root, it may not", async () => {
    for (const o of await run({ halted: false, peersOnB: 3 })) expect(o.allowRegression).toBe(false);
    const thin = await run({ halted: true, peersOnB: 2 });
    expect(thin.length).toBeGreaterThan(0);
    for (const o of thin) expect(o.allowRegression).toBe(false);
  });
});

describe("recovery: don't pull-sync from a non-ready peer", () => {
  test("peer ahead but join_state=catching_up → no pull, returns peer_not_ready", async () => {
    const sync = fakeSyncHandler();
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: sync,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 100 }),
      log: silentLog(),
    });

    const result = await ae.checkAndReconcile(
      "peer-id",
      peerStatus({ committed_round: 102, join_state: "catching_up" }),
      selfState({ committed_round: 100 })
    );

    expect(result).toBe("peer_not_ready");
    expect(sync._calls).toHaveLength(0); // never pulled from a catching-up joiner
  });

  test("peer ahead AND ready → still pulls (no false skip)", async () => {
    const sync = fakeSyncHandler();
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: sync,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 100 }),
      log: silentLog(),
    });

    const result = await ae.checkAndReconcile(
      "peer-id",
      peerStatus({ committed_round: 112, join_state: "ready" }),
      selfState({ committed_round: 100 })
    );

    expect(result).toBe("behind");
    expect(sync._calls).toHaveLength(1); // a ready ahead-peer is a valid source
  });
});

describe("recovery: stuck-ahead syncing escape", () => {
  test("most-advanced node stuck in syncing exits to ready", async () => {
    const narwhal = fakeNarwhal({ joinState: "syncing" });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 100 }),
      log: silentLog(),
    });

    // Only known peer is BEHIND us, and we are stuck in syncing.
    const result = await ae.checkAndReconcile(
      "peer-id",
      peerStatus({ committed_round: 90, state_merkle_root: "zzz" }),
      selfState({ committed_round: 100, round: 100 })
    );

    expect(result).toBe("ahead");
    expect(narwhal._calls.exit).toEqual([100]); // exited syncing at our committed round
    expect(narwhal.joinState()).toBe("ready");
  });

  test("does NOT exit syncing when a known peer is still ahead", async () => {
    let state = "syncing";
    const calls = { exit: [] };
    const narwhal = {
      joinState: () => state,
      enterSyncMode: () => { state = "syncing"; },
      exitSyncMode: (r) => { calls.exit.push(r); state = "ready"; },
      _setState: (s) => { state = s; },
    };
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 100 }),
      log: silentLog(),
    });

    // Cache an AHEAD peer first (this setup call itself escapes syncing).
    await ae.checkAndReconcile(
      "peer-B",
      peerStatus({ node_id: "tip://node/B", committed_round: 110 }),
      selfState({ committed_round: 100 })
    );
    calls.exit.length = 0;
    narwhal._setState("syncing");

    // We've imported certs up to round 110 (round=110) but only finalized to 100,
    // so peer-B's claim of 110 is within our verified frontier — genuinely ahead.
    await ae.checkAndReconcile(
      "peer-A",
      peerStatus({ node_id: "tip://node/A", committed_round: 90 }),
      selfState({ committed_round: 100, round: 110 })
    );

    expect(calls.exit).toEqual([]); // did NOT exit — a peer is verified-ahead
    expect(narwhal.joinState()).toBe("syncing");
  });

  test("a faked ahead round above our frontier does NOT pin us in syncing", async () => {
    let state = "syncing";
    const calls = { exit: [] };
    const narwhal = {
      joinState: () => state,
      enterSyncMode: () => { state = "syncing"; },
      exitSyncMode: (r) => { calls.exit.push(r); state = "ready"; },
      _setState: (s) => { state = s; },
    };
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 100, round: 100 }),
      log: silentLog(),
    });

    // Cache a LYING peer claiming a round far beyond our verified frontier (100).
    await ae.checkAndReconcile(
      "liar",
      peerStatus({ node_id: "tip://node/liar", committed_round: 99999 }),
      selfState({ committed_round: 100, round: 100 })
    );
    calls.exit.length = 0;
    narwhal._setState("syncing");

    // Reconcile a behind peer: the liar's 99999 exceeds our frontier (100) and is
    // therefore unverified, so it must NOT keep us stuck — we exit.
    await ae.checkAndReconcile(
      "peer-A",
      peerStatus({ node_id: "tip://node/A", committed_round: 90 }),
      selfState({ committed_round: 100, round: 100 })
    );

    expect(calls.exit).toEqual([100]); // faked round ignored → exited
    expect(state).toBe("ready");
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// Frontier reconciliation: heal a same-committed-round cert partition
// ═══════════════════════════════════════════════════════════════════════════
describe("frontier reconciliation (sub_quorum escape)", () => {
  // staleForMs ago = last round advance, so _runOnce sees staleMs ≈ staleForMs.
  function fakeNarwhal({ joinState = "ready", staleForMs = 0, byzHalt = null } = {}) {
    const advAt = nowMs() - staleForMs;
    return {
      joinState: () => joinState,
      lastRoundAdvanceAt: () => advAt,
      byzantineForkHalt: () => byzHalt,
    };
  }
  // Read lazily inside tests; PC.init runs in setup, after describe collection.
  const stuckMs = () => CONSENSUS.SUB_QUORUM_ESCAPE_MS + 5000;
  const lookback = () => CONSENSUS.FRONTIER_RECONCILE_LOOKBACK_ROUNDS;

  test("_pullFrontierFromPeers pulls from every authorized peer at committed - lookback", async () => {
    const sync = fakeSyncHandler();
    const ae = createAntiEntropy({
      network: fakeNetwork({ authorized: { pA: "tip://node/A", pB: "tip://node/B" } }),
      syncHandler: sync,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 1000 }),
      log: silentLog(),
    });

    await ae._pullFrontierFromPeers();

    expect(sync._calls.map(c => c.peerId).sort()).toEqual(["pA", "pB"]);
    for (const c of sync._calls) expect(c.opts).toEqual({ fromRound: 1000 - lookback() });
  });

  test("_pullFrontierFromPeers floors fromRound at 1 when committed < lookback", async () => {
    const sync = fakeSyncHandler();
    const ae = createAntiEntropy({
      network: fakeNetwork({ authorized: { pA: "tip://node/A" } }),
      syncHandler: sync,
      getSelfNodeId: () => "x",
      getConsensusState: () => selfState({ committed_round: 5 }),
      log: silentLog(),
    });

    await ae._pullFrontierFromPeers();

    expect(sync._calls[0].opts).toEqual({ fromRound: 1 });
  });

  test("_pullFrontierFromPeers with no authorized peers → no calls, no throw", async () => {
    const sync = fakeSyncHandler();
    const ae = createAntiEntropy({
      network: fakeNetwork({ authorized: {} }),
      syncHandler: sync,
      getSelfNodeId: () => "x",
      getConsensusState: () => selfState({ committed_round: 1000 }),
      log: silentLog(),
    });

    await expect(ae._pullFrontierFromPeers()).resolves.toBeUndefined();
    expect(sync._calls).toHaveLength(0);
  });

  test("_pullFrontierFromPeers: one peer throwing doesn't block the others", async () => {
    const calls = [];
    const sync = {
      syncFromPeer: async (peerId, opts) => {
        calls.push({ peerId, opts });
        if (peerId === "pB") throw new Error("boom");
        return { imported: 0 };
      },
      _calls: calls,
    };
    const ae = createAntiEntropy({
      network: fakeNetwork({ authorized: { pA: "tip://node/A", pB: "tip://node/B", pC: "tip://node/C" } }),
      syncHandler: sync,
      getSelfNodeId: () => "x",
      getConsensusState: () => selfState({ committed_round: 1000 }),
      log: silentLog(),
    });

    await expect(ae._pullFrontierFromPeers()).resolves.toBeUndefined();
    expect(calls.map(c => c.peerId).sort()).toEqual(["pA", "pB", "pC"]);
  });

  test("stuck-ready node reconciles the frontier from all peers", async () => {
    const sync = fakeSyncHandler();
    const ae = createAntiEntropy({
      network: fakeNetwork({ authorized: { pA: "tip://node/A", pB: "tip://node/B" } }),
      syncHandler: sync,
      narwhal: fakeNarwhal({ joinState: "ready", staleForMs: stuckMs() }),
      getSelfNodeId: () => "x",
      getConsensusState: () => selfState({ committed_round: 1000 }),
      log: silentLog(),
    });

    ae._setRunning(true);
    await ae._runOnce();
    ae._setRunning(false);

    const frontier = sync._calls.filter(c => c.opts.fromRound === 1000 - lookback());
    expect(frontier.map(c => c.peerId).sort()).toEqual(["pA", "pB"]);
  });

  test("healthy (recently advanced) node does NOT reconcile the frontier", async () => {
    const sync = fakeSyncHandler();
    const ae = createAntiEntropy({
      network: fakeNetwork({ authorized: { pA: "tip://node/A" } }),
      syncHandler: sync,
      narwhal: fakeNarwhal({ joinState: "ready", staleForMs: 0 }),
      getSelfNodeId: () => "x",
      getConsensusState: () => selfState({ committed_round: 1000 }),
      log: silentLog(),
    });

    ae._setRunning(true);
    await ae._runOnce();
    ae._setRunning(false);

    expect(sync._calls).toHaveLength(0);
  });

  test("stuck but NOT ready (syncing) does NOT reconcile the frontier", async () => {
    const sync = fakeSyncHandler();
    const ae = createAntiEntropy({
      network: fakeNetwork({ authorized: { pA: "tip://node/A" } }),
      syncHandler: sync,
      narwhal: fakeNarwhal({ joinState: "syncing", staleForMs: stuckMs() }),
      getSelfNodeId: () => "x",
      getConsensusState: () => selfState({ committed_round: 1000 }),
      log: silentLog(),
    });

    ae._setRunning(true);
    await ae._runOnce();
    ae._setRunning(false);

    expect(sync._calls).toHaveLength(0);
  });

  test("frontier reconciliation is throttled: two cycles back-to-back fire it once", async () => {
    const sync = fakeSyncHandler();
    const ae = createAntiEntropy({
      network: fakeNetwork({ authorized: { pA: "tip://node/A" } }),
      syncHandler: sync,
      narwhal: fakeNarwhal({ joinState: "ready", staleForMs: stuckMs() }),
      getSelfNodeId: () => "x",
      getConsensusState: () => selfState({ committed_round: 1000 }),
      log: silentLog(),
    });

    ae._setRunning(true);
    await ae._runOnce();
    await ae._runOnce();
    ae._setRunning(false);

    const frontier = sync._calls.filter(c => c.opts.fromRound === 1000 - lookback());
    expect(frontier).toHaveLength(1);
  });
});

// After a long download the source is the one peer that still holds the
// certs after the snapshot's tail (it pinned them); asking only the others
// got snapshot_required and restarted the whole snapshot (test cluster, 2026-09-25).
describe("post-snapshot cert-fill asks the snapshot source first", () => {
  test("the source is synced from certFillFromRound before the other peers", async () => {
    const calls = [];
    const sync = fakeSyncHandler({
      syncImpl: async (peerId, opts) => {
        calls.push([peerId, opts.fromRound]);
        if (calls.length === 1) return { imported: 0, fromRound: 6, toRound: 6, peerLatestRound: 5000, snapshotRequired: true, earliestAvailableRound: 4500 };
        return { imported: 3, fromRound: opts.fromRound, toRound: opts.fromRound + 2, peerLatestRound: 5010 };
      },
    });
    const snap = fakeSnapshotHandler({ snapImpl: async () => ({ round: 5000, peer_committed_round: 5004, consensus_index: 42, rows_installed: 100, state_merkle_root: "deadbeef" }) });
    const ae = createAntiEntropy({
      network: fakeNetwork({ authorized: { "peer-id": "tip://node/peer", "other-1": "tip://node/other1" } }),
      syncHandler: sync, snapshotHandler: snap, narwhal: fakeNarwhal(),
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 5 }),
      log: silentLog(),
    });
    const result = await ae.checkAndReconcile("peer-id", peerStatus({ committed_round: 5000 }), selfState({ committed_round: 5 }));
    expect(result).toBe("snapshot_installed");
    expect(calls[0]).toEqual(["peer-id", 6]);        // the gap pull that hit the GC horizon
    expect(calls[1]).toEqual(["peer-id", 5005]);     // cert-fill from the SOURCE first
    expect(calls.slice(2).map(([p]) => p)).toEqual(["other-1"]);
  });
});

// On a live chain a joiner behind a thin link is always the last pull's worth of
// rounds behind at poll time and never met the exact-equality promotion
// (test cluster, 2026-09-25: catching_up for 15 minutes at the live edge).
describe("catching_up promotes within the sync tolerance", () => {
  const mk = (gap, { root = "aabbcc", target = 100, peerJoin = "ready" } = {}) => {
    const narwhal = fakeNarwhal({ joinState: "catching_up", catchUpTarget: target });
    const ae = createAntiEntropy({
      network: fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 500 }),
      log: silentLog(),
    });
    return { narwhal, run: () => ae.checkAndReconcile("peer-id", peerStatus({ committed_round: 500 + gap, state_merkle_root: root, join_state: peerJoin }), selfState({ committed_round: 500 })) };
  };
  test("a few rounds behind with the same root and the target passed: promoted, gap still pulled", async () => {
    const { narwhal, run } = mk(8);
    await run();
    expect(narwhal._calls.markCaughtUp).toEqual([500]);
    expect(narwhal.joinState()).toBe("ready");
  });
  test("beyond the tolerance: not promoted", async () => {
    const { narwhal, run } = mk(CONSENSUS.SYNC_FROM_PEER_TOLERANCE_ROUNDS + 1);
    await run();
    expect(narwhal._calls.markCaughtUp).toEqual([]);
  });
  test("different root, target not reached, or peer not ready: not promoted", async () => {
    for (const opts of [{ root: "ffffff" }, { target: 600 }, { peerJoin: "catching_up" }]) {
      const { narwhal, run } = mk(8, opts);
      await run();
      expect(narwhal._calls.markCaughtUp).toEqual([]);
    }
  });
});


// ═══════════════════════════════════════════════════════════════════════════
// Self non-ready divergence: graced while catching up, not forever
// ═══════════════════════════════════════════════════════════════════════════
describe("self non-ready divergence is graced, but not forever", () => {
  const GRACE = require("../../../shared/protocol-constants").CONSENSUS.SELF_SYNC_DIVERGENCE_GRACE_MS;
  const TICK = 4000;   // anti-entropy poll interval
  beforeEach(() => jest.useFakeTimers({ doNotFake: ["setImmediate", "queueMicrotask", "nextTick"] }));
  afterEach(() => jest.useRealTimers());
  const advance = (ms) => jest.setSystemTime(nowMs() + ms);

  function nonReadyNarwhal({ joinState = "catching_up", committee = 5 } = {}) {
    let halt = null;
    const haltCalls = [];
    return {
      committeeSize: () => committee,
      joinState: () => joinState,
      catchUpTarget: () => 0,
      markCaughtUp: () => { },
      byzantineForkHalt: () => (halt ? { ...halt } : null),
      haltDueToByzantineFork: (args) => { haltCalls.push(args); if (!halt) halt = { ...args, since: nowMs() }; },
      _haltCalls: haltCalls,
    };
  }
  function harness({ joinState, installing = false, snapshotHandler, network } = {}) {
    const narwhal = nonReadyNarwhal({ joinState });
    const warns = [];
    const ae = createAntiEntropy({
      network: network || fakeNetwork(), syncHandler: fakeSyncHandler(), narwhal,
      snapshotHandler: snapshotHandler || { isInstalling: () => installing, requestSnapshotFromPeer: async () => null },
      getSelfNodeId: () => "tip://node/self",
      getConsensusState: () => selfState({ committed_round: 100, state_merkle_root: "aaaaaa" }),
      log: { info: () => { }, debug: () => { }, warn: (m) => warns.push(m), error: () => { }, notice: () => { } },
    });
    return { ae, narwhal, warns };
  }
  const check = (ae, id, { root = "bbbbbb", join = "ready", round = 100, selfRound = round, selfRoot = "aaaaaa" } = {}) =>
    ae.checkAndReconcile(`peer-${id}`, peerStatus({ node_id: `tip://node/${id}`, committed_round: round, state_merkle_root: root, join_state: join }),
      selfState({ committed_round: selfRound, state_merkle_root: selfRoot }));
  // Polls peer A every tick for `ms`, the way the AE loop does; opts(i) varies a tick.
  async function poll(ae, ms, opts = () => ({})) {
    let last;
    for (let i = 0, t = 0; t < ms; i++, t += TICK) { last = await check(ae, "A", opts(i)); advance(TICK); }
    return last;
  }

  test("within the grace, ready peers on another root are graced: no halt", async () => {
    const { ae, narwhal } = harness();
    expect(await poll(ae, GRACE - 2 * TICK)).toBe("equal");
    for (const id of ["B", "C"]) expect(await check(ae, id)).toBe("equal");
    expect(narwhal._haltCalls).toHaveLength(0);
  });

  test("a node following the network on a wrong root escalates although its committed round moves every check", async () => {
    const { ae, narwhal, warns } = harness();
    let round = 100;
    await poll(ae, GRACE + 2 * TICK, () => ({ round: round += 2 }));
    expect(await check(ae, "A", { round })).toBe("divergent");
    expect(await check(ae, "B", { round })).toBe("divergent");
    expect(narwhal._haltCalls).toHaveLength(1);
    expect(await check(ae, "C", { round })).toBe("divergent");
    expect(warns.some(m => /still disagrees with ready peer/.test(m))).toBe(true);
    expect(warns.some(m => /majority minority detected while halted/.test(m))).toBe(true);
  });

  test("the minority recovery it leads to may install an older snapshot; that permission is the majority's alone", async () => {
    const calls = [];
    const { ae } = harness({
      network: fakeNetwork({ authorized: { "peer-A": "tip://node/A", "peer-B": "tip://node/B", "peer-C": "tip://node/C" } }),
      snapshotHandler: { isInstalling: () => false, requestSnapshotFromPeer: async (p, o) => { calls.push(o); return null; } },
    });
    await poll(ae, GRACE + 2 * TICK);
    for (const id of ["A", "B", "C"]) await check(ae, id);
    await jest.advanceTimersByTimeAsync(60000);
    expect(calls.length).toBeGreaterThan(0);
    expect(calls.every((o) => o.allowRegression === true)).toBe(true);
  });

  test("the same holds while syncing", async () => {
    const { ae, narwhal } = harness({ joinState: "syncing" });
    await poll(ae, GRACE + 2 * TICK);
    await check(ae, "A");
    await check(ae, "B");
    expect(narwhal._haltCalls).toHaveLength(1);
  });

  test("a non-ready peer never counts, however long", async () => {
    const { ae, narwhal } = harness();
    await poll(ae, GRACE * 2, () => ({ join: "catching_up" }));
    for (const id of ["A", "B", "C"]) expect(await check(ae, id, { join: "syncing" })).toBe("equal");
    expect(narwhal._haltCalls).toHaveLength(0);
  });

  test("a node behind the network is never compared at an equal round, so it never escalates", async () => {
    const { ae, narwhal } = harness();
    let r = 100;
    await poll(ae, GRACE * 2, () => ({ round: r + 40, selfRound: (r += 2) }));
    expect(narwhal._haltCalls).toHaveLength(0);
  });

  test("a live snapshot install never escalates", async () => {
    const { ae, narwhal } = harness({ installing: true });
    await poll(ae, GRACE * 2);
    for (const id of ["A", "B", "C"]) expect(await check(ae, id)).toBe("equal");
    expect(narwhal._haltCalls).toHaveLength(0);
  });

  test("a ready peer agreeing at the same round resets the clock; a non-ready one does not", async () => {
    const reset = harness();
    await poll(reset.ae, GRACE - 2 * TICK);
    await check(reset.ae, "D", { root: "aaaaaa" });
    await poll(reset.ae, 4 * TICK);
    for (const id of ["A", "B", "C"]) expect(await check(reset.ae, id)).toBe("equal");
    expect(reset.narwhal._haltCalls).toHaveLength(0);

    const kept = harness();
    await poll(kept.ae, GRACE - 2 * TICK);
    await check(kept.ae, "D", { root: "aaaaaa", join: "catching_up" });
    await poll(kept.ae, 4 * TICK);
    await check(kept.ae, "B");
    expect(kept.narwhal._haltCalls).toHaveLength(1);
  });

  test("samples further apart than the grace never add up to a persistent divergence", async () => {
    const { ae, narwhal } = harness();
    for (let i = 0; i < 4; i++) { await check(ae, "A"); advance(GRACE + 1000); }
    for (const id of ["B", "C"]) expect(await check(ae, id)).toBe("equal");
    expect(narwhal._haltCalls).toHaveLength(0);
  });
});
