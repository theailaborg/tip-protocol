/**
 * @file tests/sync/snapshot-handler.test.js
 * @description §14 state-snapshot sync protocol tests.
 *
 * Exercises the full server ↔ client round-trip of
 * `/tip/state-snapshot/1.0.0` through an in-memory stream pair —
 * identical `{sink, source, close}` semantics to libp2p, so the
 * framing, decode, verify, and atomic-install paths all run for real.
 * The same test bodies will drive real libp2p dials once network
 * integration tests are set up — just swap `createStreamPair()` for
 * the real `network.openStream` / `network.handle` wiring.
 *
 * Covers:
 *   - happy path: server streams, client verifies + installs; dest DAG's
 *     state_merkle_root equals source's
 *   - tampered state row: root mismatch, install rolled back
 *   - insufficient acks: quorum rejection, install rolled back
 *   - peer has no qualifying commit: server replies with error header
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto } = require(path.join(SHARED, "crypto"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createSnapshotHandler } = require(path.join(SRC, "sync", "snapshot-handler"));
const { computeStateMerkleRoot } = require(path.join(SRC, "consensus", "state-root"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));

const { createStreamPair } = require("../helpers/stream-pair");
const { buildCommittedDag } = require("../helpers/commit-builder");
const { SNAPSHOT_FRAME_KIND, SNAPSHOT_DOWNLOAD } = require(path.join(SHARED, "constants"));

// #132 streaming wire format: each frame is [4-byte BE length][1-byte kind]
// [protobuf], so the kind byte sits at index 4. Row frames are interleaved
// with per-phase SnapshotPhaseEnd trailers now, so a MITM that wants to
// corrupt a specific row must locate it by kind rather than by position.
function findLastFrameOfKind(frames, kind) {
  for (let i = frames.length - 1; i >= 0; i--) {
    if (frames[i].length > 6 && frames[i][4] === kind) return i;
  }
  return -1;
}

beforeAll(async () => {
  await initCrypto();
  await loadTypes();
});

/**
 * Wire up a source (server-role) handler and a destination (client-role)
 * handler connected by an in-memory stream pair. Both use `isAuthorizedPeer:
 * () => true` — authorization is tested separately and would otherwise add
 * noise here.
 */
function makeHandlers({ sourceDag, destDag, peerCommittedRound }) {
  const { client, server } = createStreamPair();
  // Optional bullshark stub for tests that need to control
  // peer_committed_round (the value the server side ships in
  // SnapshotHeader). When omitted, defaults to the latest commit's
  // round so old tests continue to behave as before.
  const bullsharkStub = peerCommittedRound != null
    ? { lastCommittedRound: () => peerCommittedRound }
    : null;
  const sourceHandler = createSnapshotHandler({
    dag: sourceDag,
    network: { node: {}, handle: async () => { } },
    isAuthorizedPeer: () => true,
    bullshark: bullsharkStub,
  });
  const destHandler = createSnapshotHandler({
    dag: destDag,
    network: { node: {}, openStream: async () => client },
    isAuthorizedPeer: () => true,
  });
  return { client, server, sourceHandler, destHandler };
}

describe("§14 snapshot round-trip", () => {
  test("server streams, client verifies + installs", async () => {
    const fx = buildCommittedDag({ committeeSize: 1 });
    const destDag = initDAG({ dbPath: ":memory:" });

    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });

    const [, result] = await Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ]);

    expect(result.round).toBe(2);
    expect(result.state_merkle_root).toBe(fx.stateRoot);
    expect(result.txs_merkle_root).toBe(fx.txsRoot);
    expect(result.rows_installed).toBeGreaterThan(0);

    // Destination's derived state rehashes to the same root (end-to-end proof).
    expect(computeStateMerkleRoot(destDag)).toBe(fx.stateRoot);

    // Commit row landed atomically.
    const dc = destDag.getCommit(2);
    expect(dc).toBeTruthy();
    expect(dc.state_merkle_root).toBe(fx.stateRoot);
    expect(dc.txs_merkle_root).toBe(fx.txsRoot);
    expect(dc.committee).toEqual(fx.committee);
    expect(dc.consensus_index).toBe(fx.consensusIndex);
  });

  test("installs every committee node into destination's nodes table", async () => {
    const fx = buildCommittedDag({ committeeSize: 2 });
    const destDag = initDAG({ dbPath: ":memory:" });

    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });
    await Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ]);

    for (const { nodeId } of fx.committeeKeys) {
      const n = destDag.getNode(nodeId);
      expect(n).toBeTruthy();
      expect(n.node_id).toBe(nodeId);
    }
  });

  test("drift guard: every canonical row roundtrips through snapshot install", async () => {
    // Structural assertion — iterates the FULL canonical state on both
    // sender and receiver and asserts exact row-by-row equality.
    //
    // This is the test that catches the class of bug where a sender
    // table is added to `iterateCanonicalState` but the receiver's
    // `_installOneRow` switch isn't updated: the streamed bytes hash
    // identically (state_merkle_root verification passes), but the
    // receiver silently skips installing the rows, leaving the joiner
    // with incomplete derived state.
    //
    // Subtle point: BOTH source and dest run their own genesis bootstrap
    // (founding identities + their genesis-default scores), so a vanilla
    // fixture would have identical pre-snapshot state on both sides —
    // the drift bug wouldn't surface even if the install path skipped
    // the row entirely. To make the test actually exercise the install
    // codepath, we mutate ONE row away from its genesis default before
    // computing state_merkle_root on the source. The receiver's genesis
    // value differs from the source's mutated value; only a successful
    // snapshot install reconciles them. With the install case missing,
    // the receiver keeps its genesis value → row mismatch → test fails.
    const fx = buildCommittedDag({
      committeeSize: 2,
      preCommitMutate: (dag) => {
        // Find a genesis-seeded score and mutate it to a value the
        // receiver's genesis bootstrap will NOT produce on its own.
        for (const { table, row } of dag.iterateCanonicalState()) {
          if (table !== "scores") continue;
          dag.setScore(row.tip_id, 999, 7, 1775001600000);
          return;
        }
      },
    });
    const destDag = initDAG({ dbPath: ":memory:" });

    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });
    await Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ]);

    const sourceRows = [...fx.sourceDag.iterateCanonicalState()];
    const destRows = [...destDag.iterateCanonicalState()];

    // Per-table count match — anything skipped on install fails here
    // first, with a clearer diagnostic than a row-by-row equality miss.
    const countByTable = (rows) => rows.reduce((acc, { table }) => {
      acc[table] = (acc[table] || 0) + 1;
      return acc;
    }, {});
    expect(countByTable(destRows)).toEqual(countByTable(sourceRows));

    // Exact row-by-row equality. iterateCanonicalState yields in
    // deterministic table-major + primary-key-sorted order on both
    // sides, so index-by-index comparison is valid.
    expect(destRows.length).toBe(sourceRows.length);
    for (let i = 0; i < sourceRows.length; i++) {
      expect(destRows[i]).toEqual(sourceRows[i]);
    }
  });
});

describe("§14 snapshot rejection paths", () => {
  test("tampered state row → state_merkle_root mismatch, no commit installed", async () => {
    const fx = buildCommittedDag({ committeeSize: 1 });
    const destDag = initDAG({ dbPath: ":memory:" });

    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });

    // MITM: intercept the server's outbound frames and flip a byte in the
    // first frame that looks like a state row (skip the header).
    const originalServerSink = server.sink;
    server.sink = async (src) => {
      await originalServerSink((async function* () {
        let headerSeen = false;
        let tampered = false;
        for await (const frame of src) {
          if (!headerSeen) {
            headerSeen = true;
            yield frame;
            continue;
          }
          if (!tampered && frame.length > 8) {
            const out = Buffer.from(frame);
            // Byte flip near the end — length prefix stays valid, but the
            // canonical_json content is corrupted so the client-side
            // rebuilt root differs from header's state_merkle_root.
            out[out.length - 2] ^= 0xff;
            tampered = true;
            yield out;
          } else {
            yield frame;
          }
        }
      })());
    };

    await expect(Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ])).rejects.toThrow(/mismatch|parse failed/i);

    // Atomicity: no commit row landed on rejection.
    expect(destDag.getCommit(2)).toBeNull();
  });

  test("insufficient ack quorum → rejected, no commit installed", async () => {
    // committee=2, drop 1 sig → quorum=2 needed, only 1 valid.
    const fx = buildCommittedDag({ committeeSize: 2, dropSigs: 1 });
    const destDag = initDAG({ dbPath: ":memory:" });

    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });

    await expect(Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ])).rejects.toThrow(/insufficient ack quorum/i);

    expect(destDag.getCommit(2)).toBeNull();
  });

  test("peer with no qualifying commit replies with error header", async () => {
    const sourceDag = initDAG({ dbPath: ":memory:" });   // no saveCommit ever called
    const destDag = initDAG({ dbPath: ":memory:" });

    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag, destDag });

    await expect(Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", { minRound: 5 }),
    ])).rejects.toThrow(/peer declined snapshot/i);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// Security-critical ack verification edge cases.
//
// Each test crafts a specific ack-array malformation that a malicious peer
// might try — non-committee signer, duplicate signers, garbage sig bytes —
// and asserts the client rejects or refuses to count it toward quorum.
// These paths exist in snapshot-handler.js (Set-dedupe of `seen`, committee
// membership check, mldsaVerify return value) but weren't exercised by the
// happy-path / simple-reject tests above.
// ═══════════════════════════════════════════════════════════════════════════
describe("§14 snapshot ack verification hardening", () => {
  const { mldsaSign, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));

  test("ack from a signer not in the committee does NOT count toward quorum", async () => {
    // committee of 2, drop 1 sig → only 1 valid committee ack. Then inject
    // an extra ack from a signer who is NOT in the committee. Quorum needs
    // 2 valid committee sigs; only 1 is available → client must reject.
    const extraKey = generateMLDSAKeypair();
    const fx = buildCommittedDag({
      committeeSize: 2,
      dropSigs: 1,
      ackTransform: (acks, ctx) => {
        acks.signerIds.push("NON_COMMITTEE_NODE");
        acks.signatures.push(
          mldsaSign(`ack:${ctx.anchorBatchHash}:NON_COMMITTEE_NODE`, extraKey.privateKey)
        );
        return acks;
      },
    });
    const destDag = initDAG({ dbPath: ":memory:" });
    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });

    await expect(Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ])).rejects.toThrow(/insufficient ack quorum/i);

    expect(destDag.getCommit(2)).toBeNull();
  });

  test("duplicate signers are counted once — cannot inflate quorum by repeating", async () => {
    // committee=2, quorum=2. Start with only committee[0]'s sig, then
    // DUPLICATE it (same signer, same sig). A naive count would say "2
    // signatures present" but `seen` dedupes → only 1 unique signer →
    // quorum shortfall.
    const fx = buildCommittedDag({
      committeeSize: 2,
      dropSigs: 2,   // wipe the default acks — we're building from scratch
      ackTransform: (_, ctx) => {
        const { nodeId, privateKey } = ctx.committeeKeys[0];
        const sig = mldsaSign(`ack:${ctx.anchorBatchHash}:${nodeId}`, privateKey);
        return { signerIds: [nodeId, nodeId], signatures: [sig, sig] };
      },
    });
    const destDag = initDAG({ dbPath: ":memory:" });
    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });

    await expect(Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ])).rejects.toThrow(/insufficient ack quorum/i);

    expect(destDag.getCommit(2)).toBeNull();
  });

  test("invalid signature bytes do not count toward quorum", async () => {
    // committee=1, quorum=1. Replace the one valid sig with garbage bytes.
    // mldsaVerify returns false → ack not counted → quorum unmet.
    const fx = buildCommittedDag({
      committeeSize: 1,
      ackTransform: (acks) => {
        // Preserve the signer id so the payload reconstruction still
        // matches; the bytes themselves are deliberately wrong.
        acks.signatures[0] = "00".repeat(64);  // obviously invalid sig
        return acks;
      },
    });
    const destDag = initDAG({ dbPath: ":memory:" });
    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });

    await expect(Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ])).rejects.toThrow(/insufficient ack quorum/i);

    expect(destDag.getCommit(2)).toBeNull();
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// Framing / reliability checks — defend against malformed-wire payloads
// that a buggy or hostile peer could send. All cases must be caught by
// the client's frame parser / end-marker sanity check BEFORE anything
// is installed on the destination DAG.
// ═══════════════════════════════════════════════════════════════════════════
describe("§14 snapshot framing & reliability", () => {
  test("truncated response (header only, no SnapshotEnd) is rejected", async () => {
    const fx = buildCommittedDag({ committeeSize: 1 });
    const destDag = initDAG({ dbPath: ":memory:" });

    const { client, server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });

    // MITM: yield only the very first frame (the header) and drop
    // everything else — client should see frames.length < 2 and throw.
    const originalServerSink = server.sink;
    server.sink = async (src) => {
      await originalServerSink((async function* () {
        let sent = false;
        for await (const frame of src) {
          if (!sent) { sent = true; yield frame; }
          // drop the rest
        }
      })());
    };

    await expect(Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ])).rejects.toThrow(/missing SnapshotEnd terminator/i);

    expect(destDag.getCommit(2)).toBeNull();
    // Reference client so eslint doesn't flag it in the makeHandlers destructure.
    expect(client).toBeTruthy();
  });

  test("frame declaring a size beyond MAX_FRAME_BYTES is rejected", async () => {
    const fx = buildCommittedDag({ committeeSize: 1 });
    const destDag = initDAG({ dbPath: ":memory:" });

    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });

    // MITM: overwrite the header frame's length prefix with UINT32_MAX (4 GB)
    // so the client's parser trips `frame exceeds max size` before decoding.
    const originalServerSink = server.sink;
    server.sink = async (src) => {
      await originalServerSink((async function* () {
        let first = true;
        for await (const frame of src) {
          if (first) {
            first = false;
            const out = Buffer.from(frame);
            // 4-byte big-endian length prefix at offset 0 — crank it to max.
            out.writeUInt32BE(0xffffffff, 0);
            yield out;
          } else {
            yield frame;
          }
        }
      })());
    };

    await expect(Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ])).rejects.toThrow(/frame exceeds max size/i);

    expect(destDag.getCommit(2)).toBeNull();
  });

  test("row count mismatch (SnapshotEnd claims N, we received N-1) is rejected", async () => {
    const fx = buildCommittedDag({ committeeSize: 1 });
    const destDag = initDAG({ dbPath: ":memory:" });

    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });

    // MITM: drop exactly one state-row frame (the first row after the
    // header). The state phase trailer's count still reflects the original,
    // so the client's per-phase tally falls short by 1 → the STATE
    // SnapshotPhaseEnd count check rejects before install completes.
    const originalServerSink = server.sink;
    server.sink = async (src) => {
      await originalServerSink((async function* () {
        let headerSent = false;
        let oneRowDropped = false;
        for await (const frame of src) {
          if (!headerSent) { headerSent = true; yield frame; continue; }
          if (!oneRowDropped) { oneRowDropped = true; continue; }  // drop this one
          yield frame;  // pass remaining rows + trailers + SnapshotEnd unchanged
        }
      })());
    };

    await expect(Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ])).rejects.toThrow(/count mismatch/i);

    expect(destDag.getCommit(2)).toBeNull();
  });
});

// ─── #49 full-history shipping ──────────────────────────────────────────────
//
// Before #49 the snapshot only shipped derived-state tables. Pre-snapshot
// `transactions` rows were lost — joiners arrived with the right `nodes` /
// `identities` / `content` rows but an empty `transactions` table for
// every tx that committed before the snapshot round. Any later API tx
// from the source whose `prev` chained back to a pre-snapshot tx_id
// would be rejected on the joiner with `prev reference not found in DAG`.
//
// These tests close that gap end-to-end.
describe("§14/#49 snapshot full-history shipping", () => {
  test("ships every row of the source's transactions table", async () => {
    const fx = buildCommittedDag({ committeeSize: 1, seedTxs: 5 });
    const destDag = initDAG({ dbPath: ":memory:" });

    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });
    await Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ]);

    // Every seeded tx_id from the source is now resolvable on the dest.
    expect(fx.seededTxs.length).toBe(5);
    for (const tx of fx.seededTxs) {
      const got = destDag.getTx(tx.tx_id);
      expect(got).not.toBeNull();
      expect(got.tx_type).toBe("REGISTER_CONTENT");
      expect(got.tx_id).toBe(tx.tx_id);
      expect(got.prev).toEqual(tx.prev);
    }

    // Genesis / VP / founding-identity / founding-node txs from the
    // source's `_writeGenesisBlock` bootstrap are also shipped — every
    // tx in source.transactions appears in dest.transactions.
    const sourceCount = fx.sourceDag.count();
    expect(destDag.count()).toBe(sourceCount);
  });

  test("regression: REGISTER_CONTENT with prev pointing at a pre-snapshot tx_id resolves on the joiner", async () => {
    // Seed a chain of committed txs on source, snapshot to dest, then
    // construct a fresh REGISTER_CONTENT whose prev refs are the last
    // two seeded tx_ids (exactly the pattern the live federation hit).
    const fx = buildCommittedDag({ committeeSize: 1, seedTxs: 3 });
    const destDag = initDAG({ dbPath: ":memory:" });

    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });
    await Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ]);

    const lastTwo = [
      fx.seededTxs[fx.seededTxs.length - 1].tx_id,
      fx.seededTxs[fx.seededTxs.length - 2].tx_id,
    ];

    // Build a fresh tx referencing the last two pre-snapshot tx_ids.
    // Same shape that `services/content-service.js` produces at runtime
    // via `prev: dag.getRecentPrev()`.
    const followUp = {
      tx_type: "REGISTER_CONTENT",
      timestamp: 1777248000000,
      prev: lastTwo,
      data: {
        ctid: "tip://content/follow-up",
        origin_code: "OH",
        content_hash: "0".repeat(64),
        author_tip_id: "tip://id/seed-author",
      },
    };
    // Put it through the dest DAG via the same code path commit-handler
    // would use (validateDAGIntegrity reads `prev` and looks each up).
    // If #49 didn't ship the seeded txs, dag.getTx(prevId) returns null
    // and validation fails with `prev reference not found in DAG: ...`.
    for (const prevId of followUp.prev) {
      const resolved = destDag.getTx(prevId);
      expect(resolved).not.toBeNull();
      expect(resolved.tx_id).toBe(prevId);
    }

    // The fresh tx itself is content-addressed, so the joiner can also
    // accept it via dag.addTx (submission path) without prev-resolution
    // failures. This is the exact path that broke on the live federation.
    const { computeTxId } = require(path.resolve(__dirname, "../../../shared/crypto"));
    followUp.tx_id = computeTxId(followUp);
    followUp.signature = "00";
    expect(() => destDag.addTx(followUp)).not.toThrow();
    expect(destDag.getTx(followUp.tx_id)).not.toBeNull();
  });

  test("ships every commit row except the latest (latest rides in SnapshotHeader)", async () => {
    // Seed a few extra commits on the source so the snapshot has commit
    // history beyond just the one in the header. Each saveCommit needs
    // a unique round + a state_merkle_root / txs_merkle_root combo —
    // we reuse fx.stateRoot/txsRoot since the derived state at those
    // pseudo-rounds is identical (no txs in their batches).
    const fx = buildCommittedDag({ committeeSize: 1 });
    fx.sourceDag.saveCommit({
      round: 1,
      anchor_cert_hash: "1".repeat(64),
      leader_node_id: fx.committeeKeys[0].nodeId,
      committee: fx.committee,
      support_count: 1,
      consensus_index: 0,
      committed_at: 1767225600000,
      state_merkle_root: fx.stateRoot,
      txs_merkle_root: fx.txsRoot,
      ack_signer_ids: [],
      ack_signatures: [],
    });

    const destDag = initDAG({ dbPath: ":memory:" });
    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });
    await Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ]);

    // Both rounds present on dest: 1 from SnapshotCommitRow, 2 from header.
    expect(destDag.getCommit(1)).toBeTruthy();
    expect(destDag.getCommit(2)).toBeTruthy();
  });

  test("tampered tx row → txs_full_root mismatch, no commit installed", async () => {
    const fx = buildCommittedDag({ committeeSize: 1, seedTxs: 2 });
    const destDag = initDAG({ dbPath: ":memory:" });

    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });

    // MITM: corrupt a content byte in the last SnapshotTxRow frame so the
    // client's rebuilt txs_full_root no longer matches the sender's trailer.
    const originalServerSink = server.sink;
    server.sink = async (src) => {
      await originalServerSink((async function* () {
        const buf = [];
        for await (const frame of src) buf.push(frame);
        const i = findLastFrameOfKind(buf, SNAPSHOT_FRAME_KIND.TX);
        if (i >= 0) {
          const target = Buffer.from(buf[i]);
          target[target.length - 2] ^= 0xff;
          buf[i] = target;
        }
        for (const f of buf) yield f;
      })());
    };

    await expect(Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ])).rejects.toThrow(/full_root mismatch|tx_id mismatch|parse failed/i);

    expect(destDag.getCommit(2)).toBeNull();
  });

  test("tampered commit row → commits_full_root mismatch, no commit installed", async () => {
    // Symmetric coverage with the txs tamper test. Source has multiple
    // commits beyond the latest so a SnapshotCommitRow exists to tamper.
    const fx = buildCommittedDag({ committeeSize: 1 });
    fx.sourceDag.saveCommit({
      round: 1,
      anchor_cert_hash: "1".repeat(64),
      leader_node_id: fx.committeeKeys[0].nodeId,
      committee: fx.committee,
      support_count: 1,
      consensus_index: 0,
      committed_at: 1767225600000,
      state_merkle_root: fx.stateRoot,
      txs_merkle_root: fx.txsRoot,
      ack_signer_ids: [],
      ack_signatures: [],
    });
    const destDag = initDAG({ dbPath: ":memory:" });

    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });

    // Corrupt a content byte in the seeded SnapshotCommitRow frame so the
    // client's rebuilt commits_full_root no longer matches the sender's trailer.
    const originalServerSink = server.sink;
    server.sink = async (src) => {
      await originalServerSink((async function* () {
        const buf = [];
        for await (const frame of src) buf.push(frame);
        const i = findLastFrameOfKind(buf, SNAPSHOT_FRAME_KIND.COMMIT);
        if (i >= 0) {
          const target = Buffer.from(buf[i]);
          target[target.length - 2] ^= 0xff;
          buf[i] = target;
        }
        for (const f of buf) yield f;
      })());
    };

    await expect(Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ])).rejects.toThrow(/full_root mismatch|parse failed/i);

    // Atomic install: nothing landed on rejection, including the latest
    // commit from the header.
    expect(destDag.getCommit(2)).toBeNull();
    expect(destDag.getCommit(1)).toBeNull();
  });

  test("snapshot serves correctly after cert GC has pruned the anchor cert (#50)", async () => {
    // The structural gap that allowed #50 to ship undetected: the test
    // fixture builds source DAG with cert + commit row both present, but
    // production reality is that cert GC prunes certs older than gc_depth
    // rounds while commit rows survive forever. If the snapshot serving
    // path depends on dag.getCertificate(latest.anchor_cert_hash) to
    // recover anchor_batch_hash, that lookup fails after GC and the
    // joiner can't verify ack signatures.
    //
    // This test wipes the anchor cert AFTER fixture build (mimics what
    // bullshark._maybeRunCertGC does in production once enough rounds
    // elapse) and asserts the snapshot still installs cleanly.
    const fx = buildCommittedDag({ committeeSize: 1, seedTxs: 2 });

    // Wipe ALL certs from the source — equivalent to cert GC having
    // moved past the latest commit's round. Commit row stays.
    fx.sourceDag.pruneCertificatesBefore(Number.MAX_SAFE_INTEGER);
    expect(fx.sourceDag.getCertificate(fx.anchorCertHash)).toBeNull();
    expect(fx.sourceDag.getLatestCommit()).toBeTruthy();    // commit row survived

    const destDag = initDAG({ dbPath: ":memory:" });
    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });

    const [, result] = await Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ]);

    // Snapshot installs successfully — anchor_batch_hash came from the
    // commit row directly (post-#50), not from the missing cert.
    expect(result.round).toBe(2);
    expect(result.state_merkle_root).toBe(fx.stateRoot);
    expect(destDag.getCommit(2)).toBeTruthy();
  });

  test("drift guard: header commit row round-trips every canonical field from sender to joiner", async () => {
    // Live-bug regression + structural drift guard for the header →
    // saveCommit hop. The original symptom was specifically that
    // `anchor_batch_hash` was dropped on the joiner — sender persisted it,
    // wire carried it, but `dag.saveCommit({...})` in the install path
    // didn't pass it through, so the joiner's latest commit row had null.
    //
    // Asserting just one field would let the next schema addition slip
    // through the same gap (any new commit-row column the install
    // forgets to map). So instead, compare the FULL canonical commit
    // row between source and dest — every column the sender persists
    // must land identically on the joiner. Phase C commits already
    // round-trip correctly via `canonCommit`; this guards the latest
    // (header-derived) row.
    const fx = buildCommittedDag({ committeeSize: 1 });
    const destDag = initDAG({ dbPath: ":memory:" });
    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });

    await Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ]);

    const { canonCommit } = require(path.join(SRC, "sync", "snapshot-roots"));
    const sourceCommit = fx.sourceDag.getCommit(2);
    const destCommit = destDag.getCommit(2);
    expect(destCommit).toBeTruthy();
    expect(canonCommit(destCommit)).toEqual(canonCommit(sourceCommit));
  });

  test("peer_committed_round: joiner advances bullshark counter to peer's value, not just snapshot round", async () => {
    // Live-bug regression: when the peer is at a much higher round than
    // its latest tx-bearing commit (idle network past gc_depth), the
    // joiner's bullshark.lastCommittedRound was getting stuck at
    // snapshot.round while peer's was much higher. Anti-entropy then
    // detected a fake "behind by N rounds" gap and looped trying to pull
    // certs that don't exist.
    //
    // Fix: SnapshotHeader carries peer_committed_round (peer's bullshark
    // counter at serve time). Joiner advances its counter to that value
    // after install. State is identical because no commits exist in the
    // bundle between snapshot.round and peer_committed_round (verified
    // by the install-time bundle check below).
    const fx = buildCommittedDag({ committeeSize: 1 });
    // Simulate an idle peer: snapshot is at round 2, peer claims it's
    // currently at round 5000 (no tx-bearing commits since round 2).
    fx.peerCommittedRound = 5000;

    const destDag = initDAG({ dbPath: ":memory:" });
    const { server, sourceHandler, destHandler } = makeHandlers({
      sourceDag: fx.sourceDag, destDag, peerCommittedRound: 5000,
    });

    const [, result] = await Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ]);

    // Install descriptor exposes peer_committed_round so peer-sync.js
    // can advance bullshark.markOrderedUpTo to it.
    expect(result.peer_committed_round).toBe(5000);
    expect(result.round).toBe(2);
  });

  test("peer_committed_round: rejects bundle where peer claims older round than snapshot itself", async () => {
    // Sanity check: peer_committed_round < snapshot.round is internally
    // contradictory (peer is supposedly behind its own latest commit).
    const fx = buildCommittedDag({ committeeSize: 1 });
    const destDag = initDAG({ dbPath: ":memory:" });
    const { server, sourceHandler, destHandler } = makeHandlers({
      sourceDag: fx.sourceDag, destDag, peerCommittedRound: 1,
    });

    await expect(Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ])).rejects.toThrow(/peer_committed_round.*snapshot.*round/i);
  });

  test("post-install: joiner's _prev resolves cross-node — fresh submissions chain off installed history", async () => {
    // The full closure of the live bug: a joiner who installed a snapshot
    // must be able to submit a NEW tx whose `prev` (from getRecentPrev())
    // points at an installed tx_id that the source can resolve. Snapshot
    // install uses dag.addTx in tx_id-ASC order; addTx's per-row
    // _updatePrev leaves the ring at [highest_tx_id, second_highest]
    // after the batch — exactly what a fresh bootstrap would compute.
    // Without that update fired correctly, joiner's _prev would still
    // hold genesis tx_ids, and the source — which has its own _prev
    // built from real consensus traffic — would not have seen those
    // genesis-as-prev refs from the joiner.
    const fx = buildCommittedDag({ committeeSize: 1, seedTxs: 4 });
    const destDag = initDAG({ dbPath: ":memory:" });

    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });
    await Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ]);

    // After install, the joiner's _prev must reflect the installed
    // history, not genesis. getRecentPrev returns the top of the ring
    // — should be one of the seeded tx_ids (the one with the highest
    // tx_id in install order, since we install ordered by tx_id ASC).
    const joinerPrev = destDag.getRecentPrev();
    expect(joinerPrev).toHaveLength(2);
    expect(joinerPrev[0]).not.toBe(joinerPrev[1] === joinerPrev[0] ? "genesis-fallback" : null);

    // Both refs must resolve on the joiner itself.
    expect(destDag.getTx(joinerPrev[0])).not.toBeNull();
    expect(destDag.getTx(joinerPrev[1])).not.toBeNull();

    // Both refs must ALSO resolve on the source — that's the cross-node
    // contract that broke on the live federation. If a joiner submits a
    // tx with prev=joinerPrev, the source's commit-handler validation
    // does dag.getTx(prev_id), which must succeed.
    expect(fx.sourceDag.getTx(joinerPrev[0])).not.toBeNull();
    expect(fx.sourceDag.getTx(joinerPrev[1])).not.toBeNull();
  });
});

describe("§69 snapshot ships recent certs for joiner committee derivation", () => {
  // Live regression — 2026-05-02 federation halt:
  //   Node 2 installed snapshot at round=98 with peer_committed=146.
  //   Snapshot shipped state + txs + commits + rotations but NOT certs.
  //   Cert-sync filled rounds [snap.round+1, peer_committed] from peer
  //   (the peer-sync.js `return snap.round` fix), but the joiner still
  //   had no certs from rounds [1, snap.round]. For runtime committee
  //   derivation (post-§4 fix uses cert history), the joiner's K=300
  //   window for any near-future round R extended back into the
  //   pre-snapshot range — where the joiner had no data — causing its
  //   `getActiveCommittee` to differ from full-history nodes for K
  //   rounds after install. Result: mid-flight quorum-asymmetry halt.
  //
  // §69 fix: snapshot ships every cert in
  // `[max(1, peer_committed - K - VOTES_RETENTION_ROUNDS), peer_committed]`.
  // After install the joiner's certificates table covers exactly the
  // K-window the runtime committee derivation reads from, so its
  // `getActiveCommittee` matches full-history nodes from the moment
  // sync completes — no transient halt window.

  test("joiner's certificates table covers the K-window after install", async () => {
    // Seed cert history across rounds [1, round-1] so the snapshot's
    // Phase E has real data to ship. buildCommittedDag's seedCertsFromRound
    // option produces structurally-valid certs (proper hashes, ack stubs)
    // — same canonical form normal consensus would write.
    const fx = buildCommittedDag({
      committeeSize: 1,
      round: 50,
      seedCertsFromRound: 1,
    });

    const destDag = initDAG({ dbPath: ":memory:" });
    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });

    const [, result] = await Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ]);

    // Certs were shipped: 49 seeded + 1 anchor = 50 in [1, 50].
    expect(result.cert_rows_installed).toBeGreaterThan(0);
    expect(fx.seededCerts.length).toBe(49);  // sanity: 49 rounds × 1 author

    // Joiner's DAG has the same cert count for the K-window range as
    // the source. iterateCertsByRoundRange yields every cert in
    // [fromRound, toRound]; both sides' iteration MUST produce the
    // same set after install (canonical projection round-trips
    // identically through SnapshotCertRow.canonical_json).
    const sourceCerts = [...fx.sourceDag.iterateCertsByRoundRange(1, 50)];
    const destCerts = [...destDag.iterateCertsByRoundRange(1, 50)];
    expect(destCerts.length).toBe(sourceCerts.length);

    // Round-by-round identity — same authors at same rounds.
    const keyOf = (c) => `${c.round}:${c.author_node_id}:${c.hash.slice(0, 16)}`;
    expect(destCerts.map(keyOf).sort()).toEqual(sourceCerts.map(keyOf).sort());
  });

  test("joiner's getActiveCommittee derives the same answer as source post-install", async () => {
    // The end-to-end property the §69 fix exists for: after snapshot
    // install, the joiner's `getActiveCommittee` at any round in the
    // K-window-after-snap range MUST equal the source's. Before the
    // fix this was the divergence root cause — joiner saw a smaller
    // producer set than full-history → smaller committee → smaller
    // quorum → asymmetric cert validation → halt.
    const { getActiveCommittee } = require(path.join(SRC, "consensus", "participants"));

    const fx = buildCommittedDag({
      committeeSize: 2,
      round: 100,
      seedCertsFromRound: 1,  // both committee members produce in every round
    });

    const destDag = initDAG({ dbPath: ":memory:" });
    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });

    await Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ]);

    // Pick a query round in the post-snapshot K-window. With K=300
    // (default), the joiner's K-window for any round 100..399 reads
    // back into the snapshotted history. Both nodes MUST agree.
    for (const queryRound of [100, 150, 200, 300, 399]) {
      const sourceCommittee = getActiveCommittee(fx.sourceDag, queryRound);
      const destCommittee = getActiveCommittee(destDag, queryRound);
      expect(destCommittee).toEqual(sourceCommittee);
    }
  });
});

describe("§14 isServingTo: the sender knows which peer it is streaming to", () => {
  test("true only while the serve stream is live, false before and after", async () => {
    const fx = buildCommittedDag({ committeeSize: 1 });
    const destDag = initDAG({ dbPath: ":memory:" });
    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });
    expect(sourceHandler.isServingTo("test-client")).toBe(false);

    let seenLive = false;
    const serve = sourceHandler._handleIncomingSnapshot(server, "test-client");
    const request = destHandler.requestSnapshotFromPeer("test-server", {});
    let settled = false;
    Promise.all([serve, request]).finally(() => { settled = true; });
    while (!settled) {
      if (sourceHandler.isServingTo("test-client")) seenLive = true;
      await new Promise((r) => setImmediate(r));
    }
    const [, result] = await Promise.all([serve, request]);
    expect(result.round).toBe(2);
    expect(seenLive).toBe(true);
    // "sent" is handed to the kernel: the tail is still draining to the joiner
    expect(sourceHandler.isServingTo("test-client")).toBe(true);
    expect(sourceHandler.isServingTo("someone-else")).toBe(false);
    // the joiner's catch-up request proves the download is over
    sourceHandler.advanceCertPin("test-client", 3);
    expect(sourceHandler.isServingTo("test-client")).toBe(false);
  });

  test("the drain grace expires on its own, bounded by DRAIN_GRACE_MAX_MS", async () => {
    const { SNAPSHOT_SERVE } = require("../../../shared/constants");
    const { nowMs } = require("../../../shared/time");
    const fx = buildCommittedDag({ committeeSize: 1 });
    const destDag = initDAG({ dbPath: ":memory:" });
    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });
    await Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ]);
    expect(sourceHandler.isServingTo("test-client")).toBe(true);
    jest.useFakeTimers();
    try {
      jest.setSystemTime(nowMs() + SNAPSHOT_SERVE.DRAIN_GRACE_MAX_MS + 1);
      expect(sourceHandler.isServingTo("test-client")).toBe(false);
    } finally {
      jest.useRealTimers();
    }
  });
});

describe("§14 cert retention pins: the sender keeps what its joiner will need", () => {
  const { SNAPSHOT_SERVE } = require("../../../shared/constants");
  const { nowMs } = require("../../../shared/time");

  test("serving pins the round after the shipped cert tail; catch-up requests move it; release clears it", async () => {
    const fx = buildCommittedDag({ committeeSize: 1 });
    const destDag = initDAG({ dbPath: ":memory:" });
    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });
    expect(sourceHandler.certRetentionFloor()).toBe(0);

    const [, result] = await Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ]);
    // the snapshot shipped certs up to the committed round; the joiner needs the next one on
    expect(sourceHandler.certRetentionFloor()).toBe(result.peer_committed_round + 1);
    expect(destHandler.lastInstallSource()).toBe("test-server");

    // the joiner asks for certs from a later round: it holds everything below
    sourceHandler.advanceCertPin("test-client", result.peer_committed_round + 40);
    expect(sourceHandler.certRetentionFloor()).toBe(result.peer_committed_round + 40);
    // a lower request never moves the pin backwards
    sourceHandler.advanceCertPin("test-client", 1);
    expect(sourceHandler.certRetentionFloor()).toBe(result.peer_committed_round + 40);
    // an unknown peer is a no-op
    sourceHandler.advanceCertPin("nobody", 999);
    expect(sourceHandler.certRetentionFloor()).toBe(result.peer_committed_round + 40);

    sourceHandler.releaseCertPin("test-client");
    expect(sourceHandler.certRetentionFloor()).toBe(0);
  });

  test("while the snapshot ships its own certificates, those are kept too", async () => {
    const fx = buildCommittedDag({ committeeSize: 1 });
    const destDag = initDAG({ dbPath: ":memory:" });
    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });
    let shippedFrom = 0, keptFrom = 0;
    const stream = fx.sourceDag.streamCertificates;
    fx.sourceDag.streamCertificates = (from, to) => {
      shippedFrom = from;
      keptFrom = sourceHandler.certRetentionFloor();
      return stream(from, to);
    };
    await Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ]);
    expect(shippedFrom).toBeGreaterThan(0);
    expect(keptFrom).toBe(shippedFrom);
  });

  test("a joiner that stays away is given up; one that is back within a minute is not", async () => {
    const fx = buildCommittedDag({ committeeSize: 1 });
    const destDag = initDAG({ dbPath: ":memory:" });
    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });
    const [, result] = await Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ]);
    const needs = result.peer_committed_round + 1;
    const start = nowMs();
    jest.useFakeTimers();
    try {
      jest.setSystemTime(start);
      sourceHandler.joinerDisconnected("test-client");
      jest.setSystemTime(start + SNAPSHOT_SERVE.CERT_PIN_RECONNECT_MS - 1);
      expect(sourceHandler.certRetentionFloor()).toBe(needs);
      sourceHandler.joinerConnected("test-client");
      jest.setSystemTime(start + 5 * SNAPSHOT_SERVE.CERT_PIN_RECONNECT_MS);
      expect(sourceHandler.certRetentionFloor()).toBe(needs);

      sourceHandler.joinerDisconnected("test-client");
      jest.setSystemTime(start + 6 * SNAPSHOT_SERVE.CERT_PIN_RECONNECT_MS + 1);
      expect(sourceHandler.certRetentionFloor()).toBe(0);
    } finally {
      jest.useRealTimers();
    }
  });

  test("a joiner further behind than the limit is no longer kept for; others are", async () => {
    const fx = buildCommittedDag({ committeeSize: 1 });
    const destDag = initDAG({ dbPath: ":memory:" });
    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });
    const [, result] = await Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ]);
    const needs = result.peer_committed_round + 1;
    expect(sourceHandler.certRetentionFloor(needs)).toBe(needs);       // exactly at the limit: kept
    expect(sourceHandler.certRetentionFloor(needs + 1)).toBe(0);       // past it: dropped
    expect(sourceHandler.certRetentionFloor()).toBe(0);                // and it stays dropped
  });

  test("a pin outlives the serve but not the leak-guard bound", async () => {
    const fx = buildCommittedDag({ committeeSize: 1 });
    const destDag = initDAG({ dbPath: ":memory:" });
    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });
    await Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ]);
    expect(sourceHandler.certRetentionFloor()).toBeGreaterThan(0);
    jest.useFakeTimers();
    try {
      jest.setSystemTime(nowMs() + SNAPSHOT_SERVE.CERT_PIN_MAX_MS + 1);
      expect(sourceHandler.certRetentionFloor()).toBe(0);
      expect(sourceHandler.isServingTo("test-client")).toBe(false);
    } finally {
      jest.useRealTimers();
    }
  });
});

describe("§14 install marker hygiene (a wedged joiner must not refuse ready on nothing)", () => {
  const { SNAPSHOT_INSTALL_MARKER_KEY, SNAPSHOT_DOWNLOAD } = require("../../../shared/constants");
  const { nowMs } = require("../../../shared/time");

  test("an abort before any row landed clears the in_progress marker", async () => {
    const fx = buildCommittedDag({ committeeSize: 1 });
    const destDag = initDAG({ dbPath: ":memory:" });
    const { server, sourceHandler, destHandler } = makeHandlers({ sourceDag: fx.sourceDag, destDag });
    const originalServerSink = server.sink;
    server.sink = async (src) => {
      await originalServerSink((async function* () {
        let sent = false;
        for await (const frame of src) { if (!sent) { sent = true; yield frame; } }
      })());
    };
    await expect(Promise.all([
      sourceHandler._handleIncomingSnapshot(server, "test-client"),
      destHandler.requestSnapshotFromPeer("test-server", {}),
    ])).rejects.toThrow(/missing SnapshotEnd terminator/i);
    expect(String(destDag.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY) || "")).toBe("");
    expect(await destHandler.resolveStaleInstallMarker()).toBe("none");
  });

  test("an install flag with no progress for 2x the stall timeout is reset by resolveStaleInstallMarker", async () => {
    const destDag = initDAG({ dbPath: ":memory:" });
    const destHandler = createSnapshotHandler({
      dag: destDag,
      network: { node: {}, openStream: () => new Promise(() => {}) },   // the open never returns
      isAuthorizedPeer: () => true,
    });
    const pending = destHandler.requestSnapshotFromPeer("dark-peer", {});
    pending.catch(() => {});
    await new Promise((r) => setImmediate(r));
    expect(destHandler.isInstalling()).toBe(true);
    expect(await destHandler.resolveStaleInstallMarker()).toBe("installing");
    jest.useFakeTimers();
    try {
      jest.setSystemTime(nowMs() + 2 * SNAPSHOT_DOWNLOAD.STALL_MS + 1);
      expect(await destHandler.resolveStaleInstallMarker()).not.toBe("installing");
      expect(destHandler.isInstalling()).toBe(false);
    } finally {
      jest.useRealTimers();
    }
  });
});


// A joiner whose connection died mid-download: the serve's close never settles and
// abort cannot reach it. Mainnet held its only serve slot for two days this way.
describe("snapshot serve: a dead joiner never holds the serve slot", () => {
  afterEach(() => jest.useRealTimers());

  function deadJoinerStream() {
    const state = { closeWriteCalled: false };
    return {
      state,
      source: (async function* () { yield Buffer.alloc(4); })(),
      sink: async (src) => { for await (const _chunk of src) { /* accepted by the kernel */ } },
      closeWrite: () => { state.closeWriteCalled = true; return new Promise(() => {}); },
      abort: () => {},
      close: () => {},
    };
  }

  test("the stall timer releases the slot when closeWrite never settles", async () => {
    jest.useFakeTimers({ doNotFake: ["setImmediate", "nextTick", "queueMicrotask"] });
    const fx = buildCommittedDag({ committeeSize: 1 });
    const handler = createSnapshotHandler({
      dag: fx.sourceDag,
      network: { node: {}, handle: async () => { } },
      isAuthorizedPeer: () => true,
    });
    const ghost = deadJoinerStream();
    let settled = false;
    const serving = handler._handleIncomingSnapshot(ghost, "ghost").then(() => { settled = true; });

    for (let i = 0; i < 500 && !ghost.state.closeWriteCalled; i++) await new Promise((r) => setImmediate(r));
    expect(ghost.state.closeWriteCalled).toBe(true);
    expect(handler.isServingTo("ghost")).toBe(true);

    await jest.advanceTimersByTimeAsync(SNAPSHOT_DOWNLOAD.STALL_MS + 1_000);
    await serving;
    expect(settled).toBe(true);
    expect(handler.isServingTo("ghost")).toBe(false);
  });
});
