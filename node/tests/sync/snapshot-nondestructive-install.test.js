/**
 * @file tests/sync/snapshot-nondestructive-install.test.js
 * @description Non-destructive streaming install (install-on-top + reconcile).
 *
 * The install must never leave a node with less state than it started with.
 * The previous design wiped canonical state at the HEADER frame, so a
 * mid-stream failure destroyed entity_keys/nodes and the node then rejected
 * every peer handshake as unauthorized, deadlocking the very resync it
 * needed (prod incident 2026-07-10). Rows now stream as upserts over the
 * existing state; local rows absent from the snapshot are pruned only after
 * the full state phase arrives, and the root check still gates go-live.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto, shake256 } = require(path.join(SHARED, "crypto"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createSnapshotHandler } = require(path.join(SRC, "sync", "snapshot-handler"));
const { computeStateMerkleRoot } = require(path.join(SRC, "consensus", "state-root"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));
const { SNAPSHOT_INSTALL_MARKER_KEY } = require(path.join(SHARED, "constants"));

const { buildCommittedDag } = require("../helpers/commit-builder");
const { attemptInstall } = require("../helpers/snapshot-install");

beforeAll(async () => {
  await initCrypto();
  await loadTypes();
});

const T0 = 1767225600000;

// A functioning node's pre-install state: the peer rows + key material it
// uses to authorize handshakes, plus rows the snapshot source doesn't have
// (fork artifacts a reconciling install must eventually prune).
function seedDestState(destDag) {
  destDag.saveNode({
    node_id: "PEER_NODE_A",
    name: "peer a",
    public_key: "ab".repeat(32),
    status: "active",
    registered_at: T0,
  });
  destDag.saveEntityKey({
    entity_type: "node",
    entity_id: "PEER_NODE_A",
    public_key: "ab".repeat(32),
    algorithm: "ml-dsa-65",
    valid_from_ts: T0,
    valid_to_ts: null,
    source_tx_id: "cafe01",
  });
  destDag.saveIdentity({
    tip_id: "tip://id/US-preexisting001",
    status: "active",
    created_at: T0,
  });
  destDag.saveIdentity({
    tip_id: "tip://id/US-stalefork0001",
    status: "active",
    created_at: T0 + 1,
  });
  destDag.addDedupHash(shake256("stale-fork-content"), T0 + 2, "tip://id/US-stalefork0001");
  destDag.setOwnerHead("id:tip://id/US-stalefork0001", shake256("stale-fork-tx"));
}

function expectDestStateIntact(destDag) {
  expect(destDag.getNode("PEER_NODE_A")).toBeTruthy();
  expect(destDag.getEntityKeyHistory("node", "PEER_NODE_A")).toHaveLength(1);
  expect(destDag.getIdentity("tip://id/US-preexisting001")).toBeTruthy();
  expect(destDag.getIdentity("tip://id/US-stalefork0001")).toBeTruthy();
}

describe("non-destructive install: mid-stream failure", () => {
  test("a truncated install keeps ALL pre-existing state (auth material survives)", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 3 });
    const destDag = initDAG({ dbPath: ":memory:" });
    seedDestState(destDag);

    await expect(
      attemptInstall(fx.sourceDag, destDag, { chunkSize: 8, truncateAfterFraction: 0.6 })
    ).rejects.toThrow();

    // The node it was before the attempt: peers stay authorized, resync can retry.
    expectDestStateIntact(destDag);

    // Nothing went live and the marker still guards the mixed state.
    const latest = fx.sourceDag.getLatestCommit();
    expect(destDag.getCommit(latest.round)).toBeNull();
    expect(String(destDag.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY))).toMatch(/^in_progress/);
  });

  test("crash → retry (no wipe in between) converges to the source's exact state", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 3 });
    const destDag = initDAG({ dbPath: ":memory:" });
    seedDestState(destDag);

    await expect(
      attemptInstall(fx.sourceDag, destDag, { chunkSize: 8, truncateAfterFraction: 0.6 })
    ).rejects.toThrow();
    expectDestStateIntact(destDag);

    const result = await attemptInstall(fx.sourceDag, destDag, { chunkSize: 16 });
    expect(computeStateMerkleRoot(destDag)).toBe(fx.stateRoot);
    expect(destDag.getCommit(result.round)).toBeTruthy();
    const marker = destDag.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY);
    expect(marker == null || marker === "").toBe(true);
  });
});

describe("non-destructive install: reconcile exactness", () => {
  test("a successful install prunes local rows absent from the snapshot and merges overlaps", async () => {
    const fx = buildCommittedDag({
      committeeSize: 2,
      seedTxs: 3,
      preCommitMutate: (d) => {
        d.saveIdentity({ tip_id: "tip://id/US-sharedrow001", status: "active", created_at: T0 });
      },
    });
    const destDag = initDAG({ dbPath: ":memory:" });
    seedDestState(destDag);
    // Overlapping PK with a stale local value: the peer's row must win.
    destDag.saveIdentity({ tip_id: "tip://id/US-sharedrow001", status: "revoked", created_at: T0 });

    await attemptInstall(fx.sourceDag, destDag, { chunkSize: 16 });

    expect(computeStateMerkleRoot(destDag)).toBe(fx.stateRoot);
    expect(destDag.getIdentity("tip://id/US-sharedrow001").status).toBe("active");
    // Every pre-existing row the source doesn't have is gone: exactness.
    expect(destDag.getIdentity("tip://id/US-stalefork0001")).toBeFalsy();
    expect(destDag.getIdentity("tip://id/US-preexisting001")).toBeFalsy();
    expect(destDag.getNode("PEER_NODE_A")).toBeFalsy();
    expect(destDag.getEntityKeyHistory("node", "PEER_NODE_A")).toHaveLength(0);
    expect(destDag.getOwnerHead("id:tip://id/US-stalefork0001")).toBeFalsy();
  });

  test("same-PK-different-value rows on first-write-wins tables converge to the peer's value", async () => {
    const H = shake256("colliding-dedup-content");
    const fx = buildCommittedDag({
      committeeSize: 2,
      preCommitMutate: (d) => {
        d.addDedupHash(H, T0 + 100, "tip://id/US-sourceowner1");
        d.saveProtocolParam({ param_key: "test_param", value: 42, effective_from_height: 5, update_tx_id: "aa01" });
      },
    });
    const destDag = initDAG({ dbPath: ":memory:" });
    // Same PKs, different bytes: addDedupHash / saveProtocolParam are
    // first-write-wins at runtime, so a plain re-apply would keep the stale
    // local value forever and the root check would fail on every retry.
    destDag.addDedupHash(H, T0 + 999, "tip://id/US-staleowner01");
    destDag.saveProtocolParam({ param_key: "test_param", value: 1, effective_from_height: 5, update_tx_id: "bb02" });

    await attemptInstall(fx.sourceDag, destDag, { chunkSize: 16 });
    expect(computeStateMerkleRoot(destDag)).toBe(fx.stateRoot);
  });
});

describe("non-destructive install: rotation history", () => {
  test("a local rotation past the snapshot's history, and its tx, do not survive the install", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 3 });
    const destDag = initDAG({ dbPath: ":memory:" });
    const shipped = [...fx.sourceDag.getRotationsFromGenesis()].map(r => r.rotation_number);
    const forked = Math.max(...shipped) + 1;
    const latest = fx.sourceDag.getLatestRotation();
    destDag.saveCommitteeRotation({ ...latest, rotation_number: forked, effective_round: latest.effective_round + 1000, prev_rotation: forked - 1, payload_hash: shake256("forked-rotation") });
    const forkTx = destDag.addTx({ tx_type: "COMMITTEE_ROTATION", timestamp: T0 + 9, data: { rotation_number: forked, payload_hash: shake256("forked-rotation") }, signature: "00" });

    await attemptInstall(fx.sourceDag, destDag, { chunkSize: 16 });

    expect(destDag.getCommitteeRotation(forked)).toBeFalsy();
    expect(destDag.getLatestRotation().rotation_number).toBe(Math.max(...shipped));
    expect(destDag.getTx(forkTx.tx_id)).toBeNull();
  });
});

describe("non-destructive install: one install at a time", () => {
  test("resetting the install guard mid-install keeps the running install exclusive", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 3 });
    const destDag = initDAG({ dbPath: ":memory:" });
    let installingAfterReset = null;
    let second = "not requested";
    await attemptInstall(fx.sourceDag, destDag, {
      chunkSize: 16,
      midStream: async (handler) => {
        handler.resetInstallState();          // anti-entropy starting a new sync cycle
        installingAfterReset = handler.isInstalling();
        if (installingAfterReset) second = await handler.requestSnapshotFromPeer("other-peer", {});
      },
    });
    expect(installingAfterReset).toBe(true);
    expect(second).toBeNull();
    expect(computeStateMerkleRoot(destDag)).toBe(fx.stateRoot);
  });

  test("an install wedged on a hung open is cleared and commit ordering resumes", async () => {
    const { SNAPSHOT_DOWNLOAD } = require(path.join(SHARED, "constants"));
    const { nowMs } = require(path.join(SHARED, "time"));
    const destDag = initDAG({ dbPath: ":memory:" });
    let paused = false;
    const resumed = [];
    const bullshark = {
      pauseOrdering: () => { paused = true; },
      resumeOrdering: (r) => { paused = false; resumed.push(r); },
      orderingPaused: () => paused,
    };
    const handler = createSnapshotHandler({
      dag: destDag, bullshark, isAuthorizedPeer: () => true,
      network: { node: {}, openStream: () => new Promise(() => { }) },   // never opens
    });
    jest.useFakeTimers({ doNotFake: ["setImmediate", "queueMicrotask", "nextTick"] });
    try {
      handler.requestSnapshotFromPeer("hung-peer", {});
      await Promise.resolve();
      expect(handler.isInstalling()).toBe(true);
      expect(paused).toBe(true);
      jest.setSystemTime(nowMs() + 2 * SNAPSHOT_DOWNLOAD.STALL_MS + 1000);
      await handler.resolveStaleInstallMarker();
      expect(handler.isInstalling()).toBe(false);
      expect(paused).toBe(false);
      expect(resumed).toHaveLength(1);
    } finally {
      jest.useRealTimers();
    }
  });
});

describe("non-destructive install: commit ordering around a failed or abandoned install", () => {
  const { SNAPSHOT_DOWNLOAD } = require(path.join(SHARED, "constants"));
  const { nowMs } = require(path.join(SHARED, "time"));
  function orderingRecorder() {
    let paused = false;
    const resumed = [];
    return {
      pauseOrdering: () => { paused = true; },
      resumeOrdering: (r) => { paused = false; resumed.push(r); },
      orderingPaused: () => paused,
      setConsensusIndex() { },
      resumed,
    };
  }
  const onlyDateFaked = { doNotFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval", "setImmediate", "queueMicrotask", "nextTick", "performance", "hrtime"] };

  test("a failed install that left rows behind keeps ordering paused until a later install lands", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 3 });
    const destDag = initDAG({ dbPath: ":memory:" });
    seedDestState(destDag);
    const bullshark = orderingRecorder();
    await expect(
      attemptInstall(fx.sourceDag, destDag, { chunkSize: 16, truncateAfterFraction: 0.9, destOptions: { bullshark } })
    ).rejects.toThrow();
    expect(bullshark.orderingPaused()).toBe(true);
    expect(bullshark.resumed).toHaveLength(0);

    await attemptInstall(fx.sourceDag, destDag, { chunkSize: 16, destOptions: { bullshark } });
    expect(bullshark.orderingPaused()).toBe(false);
    expect(bullshark.resumed).toHaveLength(1);
    expect(computeStateMerkleRoot(destDag)).toBe(fx.stateRoot);
  });

  test("an abandoned open that settles late leaves the newer install's state and pause alone", async () => {
    const destDag = initDAG({ dbPath: ":memory:" });
    const bullshark = orderingRecorder();
    const opens = [];
    const handler = createSnapshotHandler({
      dag: destDag, bullshark, isAuthorizedPeer: () => true,
      network: { node: {}, openStream: () => new Promise((resolve, reject) => opens.push({ resolve, reject })) },
    });
    jest.useFakeTimers(onlyDateFaked);
    try {
      const first = handler.requestSnapshotFromPeer("hung-peer", {}).catch((e) => e);
      await Promise.resolve();
      jest.setSystemTime(nowMs() + 2 * SNAPSHOT_DOWNLOAD.STALL_MS + 1000);
      await handler.resolveStaleInstallMarker();          // clears the wedged first install
      const second = handler.requestSnapshotFromPeer("next-peer", {}).catch((e) => e);
      await Promise.resolve();
      expect(handler.isInstalling()).toBe(true);
      expect(bullshark.orderingPaused()).toBe(true);

      opens[0].resolve({ sink: async () => { }, source: (async function* () { })(), close() { } });
      expect(String(await first)).toMatch(/superseded/);
      expect(handler.isInstalling()).toBe(true);          // still the second install's
      expect(bullshark.orderingPaused()).toBe(true);

      opens[1].reject(new Error("dial failed"));
      await second;
      expect(handler.isInstalling()).toBe(false);
      expect(bullshark.orderingPaused()).toBe(false);
    } finally {
      jest.useRealTimers();
    }
  });

  test("a slow phase after the header is not mistaken for a wedged open", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 3 });
    const destDag = initDAG({ dbPath: ":memory:" });
    const bullshark = orderingRecorder();
    let verdict = null;
    let pausedDuring = null;
    jest.useFakeTimers(onlyDateFaked);
    try {
      await attemptInstall(fx.sourceDag, destDag, {
        chunkSize: 16, destOptions: { bullshark },
        midStream: async (handler) => {
          jest.setSystemTime(nowMs() + 3 * SNAPSHOT_DOWNLOAD.STALL_MS);
          verdict = await handler.resolveStaleInstallMarker();
          pausedDuring = bullshark.orderingPaused();
        },
      });
    } finally {
      jest.useRealTimers();
    }
    expect(verdict).toBe("installing");
    expect(pausedDuring).toBe(true);
    expect(computeStateMerkleRoot(destDag)).toBe(fx.stateRoot);
  });

  test("a reboot with the install marker set commits nothing until the marker resolves", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 3 });
    const bullshark = orderingRecorder();
    const handler = createSnapshotHandler({ dag: fx.sourceDag, bullshark, network: { node: {} }, isAuthorizedPeer: () => true });
    fx.sourceDag.setConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY, "in_progress:2");
    expect(await handler.recoverInterruptedInstall()).toBe(true);
    expect(bullshark.orderingPaused()).toBe(true);
    expect(await handler.resolveStaleInstallMarker()).toBe("cleared");   // state still equals its attested head
    expect(bullshark.orderingPaused()).toBe(false);
  });
});

describe("non-destructive install: regression refusal", () => {
  test("a snapshot older than our attested head is refused when our state is consistent", async () => {
    const oldFx = buildCommittedDag({ committeeSize: 2, round: 2 });
    // Dest holds a NEWER attested commit (round 5) and reproduces its root.
    const newFx = buildCommittedDag({ committeeSize: 2, round: 5 });

    await expect(
      attemptInstall(oldFx.sourceDag, newFx.sourceDag, { chunkSize: 16 })
    ).rejects.toThrow(/refusing regression/);
  });

  test("a snapshot older than our attested head IS accepted when our state is broken (regress-then-replay)", async () => {
    const oldFx = buildCommittedDag({ committeeSize: 2, round: 2 });
    const newFx = buildCommittedDag({ committeeSize: 2, round: 5 });
    // Drift the dest's state away from its own attested head: mixed state,
    // exactly the shape a botched install leaves behind.
    newFx.sourceDag.saveIdentity({ tip_id: "tip://id/US-mixedblend001", status: "active", created_at: T0 });

    const result = await attemptInstall(oldFx.sourceDag, newFx.sourceDag, { chunkSize: 16 });
    expect(result.round).toBe(2);
    expect(computeStateMerkleRoot(newFx.sourceDag)).toBe(oldFx.stateRoot);
  });

  test("a majority-confirmed recovery installs an older snapshot over a consistent local head and takes its history", async () => {
    const oldFx = buildCommittedDag({ committeeSize: 2, round: 2 });
    const newFx = buildCommittedDag({ committeeSize: 2, round: 5 });

    const result = await attemptInstall(oldFx.sourceDag, newFx.sourceDag, { chunkSize: 16, requestOptions: { allowRegression: true } });
    expect(result.round).toBe(2);
    expect(computeStateMerkleRoot(newFx.sourceDag)).toBe(oldFx.stateRoot);
    // Our round-5 commit was never the network's: the history now ends at the snapshot's head.
    expect(newFx.sourceDag.getLatestCommit().round).toBe(2);
    expect(newFx.sourceDag.getLatestCommit().state_merkle_root).toBe(oldFx.stateRoot);
  });
});

describe("the last applied anchor and the install marker", () => {
  const marker = (dag) => String(dag.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY) || "");
  const quiet = { node: {}, openStream: async () => ({}) };
  const install = (fx, dag, onSnapshotInstalled, extra = {}) => attemptInstall(fx.sourceDag, dag, { chunkSize: 16, ...extra, destOptions: { onSnapshotInstalled, ...extra.destOptions } });

  test("the anchor is stored first, then the marker is cleared, then this node's own records are looked at", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 3 });
    const destDag = initDAG({ dbPath: ":memory:" });
    const seen = [];
    await install(fx, destDag, () => { seen.push(["anchor", marker(destDag)]); }, { destOptions: { narwhal: { markSnapshotInstalled: () => seen.push(["records", marker(destDag)]) } } });
    expect(seen).toEqual([["anchor", "in_progress:2:final"], ["records", ""]]);
  });

  test("an anchor the store refused fails the install; only a whole install ends it, not the right root", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 3 });
    const destDag = initDAG({ dbPath: ":memory:" });
    seedDestState(destDag);
    await expect(install(fx, destDag, () => false)).rejects.toThrow(/could not be stored/);
    expect(computeStateMerkleRoot(destDag)).toBe(fx.stateRoot);
    expect(marker(destDag)).toBe("in_progress:2:final");
    const again = createSnapshotHandler({ dag: destDag, network: quiet, isAuthorizedPeer: () => true });   // the next start
    expect(await again.recoverInterruptedInstall()).toBe(true);
    expect(await again.resolveStaleInstallMarker()).toBe("inconsistent");
    // One that breaks off meanwhile does not make it resolvable again.
    const seen = [], write = destDag.setConsensusMeta;
    destDag.setConsensusMeta = (k, v, ...rest) => { if (k === SNAPSHOT_INSTALL_MARKER_KEY) seen.push(v); return write(k, v, ...rest); };
    await expect(install(fx, destDag, () => true, { truncateAfterFraction: 0.6 })).rejects.toThrow();
    destDag.setConsensusMeta = write;
    expect(new Set(seen)).toEqual(new Set(["in_progress:2:final"]));   // a stop at any moment leaves it
    expect(marker(destDag)).toBe("in_progress:2:final");
    await install(fx, destDag, () => true);
    expect(marker(destDag)).toBe("");
  });

  test("a failure while the anchor is stored fails the install too", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 3 });
    const destDag = initDAG({ dbPath: ":memory:" });
    await expect(install(fx, destDag, () => { throw new Error("read failed"); })).rejects.toThrow(/could not be stored/);
    expect(marker(destDag)).toBe("in_progress:2:final");
  });

  test("an attempt that ends before its first row leaves the marker of an earlier one", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 3 });
    const destDag = initDAG({ dbPath: ":memory:" });
    seedDestState(destDag);
    destDag.beginBulkInstall = () => { throw new Error("stopped"); };
    for (const before of ["in_progress:1", "in_progress:1:final", ""]) {
      destDag.setConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY, before);
      await expect(install(fx, destDag, () => true)).rejects.toThrow(/stopped/);
      expect(marker(destDag)).toBe(before);
    }
  });
});

describe("non-destructive install: stale marker resolution", () => {
  // A kept-state node that catches back up via the cert tail has no install
  // to clear its marker; resolveStaleInstallMarker must release it iff the
  // state root reproduces the latest commit's attested root.
  test("marker clears when state root matches the attested latest commit", async () => {
    const fx = buildCommittedDag({ committeeSize: 2 });
    const handler = createSnapshotHandler({
      dag: fx.sourceDag,
      network: { node: {}, openStream: async () => ({}) },
      isAuthorizedPeer: () => true,
    });
    fx.sourceDag.setConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY, "in_progress:2");

    expect(await handler.resolveStaleInstallMarker()).toBe("cleared");
    const marker = fx.sourceDag.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY);
    expect(marker == null || marker === "").toBe(true);
  });

  test("marker stays when state has drifted from the attested root (resync required)", async () => {
    const fx = buildCommittedDag({ committeeSize: 2 });
    const handler = createSnapshotHandler({
      dag: fx.sourceDag,
      network: { node: {}, openStream: async () => ({}) },
      isAuthorizedPeer: () => true,
    });
    fx.sourceDag.saveIdentity({ tip_id: "tip://id/US-driftedrow001", status: "active", created_at: T0 });
    fx.sourceDag.setConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY, "in_progress:2");

    expect(await handler.resolveStaleInstallMarker()).toBe("inconsistent");
    expect(String(fx.sourceDag.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY))).toMatch(/^in_progress/);
  });

  test("no-op without a marker", async () => {
    const fx = buildCommittedDag({ committeeSize: 2 });
    const handler = createSnapshotHandler({
      dag: fx.sourceDag,
      network: { node: {}, openStream: async () => ({}) },
      isAuthorizedPeer: () => true,
    });
    expect(await handler.resolveStaleInstallMarker()).toBe("none");
  });
});

describe("non-destructive install: boot recovery", () => {
  test("boot recovery after an interrupted install keeps state and re-signals resync", async () => {
    const destDag = initDAG({ dbPath: ":memory:" });
    seedDestState(destDag);
    destDag.setConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY, "in_progress:5");

    const bootHandler = createSnapshotHandler({
      dag: destDag,
      network: { node: {}, openStream: async () => ({}) },
      isAuthorizedPeer: () => true,
    });
    expect(await bootHandler.recoverInterruptedInstall()).toBe(true);

    // Mixed state stays: the node keeps authorizing peers so the resync it
    // just signalled can actually fetch a snapshot. The retry reconciles.
    expectDestStateIntact(destDag);
    expect(String(destDag.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY))).toMatch(/^in_progress/);
  });
});

describe("non-destructive install: a commit landing while the snapshot streams", () => {
  // Stand-in for bullshark's ordering: an anchor commit applies at once unless paused.
  function commitEngine(dag) {
    let paused = false;
    const pending = [];
    const apply = (post) => { post.txId = dag.addTx(post.tx).tx_id; dag.saveContent(post.content); };
    return {
      pauseOrdering() { paused = true; },
      resumeOrdering() { paused = false; while (pending.length) apply(pending.shift()); },
      orderingPaused: () => paused,
      setConsensusIndex() { },
      commit(post) { if (paused) pending.push(post); else apply(post); },
    };
  }

  test("the post survives: commits wait for the install instead of being pruned by its reconcile", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 3 });
    const destDag = initDAG({ dbPath: ":memory:" });
    const engine = commitEngine(destDag);
    const ctid = "tip://c/OH-midinstall0001-0001";
    const post = {
      tx: { tx_type: "REGISTER_CONTENT", timestamp: T0 + 50, data: { ctid }, signature: "00" },
      content: {
        ctid, author_tip_id: "tip://id/US-midinstall001", signer_tip_id: "tip://id/US-midinstall001",
        origin_code: "OH", content_hash: "cd".repeat(32), cna_version: "2.2", authors: [],
        attribution_mode: "signer_authored", extras: {}, registered_urls: [], status: "registered", registered_at: T0 + 50,
      },
    };

    await attemptInstall(fx.sourceDag, destDag, {
      chunkSize: 16,
      destOptions: { bullshark: engine },
      midStream: async () => { engine.commit(post); await destDag.flush(); },
    });

    // Before the fix: content row pruned at END, tx row kept, so replay skips it forever.
    expect(post.txId).toBeTruthy();
    expect(destDag.getTx(post.txId)).not.toBeNull();
    expect(destDag.getContent(ctid)).toBeTruthy();
  });
});
