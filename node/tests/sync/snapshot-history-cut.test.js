/**
 * @file tests/sync/snapshot-history-cut.test.js
 * @description A snapshot's tx and commit history is cut at its header round, and the install leaves
 * the joiner with exactly the attested history: nothing from past the cut, none of its own stale rows.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto, shake256, computeTxId } = require(path.join(SHARED, "crypto"));
const { initDAG } = require(path.join(SRC, "dag"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));

const { buildCommittedDag } = require("../helpers/commit-builder");
const { attemptInstall } = require("../helpers/snapshot-install");

beforeAll(async () => {
  await initCrypto();
  await loadTypes();
});

function lateTx(i) {
  const body = {
    tx_type: "REGISTER_CONTENT",
    timestamp: 1767225900000 + i * 1000,
    prev: [],
    data: { ctid: `tip://content/late-${i}`, origin_code: "OH", content_hash: shake256(`late-${i}`), author_tip_id: "tip://id/seed-author" },
  };
  body.tx_id = computeTxId(body);
  body.signature = "00";
  return body;
}

// A commit row `ahead` rounds past `base`, with its own index, timestamp and root.
function commitAt(base, round, overrides = {}) {
  const ahead = round - base.round;
  return {
    ...base, round,
    consensus_index: base.consensus_index + ahead,
    cert_timestamp: Number(base.cert_timestamp) + ahead * 1000,
    state_merkle_root: shake256(`root-${round}`),
    ...overrides,
  };
}

const STORES = [
  ["sqlite", () => initDAG({ dbPath: ":memory:" })],
  ["memory", () => initDAG({ inMemory: true })],
];

describe("snapshot history is cut at the header round", () => {
  test("txs and commits added while the stream is in flight stay out of the install", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 3 });
    const head = fx.sourceDag.getLatestCommit();
    const late = lateTx(1);
    const destDag = initDAG({ dbPath: ":memory:" });
    await attemptInstall(fx.sourceDag, destDag, {
      chunkSize: 64,
      onFirstServerFrame: () => {
        fx.sourceDag.addTx(late);
        fx.sourceDag.saveCommit(commitAt(head, head.round + 4));
      },
    });
    expect(destDag.getTx(late.tx_id)).toBeFalsy();
    expect(destDag.getCommit(head.round + 4)).toBeFalsy();
    expect(destDag.getLatestCommit().round).toBe(head.round);
    for (const t of fx.seededTxs) expect(destDag.getTx(t.tx_id)).toBeTruthy();
  });

  test("the serve takes its tx cut without a second full sorted pass over the history", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 3 });
    const sortedPasses = [];
    const orig = fx.sourceDag.iterateAllTransactions;
    fx.sourceDag.iterateAllTransactions = function () { sortedPasses.push(1); return orig.call(this); };
    try {
      await attemptInstall(fx.sourceDag, initDAG({ dbPath: ":memory:" }), { chunkSize: 64 });
    } finally {
      fx.sourceDag.iterateAllTransactions = orig;
    }
    expect(sortedPasses).toHaveLength(1);   // the TX phase only
  });

  test("a stream carrying a commit row at or past its header round is refused", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 1 });
    const head = fx.sourceDag.getLatestCommit();
    const realIterate = fx.sourceDag.iterateAllCommitsExcept;
    // A serving peer that does not cut its history at the header.
    fx.sourceDag.iterateAllCommitsExcept = function* (round) { yield* realIterate(round); yield head; };
    const destDag = initDAG({ dbPath: ":memory:" });
    await expect(attemptInstall(fx.sourceDag, destDag, { chunkSize: 64 })).rejects.toThrow(/not cut at the header/);
  });

  test("a commit history that repeats a round is refused", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 1 });
    const head = fx.sourceDag.getLatestCommit();
    const earlier = commitAt(head, head.round - 1, { consensus_index: head.consensus_index - 1, cert_timestamp: Number(head.cert_timestamp) - 1000 });
    fx.sourceDag.saveCommit(earlier);
    const realIterate = fx.sourceDag.iterateAllCommitsExcept;
    fx.sourceDag.iterateAllCommitsExcept = function* (round) { yield* realIterate(round); yield earlier; };
    const destDag = initDAG({ dbPath: ":memory:" });
    await expect(attemptInstall(fx.sourceDag, destDag, { chunkSize: 64 })).rejects.toThrow(/repeats round/);
  });
});

describe.each(STORES)("snapshot install replaces the joiner's history (%s)", (_name, makeDest) => {
  test("the joiner's own stale commit rows give way to the attested history", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 1 });
    const head = fx.sourceDag.getLatestCommit();
    const destDag = makeDest();
    destDag.saveCommit(commitAt(head, head.round, { state_merkle_root: shake256("stale-own-root") }));
    destDag.saveCommit(commitAt(head, head.round + 6));
    await attemptInstall(fx.sourceDag, destDag, { chunkSize: 64 });
    expect(destDag.getCommit(head.round).state_merkle_root).toBe(fx.stateRoot);
    expect(destDag.getCommit(head.round + 6)).toBeFalsy();
    expect(destDag.getLatestCommit().round).toBe(head.round);
  });

  test("local tx rows the snapshot does not carry are pruned", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 2 });
    const destDag = makeDest();
    const own = lateTx(7);
    destDag.addTx(own);
    await attemptInstall(fx.sourceDag, destDag, { chunkSize: 64 });
    expect(destDag.getTx(own.tx_id)).toBeFalsy();
    for (const t of fx.seededTxs) expect(destDag.getTx(t.tx_id)).toBeTruthy();
  });

  test("the joiner's own rotation tx stays when the installed rotation has the same payload", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 1 });
    const destDag = makeDest();
    const rotation0 = destDag.getCommitteeRotation(0);
    const own = { tx_type: "COMMITTEE_ROTATION", timestamp: 1767225600000, prev: [], data: { rotation_number: 0, payload_hash: rotation0.payload_hash }, signature: "00" };
    own.tx_id = computeTxId(own);
    const divergent = { ...own, data: { rotation_number: 0, payload_hash: shake256("divergent-rotation") } };
    delete divergent.tx_id;
    divergent.tx_id = computeTxId(divergent);
    destDag.addTx(own);
    destDag.addTx(divergent);
    await attemptInstall(fx.sourceDag, destDag, { chunkSize: 64 });
    expect(destDag.getTx(own.tx_id)).toBeTruthy();
    expect(destDag.getTx(divergent.tx_id)).toBeFalsy();
  });
});

describe("snapshot install hands the network's anchor count to consensus", () => {
  test("the post-install hook receives the peer's committed round, consensus index and anchor time (none before the activation)", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 1 });
    const head = fx.sourceDag.getLatestCommit();
    const calls = [];
    const destDag = initDAG({ dbPath: ":memory:" });
    await attemptInstall(fx.sourceDag, destDag, {
      chunkSize: 64,
      destOptions: { onSnapshotInstalled: (...args) => calls.push(args) },
    });
    expect(calls).toEqual([[head.round, head.consensus_index, 0]]);
  });

  // A serving node under the deterministic rule: its frontier and anchor count are the snapshot's, and its last anchor was lifted.
  const serving = (head, anchorTs) => ({
    lastCommittedRound: () => head.round,
    stats: () => ({ consensusIndex: head.consensus_index }),
    detLastAnchorTime: () => anchorTs,
  });

  test("under the deterministic rule the header carries the server's last anchor time to the hook", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 1 });
    const head = fx.sourceDag.getLatestCommit();
    const served = Number(head.cert_timestamp) + 5000;
    const calls = [];
    await attemptInstall(fx.sourceDag, initDAG({ dbPath: ":memory:" }), {
      chunkSize: 64,
      sourceOptions: { bullshark: serving(head, served) },
      destOptions: { onSnapshotInstalled: (...args) => calls.push(args) },
    });
    expect(calls).toEqual([[head.round, head.consensus_index, served]]);
  });

  test("a header anchor time older than the snapshot's own anchor time is refused", async () => {
    const fx = buildCommittedDag({ committeeSize: 2, seedTxs: 1 });
    const head = fx.sourceDag.getLatestCommit();
    const calls = [];
    await attemptInstall(fx.sourceDag, initDAG({ dbPath: ":memory:" }), {
      chunkSize: 64,
      sourceOptions: { bullshark: serving(head, Number(head.cert_timestamp) - 1) },
      destOptions: { onSnapshotInstalled: (...args) => calls.push(args) },
    }).catch(() => null);
    expect(calls).toEqual([]);
  });
});
