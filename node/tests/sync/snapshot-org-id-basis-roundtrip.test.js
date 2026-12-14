/**
 * @file tests/sync/snapshot-org-id-basis-roundtrip.test.js
 * @description An organization's org_id_basis must survive a real snapshot
 * round trip onto a fresh memory and SQLite joiner, with orgs that never had
 * it still canonicalizing without the key. A dropped value shows up on the
 * joiner as a state-root mismatch.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */
"use strict";

const path = require("path");
const os = require("os");
const fs = require("fs");

const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");
const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const { nowMs } = require(path.join(SHARED, "time"));
const { initDAG } = require(path.join(SRC, "dag"));
const { computeStateMerkleRoot } = require(path.join(SRC, "consensus", "state-root"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));
const { buildCommittedDag } = require("../helpers/commit-builder");
const { attemptInstall } = require("../helpers/snapshot-install");

const LAB = "tip://id/US-orgbasisrt000001";
const ATTACHED = "tip://id/US-orgbasisrt000002";
const PLAIN = "tip://id/US-orgbasisrt000003";

beforeAll(async () => {
  await initCrypto();
  await loadTypes();
});

function _org(tipId, extra) {
  return {
    tip_id: tipId, region: "US", public_key: generateMLDSAKeypair().publicKey,
    algorithm: "ml-dsa-65", tip_id_type: "organization", verification_tier: "T1", status: "active",
    creator_name: "Round Trip Org", registered_at: 1779800000000, ...extra,
  };
}

function _orgRows(dag) {
  const rows = [];
  for (const { table, row } of dag.iterateCanonicalState()) {
    if (table === "identities" && row.tip_id.startsWith("tip://id/US-orgbasisrt")) rows.push(row);
  }
  return rows.sort((a, b) => a.tip_id.localeCompare(b.tip_id));
}

function _source() {
  return buildCommittedDag({
    committeeSize: 2,
    preCommitMutate: (d) => {
      d.saveIdentity(_org(LAB, { org_id_basis: "lab_issued" }));
      d.saveIdentity(_org(ATTACHED, { org_id_basis: "registry" }));
      d.saveIdentity(_org(PLAIN, {}));
    },
  });
}

async function _assertRoundTrip(fx, destDag) {
  const result = await attemptInstall(fx.sourceDag, destDag, { chunkSize: 7 });
  expect(result.state_merkle_root).toBe(fx.stateRoot);

  expect(destDag.getIdentity(LAB).org_id_basis).toBe("lab_issued");
  expect(destDag.getIdentity(ATTACHED).org_id_basis).toBe("registry");
  expect(destDag.getIdentity(PLAIN).org_id_basis ?? null).toBeNull();

  expect(_orgRows(destDag)).toEqual(_orgRows(fx.sourceDag));
  expect(computeStateMerkleRoot(destDag)).toBe(fx.stateRoot);
}

describe("org_id_basis survives a snapshot round trip", () => {
  test("memory store joiner", async () => {
    const fx = _source();
    const rows = _orgRows(fx.sourceDag);
    expect(rows.find(r => r.tip_id === PLAIN).org_id_basis).toBeUndefined();
    await _assertRoundTrip(fx, initDAG({ dbPath: ":memory:" }));
  });

  test("sqlite store joiner", async () => {
    const dbPath = path.join(os.tmpdir(), `tip-orgbasis-rt-${nowMs()}-${Math.random().toString(36).slice(2)}.db`);
    try {
      await _assertRoundTrip(_source(), initDAG({ dbPath }));
    } finally {
      for (const ext of ["", "-wal", "-shm"]) { try { fs.unlinkSync(dbPath + ext); } catch { /* ignore */ } }
    }
  });
});
