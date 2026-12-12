/**
 * @file tests/consensus/rotation-lead-after-activation.test.js
 * @description From the deterministic-commit activation a committee rotation
 * must start at least ROTATION_ACTIVATION_LEAD_ROUNDS after the anchor that
 * commits it, so a node deciding a wave always knows the committee in force.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const rules = require(path.resolve(__dirname, "../../src/validators/business-rules"));
const { CONSENSUS } = require(path.resolve(__dirname, "../../../shared/protocol-constants"));

const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
afterEach(() => { delete process.env[ENV]; });

const dag = {
  getCommitteeRotation: () => null,
  getLatestRotation: () => ({ rotation_number: 0, effective_round: 0 }),
};
const tx = (effective_round) => ({
  rotation_number: 1, effective_round,
  new_committee: [{ node_id: "tip://node/a", public_key: "aa" }],
  payload_hash: "x", cosignatures: [],
});

describe("rotation lead after the activation", () => {
  const LEAD = CONSENSUS.ROTATION_ACTIVATION_LEAD_ROUNDS;

  test("before the activation only 'after the commit round' applies", () => {
    expect(rules.canCommitteeRotation(dag, tx(1002), { commitRound: 1001 }).valid).toBe(true);
  });

  test("after the activation a rotation closer than LEAD rounds is refused", () => {
    process.env[ENV] = "11";
    const r = rules.canCommitteeRotation(dag, tx(1001 + LEAD - 1), { commitRound: 1001 });
    expect(r.valid).toBe(false);
    expect(r.error.message).toMatch(/less than \d+ rounds after commit round 1001/);
    expect(rules.canCommitteeRotation(dag, tx(1001 + LEAD), { commitRound: 1001 }).valid).toBe(true);
  });

  test("a commit round before the activation keeps the old rule", () => {
    process.env[ENV] = "2001";
    expect(rules.canCommitteeRotation(dag, tx(1002), { commitRound: 1001 }).valid).toBe(true);
  });
});
