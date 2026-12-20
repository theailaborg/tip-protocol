#!/usr/bin/env node
/**
 * @file scripts/det-commit-mutations.js
 * @description Mutation checks for the deterministic commit rule: revert one
 * rule at a time and confirm a test fails. Run it in a scratch checkout of
 * this branch, never in a working copy with changes (it edits files and puts
 * them back with `git checkout --`).
 *
 *   node scripts/det-commit-mutations.js REPO_ROOT [ids...]   (default: all)
 *   env OLD_REPO=<checkout of the previous release> adds the mixed-version
 *   test to the mutations marked "mixed".
 *
 * Prints one line per mutation: id, killed or survived, and which suites
 * failed. Exit status 1 when a mutation survives.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const fs = require("fs");
const path = require("path");
const { execFileSync, spawnSync } = require("child_process");

const ROOT = path.resolve(process.argv[2] || path.join(__dirname, "..", ".."));
const only = process.argv.slice(3);

const UNIT = [
  "tests/consensus/deterministic-commit-rules",
  "tests/consensus/deterministic-commit.test",
  "tests/consensus/quorum-safety",
  "tests/consensus/narwhal-round-quorum",
  "tests/consensus/narwhal-join-cap",
  "tests/consensus/parent-quorum-pulled-paths",
  "tests/consensus/rotation-lead-after-activation",
  "tests/consensus/peer-sync",
  "tests/consensus/shadow-decide",
];
const SCEN = "tests/consensus/deterministic-commit-scenarios";
const MIXED = "tests/consensus/deterministic-commit-versions";

const B = "node/src/consensus/bullshark.js";
const N = "node/src/consensus/narwhal.js";
const D = "node/src/consensus/deterministic-commit.js";

// [id, description, file, find, replace, extra suites]
const MUTATIONS = [
  ["v-two", "direct commit at 2 votes", "shared/quorum.js", "V: size - q + 1 }", "V: 2 }"],
  ["v-minus-one", "direct commit at V - 1 votes (n - Q)", "shared/quorum.js", "V: size - q + 1 }", "V: size - q }"],
  ["committee-registry", "committee filtered by today's registry again", "node/src/consensus/participants.js",
    "if (activeAtRound(round + 1)) return [...rotationCommittee].sort();", ""],
  ["restart-mark-all", "restart marks every stored certificate ordered", B, "      _initDeterministicCursor();\n", "\n"],
  ["index-by-count", "anchor index by count, not wave", B,
    "_consensusIndex = det ? Math.max(detIndex, _consensusIndex + 1) : _consensusIndex + 1;", "_consensusIndex = _consensusIndex + 1;"],
  ["time-skip", "anchor time skipped, not lifted", B,
    "    if (!det && (!Number.isInteger(certTs) || certTs <= floor)) {", "    if (det && leaderCert.timestamp <= floor) { return; }\n    if (!det && (!Number.isInteger(certTs) || certTs <= floor)) {"],
  ["gossip-parents", "gossip accepts a certificate short of a parent quorum", N,
    "if (cert.round > 1 && activeAtRound(cert.round)\n      && !_parentsHoldQuorum(", "if (false && cert.round > 1 && activeAtRound(cert.round)\n      && !_parentsHoldQuorum("],
  ["pulled-parents", "catch-up sync and snapshot tail accept short certificates", "node/src/consensus/index.js",
    "const _admitCert = (cert) => parentQuorumRefusal(cert, {", "const _admitCert = (cert) => null && parentQuorumRefusal(cert, {"],
  ["pulled-parents-rule", "parentQuorumRefusal never refuses", "node/src/consensus/parent-quorum.js",
    "  if (!activeAtRound(cert.round)) return null;\n  const hashes", "  return null;\n  const hashes"],
  ["rotation-lead", "rotation may start less than LEAD rounds after its commit", "node/src/validators/business-rules.js",
    "&& effective_round < commitRound + _rotationLead()) {", "&& false) {"],
  ["join-cap", "a node joins past the round it can seal in", N,
    "  function _joinRound(proposed) {\n    if (!activeAtRound(proposed)) return proposed;", "  function _joinRound(proposed) {\n    return proposed;"],
  ["activation-gt", "activation compare off by one (r > R*)", D, "return a !== NEVER && Number(r) >= a;", "return a !== NEVER && Number(r) > a;", ["mixed"]],
  ["activation-wave-gt", "bullshark hands wave W* to the old rule", B,
    "if (!det && waveOfRound(proposeRound) >= activationWave()) {", "if (!det && waveOfRound(proposeRound) > activationWave()) {"],
  ["activation-even", "even activation round accepted", D, "  if (r % 2 === 0) r += 1;\n", "\n", ["mixed"]],
  ["votes-propose-committee", "votes counted on the propose round's committee", B, "      votesAtVoteRound: true,\n", "      votesAtVoteRound: false,\n"],
  ["window-off-by-one", "committee window reads the propose round, not the vote round", D, "return 2 * w + 2 <= Math.max(", "return 2 * w + 1 <= Math.max("],
  ["window-off", "no committee-change window", B, "      canDecide: (w) => canDecideWave(w, _lastCommittedRound),\n", "\n"],
  ["park-behind-old", "a decided anchor commits truncated while an old anchor is parked", B,
    "    if (missingHashes.size > 0 && det) {", "    if (missingHashes.size > 0 && det && (!_pendingAnchorCommit || _pendingAnchorCommit.det)) {"],
  ["old-rule-after", "the old rule may commit after the new one applied an anchor", B,
    "    if (!det && _lastCommittedRound >= 2 * activationWave() + 2) return;\n", "\n"],
  ["round-rules-at-rstar", "round rules start at R*, not R* - 1", N, "const _roundRulesAt = (r) => activeAtRound(r + 1);", "const _roundRulesAt = (r) => activeAtRound(r);"],
  ["round-rules-early", "round rules on before the activation (sensitivity)", N, "const _roundRulesAt = (r) => activeAtRound(r + 1);", "const _roundRulesAt = (r) => true;", ["mixed"]],
  ["seal-no-parents", "own certificate sealed without a parent quorum", N, "      if (backers.size < quorumSize(parentCommittee.size)) {", "      if (false) {"],
  ["count-outsiders", "round quorum counts outsiders and leftovers", N,
    "    if (!_roundRulesAt(_currentRound)) return _roundCertificates.size;", "    return _roundCertificates.size;"],
  ["no-reload", "round set not reloaded on advance (#369)", N, "    if (!_roundRulesAt(_currentRound)) return;\n    for (const [author, c] of _roundCertificates) {", "    return;\n    for (const [author, c] of _roundCertificates) {"],
  ["snapshot-no-rebuild", "snapshot install keeps this process's ordered set", B, "      if (detAnchor) _rebuildOrdered(detAnchor);", "      if (false) _rebuildOrdered(detAnchor);"],
  ["restart-newest-first", "restart inserts the ordered set newest first", B,
    "sort((a, b) => a.round - b.round || String(a.author_node_id).localeCompare(String(b.author_node_id)))) {", "sort((a, b) => b.round - a.round || String(a.author_node_id).localeCompare(String(b.author_node_id)))) {"],
  ["bootstrap-replay", "bootstrap sync replays by round under the rule", "node/src/consensus/peer-sync.js",
    "} else if (activeAtRound(result.toRound) && typeof bullshark.driveCommit === \"function\") {", "} else if (false) {"],
  ["seal-filter-off", "proposer references certificates that fail the parent rule", N,
    "      parentCerts = parentCerts.filter(p => parentQuorumRefusal(p, {", "      parentCerts = parentCerts.filter(p => true || parentQuorumRefusal(p, {"],
  ["anchor-parents-off", "decider accepts an anchor short of a parent quorum", B, "      requireParentQuorum: true,\n", "      requireParentQuorum: false,\n"],
  ["window-extension-off", "no decision past the window when nothing inside it commits", B, "      extendWindow: (anchorHash, w) => _chainIsRotationFree(anchorHash, w),\n", "\n"],
  ["window-extension-ungated", "past the window even when the chain commits a rotation", B, "        if (eff < earliestCommit + CONSENSUS.ROTATION_ACTIVATION_LEAD_ROUNDS) continue;\n        return false;", "        continue;"],
  ["park-no-gap", "a parked decided anchor hides its gap from the back-fill", B, "      _pendingAnchorCommit = { voteRound, anchorCert: leaderCert, missingHashes, timer, missingMinRound, parkedAt: nowMs(), det: true };", "      _pendingAnchorCommit = { voteRound, anchorCert: leaderCert, missingHashes, timer, det: true };"],
  ["restart-below-too", "restart also marks every certificate below the last old-rule anchor", B, "    _rebuildOrdered(anchor);\n    _lastCommittedRound = resumeRound;", "    _rebuildOrdered(anchor);\n    if (!underRule) for (let r = 1; r <= anchor.round; r++) for (const c of dag.getCertificatesByRound(r)) _orderedCertHashes.add(c.hash);\n    _lastCommittedRound = resumeRound;"],
];

function jest(suites, env = {}) {
  const r = spawnSync(process.execPath, ["--experimental-vm-modules", "../node_modules/.bin/jest", "--runInBand", "--forceExit", "--silent", ...suites], {
    cwd: path.join(ROOT, "node"), env: { ...process.env, ...env }, encoding: "utf8", maxBuffer: 1 << 28,
  });
  const out = (r.stdout || "") + (r.stderr || "");
  const failed = [...new Set([...out.matchAll(/FAIL (tests\/\S+)/g)].map(m => m[1]))];
  const summary = (out.match(/Tests:\s+([^\n]+)/) || [])[1] || "";
  return { failed, summary, ok: r.status === 0 };
}

const results = [];
for (const [id, desc, file, find, repl, extra = []] of MUTATIONS) {
  if (only.length && !only.includes(id)) continue;
  const p = path.join(ROOT, file);
  const src = fs.readFileSync(p, "utf8");
  if (!src.includes(find)) { console.log(`${id}\tNOT APPLIED (pattern not found)`); results.push({ id, applied: false }); continue; }
  fs.writeFileSync(p, src.replace(find, repl));
  try {
    const unit = jest(UNIT);
    const scen = jest([SCEN], { DET_SEED_FROM: "1", DET_SEED_TO: "1" });
    let mixed = null;
    if (extra.includes("mixed") && process.env.OLD_REPO) mixed = jest([MIXED, "-t", "mixed"], { VERSIONS_SEED_FROM: "1", VERSIONS_SEED_TO: "1" });
    const failed = [...unit.failed, ...scen.failed, ...(mixed ? mixed.failed : [])];
    const killed = failed.length > 0;
    results.push({ id, desc, killed, failed, unit: unit.summary, scen: scen.summary, mixed: mixed && mixed.summary });
    console.log(`${id}\t${killed ? "KILLED" : "SURVIVED"}\t${desc}\t${failed.join(" ") || "-"}\tunit: ${unit.summary}\tscenarios: ${scen.summary}${mixed ? `\tmixed: ${mixed.summary}` : ""}`);
  } finally {
    execFileSync("git", ["checkout", "--", file], { cwd: ROOT });
  }
}
process.exit(results.some(r => r.applied !== false && !r.killed) ? 1 : 0);
