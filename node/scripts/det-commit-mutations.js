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
  "tests/consensus/certificate-parents-bound",
  "tests/consensus/cert-gate",
  "tests/consensus/sealed-unreachable-requeue",
  "tests/consensus/bullshark-rotation-proposer",
  "tests/consensus/commit-round-boundary",
  "tests/consensus/deterministic-commit-binding",
  "tests/sync/snapshot-anchor-time",
  "tests/consensus/commit-handler-committee-rotation",
];
const SCEN = "tests/consensus/deterministic-commit-scenarios";
const MIXED = "tests/consensus/deterministic-commit-versions";

const B = "node/src/consensus/bullshark.js";
const N = "node/src/consensus/narwhal.js";
const D = "node/src/consensus/deterministic-commit.js";
const CE = "node/src/consensus/certificate.js";
const SD = "node/src/consensus/shadow-decide.js";
const CH = "node/src/consensus/commit-handler.js";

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
    "  function _joinRound(proposed, { fallback = proposed } = {}) {\n    if (!activeAtRound(proposed)) return proposed;", "  function _joinRound(proposed, { fallback = proposed } = {}) {\n    return proposed;"],
  ["activation-gt", "activation compare off by one (r > R*)", D, "return a !== NEVER && Number(r) >= a;", "return a !== NEVER && Number(r) > a;", ["mixed"]],
  ["activation-wave-gt", "bullshark hands wave W* to the old rule", B,
    "if (!det && waveOfRound(proposeRound) >= activationWave()) {", "if (!det && waveOfRound(proposeRound) > activationWave()) {"],
  ["activation-even", "even activation round accepted", D, "  if (r % 2 === 0) r += 1;\n", "\n", ["mixed"]],
  ["votes-propose-committee", "votes counted on the propose round's committee", B, "      votesAtVoteRound: (w) => w >= bindingWave(),\n", "      votesAtVoteRound: false,\n"],
  ["window-off-by-one", "committee window reads the propose round, not the vote round", D, "return 2 * w + 2 <= Math.max(", "return 2 * w + 1 <= Math.max("],
  ["window-off", "no committee-change window", B, "      canDecide: (w) => canDecideWave(w, _lastCommittedRound),\n", "\n"],
  ["park-behind-old", "a decided anchor commits truncated while an old anchor is parked", B,
    "    if (missingHashes.size > 0 && det) {", "    if (missingHashes.size > 0 && det && (!_pendingAnchorCommit || _pendingAnchorCommit.det)) {"],
  ["old-rule-after", "the old rule may commit after the new one applied an anchor", B,
    "    if (!det && _lastCommittedRound >= 2 * activationWave() + 2) return;\n", "\n"],
  ["round-rules-at-rstar", "round rules start at R*, not R* - 1", N, "const _roundRulesAt = (r) => activeAtRound(r + 1);", "const _roundRulesAt = (r) => activeAtRound(r);"],
  ["round-rules-early", "round rules on before the activation (sensitivity)", N, "const _roundRulesAt = (r) => activeAtRound(r + 1);", "const _roundRulesAt = (r) => true;", ["mixed"]],
  ["seal-no-parents", "own batch made (and sealed) without a parent quorum", N, "    if (backers < quorumSize(parentCommittee.size)) return null;", "    if (false) return null;"],
  ["count-outsiders", "round quorum counts outsiders and leftovers", N,
    "    if (!_roundRulesAt(_currentRound)) return _roundCertificates.size;", "    return _roundCertificates.size;"],
  ["no-reload", "round set not reloaded on advance (#369)", N, "    if (!_roundRulesAt(_currentRound)) return;\n    for (const [author, c] of _roundCertificates) {", "    return;\n    for (const [author, c] of _roundCertificates) {"],
  ["snapshot-no-rebuild", "snapshot install keeps this process's ordered set", B, "      if (detAnchor) _rebuildOrdered(detAnchor);", "      if (false) _rebuildOrdered(detAnchor);"],
  ["restart-newest-first", "restart inserts the ordered set newest first", B,
    "sort((a, b) => a.round - b.round || String(a.author_node_id).localeCompare(String(b.author_node_id)))) {", "sort((a, b) => b.round - a.round || String(a.author_node_id).localeCompare(String(b.author_node_id)))) {"],
  ["bootstrap-replay", "bootstrap sync replays by round under the rule", "node/src/consensus/peer-sync.js",
    "} else if (activeAtRound(result.toRound) && typeof bullshark.driveCommit === \"function\") {", "} else if (false) {"],
  ["seal-filter-off", "proposer references certificates that fail the parent rule", N,
    "      if (!_passesParentRule(p)) continue;", "      if (false) continue;"],
  ["anchor-parents-off", "decider accepts an anchor short of a parent quorum", B, "      requireParentQuorum: true,\n", "      requireParentQuorum: false,\n"],
  ["window-extension-off", "no decision past the window when nothing inside it commits", B, "      extendWindow: (anchorHash, w) => _chainIsRotationFree(anchorHash, w),\n", "\n"],
  ["window-extension-ungated", "past the window even when the chain commits a rotation", B, "        holding.push({ tx, eff });", "        continue;"],
  ["park-no-gap", "a parked decided anchor hides its gap from the back-fill", B, "      _pendingAnchorCommit = { voteRound, anchorCert: leaderCert, missingHashes, timer, missingMinRound, parkedAt: nowMs(), det: true };", "      _pendingAnchorCommit = { voteRound, anchorCert: leaderCert, missingHashes, timer, det: true };"],
  ["restart-below-too", "restart also marks every certificate below the last old-rule anchor", B, "    _rebuildOrdered(anchor);\n    _lastCommittedRound = resumeRound;", "    _rebuildOrdered(anchor);\n    if (!underRule) for (let r = 1; r <= anchor.round; r++) for (const c of dag.getCertificatesByRound(r)) _orderedCertHashes.add(c.hash);\n    _lastCommittedRound = resumeRound;"],
  // Acks bind the parent set (certificate equivocation).
  ["parent-digest-off", "the bound batch hash leaves the parents out (acks do not cover them)", CE,
    ":${parentsDigest(parentHashes)}:${createdAt}`);", "::${createdAt}`);"],
  ["receiver-match-off", "a receiver checks the batch signature, not that its hash covers the certificate's parents", CE,
    "  const batchResult = batchVerified ? _verifyBatchHash(cert.batch, hashOpts) : verifyBatch(cert.batch, authorKey, hashOpts);",
    "  const batchResult = bound ? { valid: mldsaVerify(cert.batch.hash, cert.batch.signature, authorKey) } : (batchVerified ? _verifyBatchHash(cert.batch, hashOpts) : verifyBatch(cert.batch, authorKey, hashOpts));"],
  ["double-ack", "an acker signs a second batch for one (round, author)", N, "      if (priorVote.batch_hash !== batch.hash) {", "      if (false && priorVote.batch_hash !== batch.hash) {"],
  ["format-early", "parents bound one round early (from R* - 1)", CE, "function parentsBoundAt(round) {\n  return bindingActiveAtRound(round);", "function parentsBoundAt(round) {\n  return bindingActiveAtRound(Number(round) + 1);", ["mixed"]],
  ["format-late", "parents bound one round late (from R* + 1)", CE, "function parentsBoundAt(round) {\n  return bindingActiveAtRound(round);", "function parentsBoundAt(round) {\n  return bindingActiveAtRound(Number(round) - 1);"],
  ["acker-parents-off", "an acker signs a batch without checking its parents", N, "      const pc = _batchParentsCheck(batch);", "      const pc = {};"],
  ["batch-time-unsigned", "the bound batch hash leaves the time out (acks do not cover it)", CE,
    ":${parentsDigest(parentHashes)}:${createdAt}`);", ":${parentsDigest(parentHashes)}:`);"],
  ["acker-time-off", "an acker signs a batch timed far ahead of its clock", N, "t > nowMs() + BATCH_TIME_MAX_AHEAD_MS", "false"],
  ["presence-acks", "presence counts the acks a certificate carries", B, "          if (parentsBoundAt(cert.round)) continue;\n", "\n"],
  ["outsider-acks", "acks from outside the round's committee count toward a certificate", CE,
    "    if (members && !members.has(ack.acker_node_id)) {", "    if (false) {"],
  ["batch-fast-forward", "a peer batch moves a node to the round it claims", N,
    "_joinRound(batch.round, { fallback: _currentRound })", "_joinRound(batch.round)"],
  ["sync-exit-claimed", "a node leaving sync rejoins at the round a peer reports", "node/src/consensus/peer-sync.js",
    "const targetRound = activeAtRound(reported + 1)", "const targetRound = false"],
  ["old-park-folded", "the rule decides past an old-rule anchor parked across the activation", B,
    "    if (_pendingAnchorCommit && !_pendingAnchorCommit.det) return;\n", "\n"],
  ["snapshot-anchor-time-off", "a snapshot install ignores the server's lifted anchor time", B,
    "              Number.isSafeInteger(lastAnchorTs) ? lastAnchorTs : 0,\n", "\n"],
  ["rotation-hold-proposer-off", "a rotation is proposed in the 2 x LEAD rounds before the activation", B,
    "    if (!activeAtRound(boundaryRound) && activeAtRound(boundaryRound + 2 * holdLead)) {", "    if (false) {"],
  ["rotation-hold-rule-off", "a rotation taking effect around the activation is accepted", "node/src/validators/business-rules.js",
    "    && effective_round >= detActivation - _rotationLead() && effective_round < detActivation + 2 * _rotationLead()) {", "    && false) {"],
  ["rotation-gate-unsigned", "an unsigned rotation record holds the decision past the window", B,
    "        if (_rotationSignatureState(tx) === \"unsigned\") continue;\n", "\n"],
  ["rotation-gate-any-number", "a rotation record that is not the next one holds the decision past the window", B,
    "        if (latestRotation != null && Number(tx.data && tx.data.rotation_number) !== latestRotation + 1) continue;\n", "\n"],
  ["votes-floor-off", "after a restart a batch whose earlier vote was pruned is signed again", N,
    "    if (batch.round < _currentRound - horizon || batch.round < _votesFloor) {", "    if (batch.round < _currentRound - horizon) {"],
  ["window-scan-stop", "the window scan stops at the newest direct anchor whose chain fails", "node/src/consensus/shadow-decide.js",
    "if (!g) { _metrics.shadow_undecided_waits++; continue; }", "if (!g) { _metrics.shadow_undecided_waits++; return \"wait\"; }"],
  ["acker-no-hold", "an acker signs a batch whose parents it does not hold", N, "      if (pc.missing) {\n        _parkBatchForParents(batch, data, pc.missing);\n        return;\n      }", "      if (false) {\n        _parkBatchForParents(batch, data, pc.missing);\n        return;\n      }"],
  ["own-cert-hold-off", "a node leaves its round while its own batch is still collecting acks", N,
    "    if (_holdForOwnCertificate()) return;\n", "\n"],
  ["own-cert-hold-ff-off", "a peer batch ahead moves a node out of its own-certificate wait", N,
    "    if (ffTarget > _currentRound && !_ownCertWaitTimer) {", "    if (ffTarget > _currentRound) {"],
  ["parent-wait-acked-off", "no parent wait for a member whose previous-round batch this node signed", N,
    "dag.getCertificateByAuthorRound(m, r - 2) || dag.getSeenVote(r - 1, m)", "dag.getCertificateByAuthorRound(m, r - 2)"],
  ["own-cert-wait-survives-reset", "the own-certificate wait outlives a round jump", N,
    "    if (_ownCertWaitTimer && _ownCertWaitRound !== _currentRound) { clearTimeout(_ownCertWaitTimer); _ownCertWaitTimer = null; }\n", "\n"],
  ["own-cert-wait-any-reset", "a restart of the same round ends the own-certificate wait", N,
    "    if (_ownCertWaitTimer && _ownCertWaitRound !== _currentRound) {", "    if (_ownCertWaitTimer) {"],
  // A failed anchor transaction, the snapshot header's anchor time, the cursor after a snapshot.
  ["apply-failure-state-kept", "a failed anchor transaction leaves the index and anchor time advanced", B,
    "        _consensusIndex = before.index;\n        _lastAnchorTimestamp = before.ts;\n", "\n"],
  ["snapshot-time-unbounded", "a snapshot's last anchor time is taken however far ahead", "node/src/sync/snapshot-handler.js",
    "      if (peerLastAnchorTs > nowMs() + BATCH_TIME_MAX_AHEAD_MS) {", "      if (false) {"],
  ["snapshot-before-rule-keeps-prev-anchor", "a restart after a snapshot before the activation resumes from this node's older anchor", B,
    "            dag.setConsensusMeta(\"det_prev_anchor\", anchor ? anchor.hash : \"\");\n            dag.setConsensusMeta(\"det_prev_anchor_round\", anchor ? boundaryRound : \"\");\n", "\n"],
  ["snapshot-keeps-prev-anchor", "a restart after a snapshot can resume from the old rule's last anchor", B,
    "            dag.setConsensusMeta(\"det_prev_anchor\", \"\");\n            dag.setConsensusMeta(\"det_prev_anchor_round\", \"\");\n", "\n"],
  ["cursor-null-is-wave-0", "no stored cursor reads as a cursor at wave 0", B,
    "    const saved = raw == null || raw === \"\" ? NaN : Number(raw);", "    const saved = Number(raw);"],
  ["activation-oversize-unchecked", "an activation round past the last usable round passes the startup check", D,
    "  if (Number(String(raw).trim()) >= NEVER) return", "  if (false) return"],
  ["activation-typo-unchecked", "a malformed activation round passes the startup check", D,
    "  if (!/^[0-9]+$/.test(String(raw).trim())) return", "  if (false) return"],
  ["restart-new-batch", "after a restart a node signs a new batch for the same round", N, "      if (kept) return _sendOwnBatch(kept, true);", "      if (false) return _sendOwnBatch(kept, true);"],
  ["stale-seal", "a late ack seals the previous round's batch under the new round", N, "    if (parentsBoundAt(_currentRound) && _myBatch.round !== _currentRound) return;\n", "\n"],
  ["parent-wait-off", "no wait for a member still producing", N, "      if (_parentWaitRound !== _currentRound && _lateParentAuthors(_currentRound, parents).length > 0) {", "      if (false) {"],
  // Own certificates no other member reaches (slow node).
  ["unreachable-off", "an own certificate nobody reaches waits for the 30-round requeue", N,
    "      if (!entry.reachChecked && parentsBoundAt(entry.round) && _currentRound - 1 >= entry.round + UNREACHABLE_CHECK_ROUNDS) {",
    "      if (false) {"],
  ["unreachable-ungated", "the unreachable check runs before the binding round", N,
    "      if (!entry.reachChecked && parentsBoundAt(entry.round) && _currentRound - 1 >= entry.round + UNREACHABLE_CHECK_ROUNDS) {",
    "      if (!entry.reachChecked && _currentRound - 1 >= entry.round + UNREACHABLE_CHECK_ROUNDS) {", ["mixed"]],
  ["unreachable-early", "checked one round after its round, not three", N, "const UNREACHABLE_CHECK_ROUNDS = 3;", "const UNREACHABLE_CHECK_ROUNDS = 1;"],
  ["unreachable-own-chain", "its own later certificates count as reaching it", N,
    "      if (c.author_node_id !== nodeId && committee.has(c.author_node_id)) level.add(c.hash);", "      if (committee.has(c.author_node_id)) level.add(c.hash);"],
  ["unreachable-never-reached", "a certificate the others reach is requeued too", N, "          if (p === hash) return true;\n", "\n"],
  ["unreachable-budget-3", "3 requeues per tx after unreachable certificates", N, "const UNREACHABLE_REQUEUE_MAX_ATTEMPTS = 64;", "const UNREACHABLE_REQUEUE_MAX_ATTEMPTS = 3;"],
  ["unreachable-settled", "settled txs are requeued too", N,
    "    const open = entry.txs.filter(t => t && t.tx_id && !_txSettled(t.tx_id));\n    _metrics.sealed_certs_unreachable++;", "    const open = entry.txs.filter(t => t && t.tx_id);\n    _metrics.sealed_certs_unreachable++;"],
  // A committee change no wave before its effective round can commit.
  ["void-off", "the rule waits for ever on such a change", B,
    "      if (!_detDecider.noDirectCommitBefore(eff, (h) => holders.has(h))) return false;", "      return false;"],
  ["void-unproven", "a change is refused while an anchor that orders it could still commit", B,
    "      if (!_detDecider.noDirectCommitBefore(eff, (h) => holders.has(h))) return false;", "      if (false) return false;"],
  ["void-missing-not-counted", "a member with no certificate at the vote round is not a possible vote", SD,
    "if (!c || (c.parent_hashes || []).includes(anchor.hash)) possible++;", "if (c && (c.parent_hashes || []).includes(anchor.hash)) possible++;"],
  ["void-holders-ignored", "every anchor counts, also one that cannot order the change", B,
    "_detDecider.noDirectCommitBefore(eff, (h) => holders.has(h))", "_detDecider.noDirectCommitBefore(eff, () => true)"],
  ["void-holders-none", "no anchor counts", B,
    "_detDecider.noDirectCommitBefore(eff, (h) => holders.has(h))", "_detDecider.noDirectCommitBefore(eff, () => false)"],
  ["void-not-refused", "the commit handler applies a change the rule decided past", CH,
    "if (tx.tx_type === TX_TYPES.COMMITTEE_ROTATION && voidRotations.has(tx.tx_id)) {", "if (false) {"],
  ["void-not-passed", "bullshark does not hand the refused changes to the commit handler", B,
    "onOrderedTxs(orderedTxs, voteRound, certTs, { voidRotations: voids.map(t => t.tx_id) })", "onOrderedTxs(orderedTxs, voteRound, certTs, { voidRotations: [] })"],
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
