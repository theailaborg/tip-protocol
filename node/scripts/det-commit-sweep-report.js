#!/usr/bin/env node
/**
 * @file scripts/det-commit-sweep-report.js
 * @description Summary of a deterministic-commit seed sweep: per scenario and
 * node count, runs, passes, the seeds that failed and why, and the numbers
 * the checks measured (waves past the activation, linked anchors, longest
 * stall, records submitted, committed, refused, excluded and lost).
 *
 *   node scripts/det-commit-sweep-report.js OUT_DIR   (reads OUT_DIR/runs-*.jsonl)
 *
 * Exit status 1 when any run failed.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const fs = require("fs");
const path = require("path");

const dir = process.argv[2];
if (!dir) { console.error("usage: det-commit-sweep-report.js OUT_DIR"); process.exit(2); }
const runs = [];
for (const f of fs.readdirSync(dir).filter(f => /^runs-.*\.jsonl$/.test(f))) {
  for (const line of fs.readFileSync(path.join(dir, f), "utf8").split("\n")) {
    if (line.trim()) runs.push(JSON.parse(line));
  }
}
const groups = new Map();
for (const r of runs) {
  const k = `${r.name}|${r.nodeCount}`;
  if (!groups.has(k)) groups.set(k, []);
  groups.get(k).push(r);
}
const sum = (a, f) => a.reduce((s, r) => s + (Number(f(r)) || 0), 0);
const min = (a, f) => Math.min(...a.map(f));
const max = (a, f) => Math.max(...a.map(f));
const rows = [];
let failed = 0;
for (const [k, list] of [...groups].sort()) {
  const [name, n] = k.split("|");
  const bad = list.filter(r => !r.ok);
  failed += bad.length;
  const seeds = list.map(r => r.seed);
  rows.push({
    scenario: name, nodes: Number(n), runs: list.length, passed: list.length - bad.length,
    seeds: `${Math.min(...seeds)}-${Math.max(...seeds)}`,
    waves_past_activation_min: min(list, r => r.info.waves_past_activation),
    anchors_compared: sum(list, r => r.info.anchors_compared),
    linked: sum(list, r => r.info.anchors_linked),
    max_stall_rounds: max(list, r => r.info.max_stall_rounds),
    txs_submitted: sum(list, r => r.info.txs_submitted),
    txs_committed: sum(list, r => r.info.txs_committed),
    txs_refused: sum(list, r => r.info.txs_rejected),
    txs_excluded: sum(list, r => r.info.txs_excluded),
    txs_lost: sum(list, r => r.info.txs_lost),
    certs_refused: sum(list, r => r.info.certs_refused),
    inherited: bad.filter(r => r.info.inherited).length,
    failed_seeds: bad.map(r => `${r.seed}${r.info.inherited ? " (inherited: " + r.info.inherited + ")" : ""}: ${r.failures.join(" ; ").slice(0, 200)}`),
  });
}
console.log(`runs ${runs.length}, passed ${runs.length - failed}, failed ${failed}`);
const cols = ["scenario", "nodes", "runs", "passed", "inherited", "seeds", "waves_past_activation_min", "anchors_compared", "linked", "max_stall_rounds", "txs_submitted", "txs_committed", "txs_refused", "txs_excluded", "txs_lost", "certs_refused"];
console.log(cols.join("\t"));
for (const r of rows) console.log(cols.map(c => r[c]).join("\t"));
for (const r of rows) for (const f of r.failed_seeds) console.log(`FAIL ${r.scenario} ${r.nodes} seed ${f}`);
const excl = new Map();
for (const r of runs) for (const e of r.info.exclusions || []) excl.set(e, (excl.get(e) || 0) + 1);
for (const [e, c] of excl) console.log(`exclusion (${c} runs): ${e}`);
process.exit(failed > 0 ? 1 : 0);
