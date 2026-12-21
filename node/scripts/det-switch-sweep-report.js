#!/usr/bin/env node
/**
 * Summary of a switch sweep (scripts/det-switch-sweep.sh): runs, passes and
 * the measured numbers by variant and node count, then every failure.
 *
 *   node scripts/det-switch-sweep-report.js OUT_DIR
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
if (!dir) { console.error("usage: det-switch-sweep-report.js OUT_DIR"); process.exit(2); }
const runs = [];
for (const f of fs.readdirSync(dir).filter(x => /^runs-.*\.jsonl$/.test(x))) {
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
const sum = (rs, f) => rs.reduce((a, r) => a + (Number(r.info && r.info[f]) || 0), 0);
const max = (rs, f) => rs.reduce((a, r) => Math.max(a, Number(r.info && r.info[f]) || 0), 0);
console.log("variant | nodes | pass | anchors compared | before R_b | rows before / after R_b | pre-switch rows kept | certs unbound / bound | records committed / excluded / lost | refused | max stall");
for (const [k, rs] of [...groups].sort()) {
  const [name, n] = k.split("|");
  const pass = rs.filter(r => r.ok).length;
  console.log([name, n, `${pass}/${rs.length}`, sum(rs, "anchors_compared"), sum(rs, "anchors_before_binding"),
    `${sum(rs, "rows_before_binding")} / ${sum(rs, "rows_after_binding")}`, sum(rs, "pre_switch_rows"),
    `${sum(rs, "certs_unbound")} / ${sum(rs, "certs_bound")}`,
    `${sum(rs, "txs_committed")} / ${sum(rs, "txs_excluded")} / ${sum(rs, "txs_lost")}`, sum(rs, "refused"), max(rs, "max_stall_rounds")].join(" | "));
}
const failed = runs.filter(r => !r.ok);
console.log(`\n${runs.length - failed.length} of ${runs.length} runs pass`);
const why = new Map();
for (const r of runs) for (const e of (r.info && r.info.exclusions) || []) why.set(e, (why.get(e) || 0) + 1);
if (why.size) console.log("exclusion kinds (runs):", JSON.stringify(Object.fromEntries(why)));
for (const r of failed) console.log(`FAIL ${r.name} ${r.nodeCount} seed ${r.seed}: ${(r.failures || []).join(" ; ").slice(0, 400)}`);
process.exit(failed.length ? 1 : 0);
