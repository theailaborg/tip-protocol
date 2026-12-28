#!/usr/bin/env node
/**
 * @file node/scripts/compare-history.js
 * @description Compare the committed history of several nodes through their
 * read-only /v1/debug/history-digest endpoint. Over the round range every
 * node has committed, it prints each node's digest and says whether they all
 * agree; if not, it halves the range until it finds the first round where
 * they differ and prints each node's row there.
 *
 *   node scripts/compare-history.js https://node.theailab.org https://node2.theailab.org ...
 *   node scripts/compare-history.js --from 1000 --to 90000 <urls...>
 *
 * The page is for operators: give the nodes' TIP_METRICS_TOKEN in the environment
 * as TIP_METRICS_TOKEN (one token for all the nodes compared).
 *
 * Read-only. Each call reads at most 5,000 commit rows on the node.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const MAX_ROWS = 5000;

function parseArgs(argv) {
  const out = { from: 0, to: null, urls: [] };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--from") out.from = Number(argv[++i]);
    else if (argv[i] === "--to") out.to = Number(argv[++i]);
    else out.urls.push(argv[i].replace(/\/+$/, ""));
  }
  return out;
}

// TIP_METRICS_TOKEN goes to every URL given, so name only nodes that share it.
async function digest(url, from, to) {
  const r = await fetch(`${url}/v1/debug/history-digest?from=${from}&to=${to}`, {
    signal: AbortSignal.timeout(30_000),
    headers: process.env.TIP_METRICS_TOKEN ? { authorization: `Bearer ${process.env.TIP_METRICS_TOKEN}` } : {},
  });
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  // The node wraps every answer as { ok, status, data }.
  const j = await r.json();
  const d = j && typeof j === "object" && j.data && typeof j.data === "object" ? j.data : j;
  if (!d || typeof d.digest !== "string") throw new Error(`${url}: answer has no digest`);
  return d;
}

// Digest of [from, to] on every node, splitting ranges that exceed MAX_ROWS
// so each node is compared on exactly the same rows.
async function digestAll(urls, from, to) {
  return Promise.all(urls.map(u => digest(u, from, to).catch(e => ({ error: e.message }))));
}

async function firstDifference(urls, from, to, key) {
  let lo = from, hi = to;
  while (hi > lo) {
    const mid = Math.floor((lo + hi) / 2);
    const res = await digestAll(urls, lo, mid);
    // A failed read is not a difference: taken as one, it would name the wrong round.
    for (const [i, r] of res.entries()) if (r.error) throw new Error(`${urls[i]}: ${r.error} (while looking for the first difference)`);
    const same = res.every(r => !r.truncated) && new Set(res.map(r => r[key])).size === 1;
    if (same) lo = mid + 1; else hi = mid;
  }
  return lo;
}

async function main() {
  const { from, to: toArg, urls } = parseArgs(process.argv.slice(2));
  const badRound = (n) => !Number.isSafeInteger(n) || n < 0;
  if (urls.length < 2 || badRound(from) || (toArg !== null && badRound(toArg))) {
    console.error("usage: compare-history.js [--from R] [--to R] <node-url> <node-url> [...]");
    process.exit(2);
  }
  // Common range: up to the lowest latest commit round among the nodes.
  const heads = await digestAll(urls, 0, 0);
  for (const [i, h] of heads.entries()) if (h.error) { console.error(`${urls[i]}: ${h.error}`); process.exit(1); }
  const to = toArg != null ? toArg : Math.min(...heads.map(h => h.latest_commit_round));
  console.log(`Comparing committed history, rounds ${from}..${to}, on ${urls.length} nodes`);

  let start = from;
  let rows = 0;
  let firstIndexDrift = null;
  let indexDriftDetail = [];
  while (start <= to) {
    // Find a window that fits MAX_ROWS on the first node, then compare all.
    let end = to;
    let res = await digestAll(urls, start, end);
    while (res.some(r => r.truncated)) {
      end = Math.min(...res.filter(r => r.truncated).map(r => r.last.round));
      res = await digestAll(urls, start, end);
    }
    for (const [i, r] of res.entries()) if (r.error) { console.error(`${urls[i]}: ${r.error}`); process.exit(1); }
    const stateKey = res.every(r => typeof r.state_digest === "string") ? "state_digest" : "digest";
    if (new Set(res.map(r => r[stateKey])).size !== 1) {
      const round = await firstDifference(urls, start, end, stateKey);
      console.log(`DIFFERENT: first commit whose applied history differs is at round ${round}`);
      const at = await digestAll(urls, round, round);
      for (const [i, r] of at.entries()) {
        console.log(`  ${urls[i]}  ${r.count ? JSON.stringify(r.first) : "no commit row at this round"}`);
      }
      process.exit(3);
    }
    if (stateKey === "state_digest" && new Set(res.map(r => r.digest)).size !== 1 && firstIndexDrift === null) {
      firstIndexDrift = await firstDifference(urls, start, end, "digest");
      const at = await digestAll(urls, firstIndexDrift, firstIndexDrift);
      indexDriftDetail = at.map((r, i) => `  ${urls[i]}  consensus_index ${r.first ? r.first.consensus_index : "none"}`);
    }
    rows += res[0].count;
    start = end + 1;
  }
  // Nothing compared is not agreement (a node with no commits yet, or an empty range).
  if (rows === 0) {
    console.error(`NOTHING COMPARED: no commit rows in rounds ${from}..${to}`);
    process.exit(1);
  }
  console.log(`SAME: all ${urls.length} nodes applied the same ${rows} commits (anchors, leaders, state and transaction roots) in rounds ${from}..${to}`);
  if (firstIndexDrift !== null) {
    console.log(`NOTE: anchor counters (consensus_index) differ between nodes from round ${firstIndexDrift}; the applied history is the same`);
    for (const l of indexDriftDetail) console.log(l);
    process.exit(4);
  }
}

main().catch(err => { console.error(err.message); process.exit(1); });
