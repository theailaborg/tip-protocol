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

async function digest(url, from, to) {
  const r = await fetch(`${url}/v1/debug/history-digest?from=${from}&to=${to}`, { signal: AbortSignal.timeout(30_000) });
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return r.json();
}

// Digest of [from, to] on every node, splitting ranges that exceed MAX_ROWS
// so each node is compared on exactly the same rows.
async function digestAll(urls, from, to) {
  return Promise.all(urls.map(u => digest(u, from, to).catch(e => ({ error: e.message }))));
}

async function firstDifference(urls, from, to) {
  let lo = from, hi = to;
  while (hi > lo) {
    const mid = Math.floor((lo + hi) / 2);
    const res = await digestAll(urls, lo, mid);
    const same = res.every(r => !r.error && !r.truncated) && new Set(res.map(r => r.digest)).size === 1;
    if (same) lo = mid + 1; else hi = mid;
  }
  return lo;
}

async function main() {
  const { from, to: toArg, urls } = parseArgs(process.argv.slice(2));
  if (urls.length < 2) {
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
  while (start <= to) {
    // Find a window that fits MAX_ROWS on the first node, then compare all.
    let end = to;
    let res = await digestAll(urls, start, end);
    while (res.some(r => r.truncated)) {
      end = Math.min(...res.filter(r => r.truncated).map(r => r.last.round));
      res = await digestAll(urls, start, end);
    }
    for (const [i, r] of res.entries()) if (r.error) { console.error(`${urls[i]}: ${r.error}`); process.exit(1); }
    const digests = new Set(res.map(r => r.digest));
    if (digests.size !== 1) {
      const round = await firstDifference(urls, start, end);
      console.log(`DIFFERENT: first differing commit at round ${round}`);
      const at = await digestAll(urls, round, round);
      for (const [i, r] of at.entries()) {
        console.log(`  ${urls[i]}  ${r.count ? JSON.stringify(r.first) : "no commit row at this round"}`);
      }
      process.exit(3);
    }
    rows += res[0].count;
    start = end + 1;
  }
  console.log(`SAME: all ${urls.length} nodes hold the same ${rows} commit rows in rounds ${from}..${to}`);
}

main().catch(err => { console.error(err.message); process.exit(1); });
