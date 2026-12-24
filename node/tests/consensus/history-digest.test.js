/**
 * @file tests/consensus/history-digest.test.js
 * @description The committed-history fingerprint used to compare nodes, and
 * its read-only route GET /v1/debug/history-digest.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const express = require("express");
const request = require("supertest");

const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { initCrypto } = require(path.join(SHARED, "crypto"));
const { initDAG } = require(path.join(SRC, "dag"));
const { historyDigest, digestCommitRows, HISTORY_DIGEST_MAX_ROWS } = require(path.join(SRC, "consensus", "history-digest"));
const statsRoutes = require(path.join(SRC, "routes", "stats"));

beforeAll(async () => { await initCrypto(); });

function commit(round, extra = {}) {
  return {
    round, consensus_index: round * 2, anchor_cert_hash: `a${round}`, leader_node_id: "tip://node/x",
    committee: [], support_count: 4, committed_at: 1, state_merkle_root: `s${round}`, txs_merkle_root: `t${round}`,
    ack_signer_ids: [], ack_signatures: [], ack_signed_ats: [], cert_timestamp: 1, ...extra,
  };
}

function dagWith(rounds, tweak = {}) {
  const dag = initDAG({ inMemory: true });
  for (const r of rounds) dag.saveCommit(commit(r, tweak[r] || {}));
  return dag;
}

describe("history digest", () => {
  test("same rows give the same digest; any changed field changes it", () => {
    const a = historyDigest(dagWith([2, 4, 6]), 0, 100);
    const b = historyDigest(dagWith([2, 4, 6]), 0, 100);
    expect(a.digest).toBe(b.digest);
    expect(a.count).toBe(3);
    for (const field of ["anchor_cert_hash", "state_merkle_root", "txs_merkle_root", "leader_node_id", "consensus_index"]) {
      const c = historyDigest(dagWith([2, 4, 6], { 4: { [field]: field === "consensus_index" ? 99 : "other" } }), 0, 100);
      expect(c.digest).not.toBe(a.digest);
    }
    expect(historyDigest(dagWith([2, 4]), 0, 100).digest).not.toBe(a.digest);
  });

  test("the range bounds the rows, and order is by round", () => {
    const d = historyDigest(dagWith([6, 2, 4, 8]), 3, 6);
    expect(d.count).toBe(2);
    expect(d.first.round).toBe(4);
    expect(d.last.round).toBe(6);
    expect(d.digest).toBe(digestCommitRows([commit(4), commit(6)]).digest);
  });

  test("the SQLite store and the memory store give the same digest", () => {
    const sql = initDAG({ dbPath: ":memory:" });
    for (const r of [2, 4, 6, 8]) sql.saveCommit(commit(r));
    expect(historyDigest(sql, 3, 7)).toEqual(historyDigest(dagWith([2, 4, 6, 8]), 3, 7));
    expect(historyDigest(sql, 3, 7).count).toBe(2);
  });

  test("more than the row cap is truncated and says so", () => {
    const rounds = Array.from({ length: HISTORY_DIGEST_MAX_ROWS + 3 }, (_, i) => i + 1);
    const d = historyDigest(dagWith(rounds), 1, rounds.length);
    expect(d.truncated).toBe(true);
    expect(d.count).toBe(HISTORY_DIGEST_MAX_ROWS);
    expect(d.last.round).toBe(HISTORY_DIGEST_MAX_ROWS);
  });
});

describe("GET /v1/debug/history-digest", () => {
  function app(dag) {
    const a = express();
    a.use("/v1", statsRoutes.createRouter({
      dag, config: { nodeId: "tip://node/self", nodeRegisteredId: "tip://node/self" },
      consensus: { current: null }, network: { current: null },
    }));
    return a;
  }

  test("200 with the digest and the node's latest commit", async () => {
    const dag = dagWith([2, 4, 6]);
    const res = await request(app(dag)).get("/v1/debug/history-digest?from=0&to=100");
    expect(res.status).toBe(200);
    expect(res.body.node_id).toBe("tip://node/self");
    expect(res.body.count).toBe(3);
    expect(res.body.latest_commit_round).toBe(6);
    expect(res.body.digest).toBe(historyDigest(dag, 0, 100).digest);
  });

  test("400 on a bad range", async () => {
    const dag = dagWith([2]);
    expect((await request(app(dag)).get("/v1/debug/history-digest?from=-1")).status).toBe(400);
    expect((await request(app(dag)).get("/v1/debug/history-digest?from=5&to=2")).status).toBe(400);
    expect((await request(app(dag)).get("/v1/debug/history-digest?from=abc")).status).toBe(400);
  });
});

describe("scripts/compare-history.js", () => {
  const { execFile } = require("child_process");
  const servers = [];
  afterAll(() => { for (const s of servers) s.close(); });

  function serve(dag, before) {
    const a = express();
    if (before) a.use(before);
    // Wrap answers as the node does: { ok, status, data }.
    a.use((req, res, next) => {
      const json = res.json.bind(res);
      res.json = (body) => json({ ok: res.statusCode < 400, status: res.statusCode, data: body });
      next();
    });
    a.use("/v1", statsRoutes.createRouter({
      dag, config: { nodeId: "n", nodeRegisteredId: "n" }, consensus: { current: null }, network: { current: null },
    }));
    return new Promise((resolve) => {
      const s = a.listen(0, "127.0.0.1", () => { servers.push(s); resolve(`http://127.0.0.1:${s.address().port}`); });
    });
  }
  function run(urls) {
    return new Promise((resolve) => {
      execFile(process.execPath, [path.resolve(__dirname, "../../scripts/compare-history.js"), ...urls],
        (err, stdout, stderr) => resolve({ code: err ? err.code : 0, out: stdout + stderr }));
    });
  }

  test("reports SAME when nodes agree, and the first differing round when they do not", async () => {
    const rounds = [2, 4, 6, 8, 10, 12];
    const a = await serve(dagWith(rounds));
    const b = await serve(dagWith(rounds));
    const c = await serve(dagWith(rounds, { 8: { state_merkle_root: "forked" } }));
    const same = await run([a, b]);
    expect(same.code).toBe(0);
    expect(same.out).toMatch(/SAME: all 2 nodes applied the same 6 commits/);
    const diff = await run([a, b, c]);
    expect(diff.code).toBe(3);
    expect(diff.out).toMatch(/applied history differs is at round 8/);
    // Same applied history, different anchor counters: told apart, exit 4.
    const d = await serve(dagWith(rounds, { 10: { consensus_index: 999 }, 12: { consensus_index: 1000 } }));
    const drift = await run([a, d]);
    expect(drift.code).toBe(4);
    expect(drift.out).toMatch(/SAME: all 2 nodes applied the same 6 commits/);
    expect(drift.out).toMatch(/consensus_index\) differ between nodes from round 10/);
  }, 20000);

  test("comparing no commits is not SAME: a node without commits, or an empty range", async () => {
    const a = await serve(dagWith([2, 4, 6]));
    const empty = await serve(dagWith([]));
    for (const args of [[a, empty], ["--from", "100", "--to", "200", a, a]]) {
      const r = await run(args);
      expect(r.code).toBe(1);
      expect(r.out).toMatch(/NOTHING COMPARED/);
      expect(r.out).not.toMatch(/SAME/);
    }
  }, 20000);

  test("a --from or --to that is not a round number is refused", async () => {
    const a = await serve(dagWith([2, 4, 6]));
    const b = await serve(dagWith([2, 4, 6], { 4: { state_merkle_root: "forked" } }));
    for (const bad of [["--from", "1,000"], ["--from", "-1"], ["--to", "4.5"], ["--to"]]) {
      const r = await run([a, b, ...bad]);
      expect(r.code).toBe(2);
      expect(r.out).toMatch(/usage/);
    }
  }, 20000);

  test("a read that fails during the search ends the run and names no round", async () => {
    const rounds = Array.from({ length: 32 }, (_, i) => 2 * (i + 1));
    const forked = { 50: { state_merkle_root: "forked" } };
    let calls = 0;
    const a = await serve(dagWith(rounds), (req, res, next) => (++calls === 4 ? res.status(429).json({}) : next()));
    const b = await serve(dagWith(rounds, forked));
    const r = await run([a, b]);
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/HTTP 429 \(while looking for the first difference\)/);
    expect(r.out).not.toMatch(/DIFFERENT/);
    const again = await run([a, b]);
    expect(again.code).toBe(3);
    expect(again.out).toMatch(/applied history differs is at round 50/);
  }, 20000);
});
