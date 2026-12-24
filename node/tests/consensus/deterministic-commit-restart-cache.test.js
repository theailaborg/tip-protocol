/**
 * @file tests/consensus/deterministic-commit-restart-cache.test.js
 * @description A restart under the deterministic rule rebuilds the ordered
 * set oldest first, so the ordered-set cap drops the oldest entries, never
 * the newest history. On mainnet the stored history (about 4,500 rounds) is
 * larger than the cap (10,000 hashes); here the cap is set small to show it:
 * a node that restarts commits exactly the groups a node that never
 * restarted commits, each record once.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

// The cap is read when local-config loads: set it, then load the modules afresh.
process.env.TIP_ORDERED_HASH_CACHE_SIZE = "60";
jest.resetModules();

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");
const { shake256 } = require(path.join(SHARED, "crypto"));
const PC = require(path.join(SHARED, "protocol-constants"));
try { PC.init(require(path.join(path.resolve(__dirname, "../../src"), "genesis")).getGenesisPayload().protocol_constants); } catch (_e) { /* already */ }
const { CONSENSUS } = PC;
const { initDAG } = require(path.join(SRC, "dag"));
const { createBullshark } = require(path.join(SRC, "consensus", "bullshark"));

const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
afterEach(() => { delete process.env[ENV]; jest.useRealTimers(); });

const NODES = ["tip://node/a", "tip://node/b", "tip://node/c", "tip://node/d"];
const T = CONSENSUS.BFT_TIME_GENESIS_MS + 10_000_000;

function cert(round, author, parents) {
  const parentHashes = parents.map(p => p.hash);
  return {
    hash: shake256(`cert:${round}:${author}:${parentHashes.join(",")}`),
    round, author_node_id: author, parent_hashes: parentHashes, timestamp: T + round * 1000,
    batch: { hash: shake256(`batch:${round}:${author}`), txs: [{ tx_id: `t${round}${author.slice(-1)}` }] },
    acknowledgments: [], signature: "00",
  };
}

function run(byRound, restartAt) {
  const dag = initDAG({ dbPath: ":memory:" });
  const applied = [];
  const mk = () => createBullshark({
    dag, getNodeIds: () => NODES,
    onOrderedTxs: (txs, round) => { applied.push(`${round}:${txs.map(t => t.tx_id).join(",")}`); return { committed: txs.length, dropped: 0 }; },
  });
  let b = mk();
  for (let r = 1; r < byRound.length; r++) {
    if (r === restartAt) b = mk();                     // a process restart on the same database
    for (const c of byRound[r]) dag.saveCertificate(c);
    if (r % 2 === 0) b.onRoundComplete(byRound[r], r);
  }
  return applied;
}

test("a restart with more stored history than the ordered-set cap commits what a node without the restart commits", () => {
  jest.useFakeTimers();
  process.env[ENV] = "5";
  expect(CONSENSUS.ORDERED_HASH_CACHE_SIZE).toBe(60);
  const byRound = [[]];
  for (let r = 1; r <= 60; r++) byRound.push(NODES.map(a => cert(r, a, byRound[r - 1])));
  const straight = run(byRound, null);
  const restarted = run(byRound, 31);
  expect(restarted).toEqual(straight);
  const ids = restarted.join(",").split(/[:,]/).filter(x => x.startsWith("t"));
  expect(new Set(ids).size).toBe(ids.length);           // every record once
});
