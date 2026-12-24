"use strict";

// A round whose batch cannot be made keeps its timer: once the cause is gone, the
// batch goes out, however long that took.

const path = require("path");
const SRC = path.resolve(__dirname, "../../src"), SHARED = path.resolve(__dirname, "../../../shared");
let failing = false;
const CERT = path.join(SRC, "consensus", "certificate");
const real = require(CERT);
jest.doMock(CERT, () => ({ ...real, createBatch: (...a) => { if (failing) throw new Error("cannot sign"); return real.createBatch(...a); } }));
const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createMempool } = require(path.join(SRC, "consensus", "mempool"));
const { createNarwhal } = require(path.join(SRC, "consensus", "narwhal"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));
const { getActiveCommittee } = require(path.join(SRC, "consensus", "participants"));

const IDS = ["self", "b", "c"].map((x) => `tip://node/${x}`);
const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
let kp, was;
beforeAll(async () => { await initCrypto(); await loadTypes(); kp = Object.fromEntries(IDS.map((i) => [i, generateMLDSAKeypair()])); });
beforeEach(() => { was = process.env[ENV]; process.env[ENV] = "1"; jest.useFakeTimers(); });
afterEach(() => { jest.useRealTimers(); failing = false; if (was === undefined) delete process.env[ENV]; else process.env[ENV] = was; });

test.each([1_000, 10_000, 60_000])("an error that lasts %i ms", (lasts) => {
  const dag = initDAG({ dbPath: ":memory:" });
  for (const id of IDS) dag.saveNode({ node_id: id, name: id, public_key: kp[id].publicKey, status: "active", registered_at: 1767225600000 });
  dag.saveCommitteeRotation({ rotation_number: 1, effective_round: 1, committee: IDS.map((id) => ({ node_id: id, public_key: kp[id].publicKey })),
    prev_rotation: 0, signer_node_ids: [], signatures: [], payload_hash: "x", committed_at: 1767225600000 });
  let sent = 0, narwhal;
  const network = { TOPICS: { MEMPOOL: "m", CERTIFICATES: "c", CONSENSUS: "k" }, publish: (t) => { if (t === "m") sent++; }, authorizedPeers: () => ({}) };
  const self = kp[IDS[0]];
  narwhal = createNarwhal({ dag, mempool: createMempool(dag, {}), network, getNodeCount: () => 3, onCommit: () => {}, onCertSaved: () => {},
    config: { nodeId: IDS[0], nodeRegisteredId: IDS[0], nodePrivateKey: self.privateKey, nodePublicKey: self.publicKey },
    getNodeKey: (id) => dag.getNode(id)?.public_key || null,
    getCommittee: (r) => getActiveCommittee(dag, r != null ? r : narwhal.currentRound()) });
  failing = true;
  narwhal.start();
  try { narwhal.exitSyncMode(0); } catch { /* not in sync mode */ }
  jest.advanceTimersByTime(lasts);
  expect(sent).toBe(0);
  failing = false;
  jest.advanceTimersByTime(5_000);
  expect(sent).toBeGreaterThan(0);
  narwhal.stop();
});
