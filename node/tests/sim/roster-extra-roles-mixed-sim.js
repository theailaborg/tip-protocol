/**
 * @file tests/sim/roster-extra-roles-mixed-sim.js
 * @description Rolling-upgrade simulation for team members with more than
 * one roster role (ORG_MEMBER_INVITED `extra_roles`). The previous release
 * and this code commit the SAME transactions, in the same order, on their
 * own DAGs; after every batch the commit results and state roots must match.
 *
 * Needs a checkout of the previous release: OLD_REPO=/path/to/old/tip-protocol
 *
 * Phase 1, before activation (the whole rollout window): every case a
 * client, a relayer or an attacker can send, including an unsigned
 * extra_roles stuffed onto a valid invite and an invite signed over
 * extra_roles. Old and new must agree on every tx and every state root.
 * Phase 2, after activation, one-role traffic: still identical.
 * Phase 3, after activation, an invite with extra roles: the old code
 * refuses it and the new code commits it. This is the expected split that
 * makes "every node upgraded before the activation time" a hard rule.
 *
 * Run: OLD_REPO=... node tests/sim/roster-extra-roles-mixed-sim.js
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

process.env.TIP_ORG_SEATS_ACTIVATION_MS = String(Number.MAX_SAFE_INTEGER);
const BASE_TS = 1767225600000;
const OPENS = BASE_TS + 10_000_000;
process.env.TIP_ORG_MEMBER_EXTRA_ROLES_ACTIVATION_MS = String(OPENS);

const path = require("path");
const OLD_REPO = process.env.OLD_REPO;
if (!OLD_REPO) { console.error("set OLD_REPO to a checkout of the previous release"); process.exit(2); }

function loadTree(repo) {
  const SHARED = path.join(repo, "shared"); const SRC = path.join(repo, "node", "src");
  const PC = require(path.join(SHARED, "protocol-constants"));
  const { getGenesisPayload } = require(path.join(SRC, "genesis"));
  try { PC.init(getGenesisPayload().protocol_constants); } catch (_e) { /* already */ }
  return {
    name: repo,
    crypto: require(path.join(SHARED, "crypto")),
    time: require(path.join(SHARED, "time")),
    C: require(path.join(SHARED, "constants")),
    initDAG: require(path.join(SRC, "dag")).initDAG,
    initScoring: require(path.join(SRC, "scoring")).initScoring,
    createCommitHandler: require(path.join(SRC, "consensus", "commit-handler")).createCommitHandler,
    computeStateMerkleRoot: require(path.join(SRC, "consensus", "state-root")).computeStateMerkleRoot,
    seedAnchorTx: require(path.join(repo, "node", "tests", "helpers", "seed-anchor-tx")).seedAnchorTx,
    invited: require(path.join(SRC, "schemas", "org-member-invited")),
    added: require(path.join(SRC, "schemas", "org-member-added")),
  };
}

const NEW = loadTree(path.resolve(__dirname, "../../.."));
const OLD = loadTree(path.resolve(OLD_REPO));

const ORG = "tip://id/GB-400d3636845c06f2";
const PEOPLE = ["tip://id/IN-cbcd2ea94f1f1d49", "tip://id/US-ed1c6dbddac62443", "tip://id/FR-1a2b3c4d5e6f7a8b",
  "tip://id/JP-0f1e2d3c4b5a6978", "tip://id/BR-9a8b7c6d5e4f3a2b", "tip://id/KE-1111222233334444",
  "tip://id/DE-5555666677778888", "tip://id/MX-9999aaaabbbbcccc"];
const NODE_ID = "tip://node/sim-extra-roles";

function makeNode(T, keys, nodeKp) {
  const dag = T.initDAG({ dbPath: ":memory:" });
  dag.saveNode({ node_id: NODE_ID, name: "sim", public_key: nodeKp.publicKey, status: "active", registered_at: BASE_TS });
  for (const id of [ORG, ...PEOPLE]) {
    dag.saveIdentity({
      tip_id: id, region: id.slice(9, 11), public_key: keys[id].publicKey, root_public_key: "00",
      vp_id: "tip://vp/v1", verification_tier: "T1", founding: false, status: "active",
      tip_id_type: id === ORG ? "organization" : "personal", registered_at: BASE_TS,
      tx_id: T.seedAnchorTx(dag, "REGISTER_IDENTITY", { tip_id: id }),
    });
    dag.setScore(id, 500, 0, BASE_TS);
  }
  const config = { nodeId: NODE_ID, nodeRegisteredId: NODE_ID, nodePrivateKey: nodeKp.privateKey, orgMembersActivationMs: 0 };
  return { T, dag, handler: T.createCommitHandler({ dag, scoring: T.initScoring(dag, config), config }) };
}

// Txs are built once, with the NEW tree's signer, and fed to both nodes
// byte for byte (a deep copy each, so neither node can mutate the other's).
function inviteTx(dag, keys, member, ts, { role = "author", extra, signExtra = extra !== undefined } = {}) {
  const data = { org_tip_id: ORG, member_tip_id: member, role, invited_at: ts };
  if (extra !== undefined) data.extra_roles = extra;
  const payload = NEW.invited.buildSigningPayload(data, { withExtraRoles: signExtra });
  const tx = { tx_type: NEW.C.TX_TYPES.ORG_MEMBER_INVITED, timestamp: ts, signature: NEW.invited.sign(payload, keys[ORG].privateKey), prev: [], data };
  tx.prev = dag.prevFor(tx.tx_type, tx.data);
  tx.tx_id = NEW.crypto.computeTxId(tx);
  return tx;
}
function acceptTx(dag, keys, member, inviteTxId, ts) {
  const data = { org_tip_id: ORG, member_tip_id: member, invite_tx_id: inviteTxId, accepted_at: ts };
  const tx = { tx_type: NEW.C.TX_TYPES.ORG_MEMBER_ADDED, timestamp: ts, signature: NEW.added.sign(NEW.added.buildSigningPayload(data), keys[member].privateKey), prev: [], data };
  tx.prev = dag.prevFor(tx.tx_type, tx.data);
  tx.tx_id = NEW.crypto.computeTxId(tx);
  return tx;
}

let round = 0;
let failures = 0;
function step(label, oldN, newN, txs, expect = "same") {
  round++;
  const copy = () => JSON.parse(JSON.stringify(txs));
  const ro = oldN.handler.commitOrderedTxs(copy(), round);
  const rn = newN.handler.commitOrderedTxs(copy(), round);
  const so = oldN.T.computeStateMerkleRoot(oldN.dag);
  const sn = newN.T.computeStateMerkleRoot(newN.dag);
  const same = ro.committed === rn.committed && so === sn;
  const ok = expect === "same" ? same : !same;
  if (!ok) failures++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${label}\n      old committed ${ro.committed}, new committed ${rn.committed}, roots ${so === sn ? "match" : "DIFFER"}${expect === "split" ? " (split expected)" : ""}`);
}

async function main() {
  await NEW.crypto.initCrypto(); await OLD.crypto.initCrypto();
  const keys = {}; for (const id of [ORG, ...PEOPLE]) keys[id] = NEW.crypto.generateMLDSAKeypair();
  const nodeKp = NEW.crypto.generateMLDSAKeypair();
  const pair = () => [makeNode(OLD, keys, nodeKp), makeNode(NEW, keys, nodeKp)];
  const [P1, P2] = PEOPLE;
  const B = OPENS - 1_000_000;
  const A = OPENS + 1_000;

  console.log(`old: ${OLD_REPO}\nnew: ${path.resolve(__dirname, "../../..")}\nactivation: ${NEW.time.toIso(OPENS)}\n`);

  // Each case runs on a fresh old/new pair, so no case is decided by the
  // seat or invite limits a previous case used up.
  const cases = [
    ["one-role invite", (d) => [inviteTx(d, keys, P1, B)]],
    ["unsigned extra_roles stuffed onto a valid invite", (d) => [inviteTx(d, keys, P1, B, { extra: ["editor"], signExtra: false })]],
    ["invite signed over extra_roles", (d) => [inviteTx(d, keys, P1, B, { extra: ["editor", "reviewer"], signExtra: true })]],
    ["malformed extra_roles (a string), unsigned", (d) => [inviteTx(d, keys, P1, B, { extra: "editor", signExtra: false })]],
    ["extra_roles repeating role, unsigned", (d) => [inviteTx(d, keys, P1, B, { role: "editor", extra: ["editor"], signExtra: false })]],
    ["unknown extra role, unsigned", (d) => [inviteTx(d, keys, P1, B, { extra: ["owner"], signExtra: false })]],
    ["batch: one-role plus stuffed for two people", (d) => [
      inviteTx(d, keys, P1, B), inviteTx(d, keys, P2, B + 10, { extra: ["contributor"], signExtra: false })]],
  ];
  console.log("Phase 1, before activation (the whole rollout window)");
  for (const [label, build] of cases) {
    const [o, n] = pair();
    step(label, o, n, build(n.dag));
  }
  {
    const [o, n] = pair();
    const inv = inviteTx(n.dag, keys, P1, B, { extra: ["editor"], signExtra: false });
    step("stuffed invite, then the person accepts it", o, n, [inv]);
    step("  acceptance", o, n, [acceptTx(n.dag, keys, P1, inv.tx_id, B + 100)]);
  }

  console.log("\nPhase 2, after activation, one-role traffic only");
  {
    const [o, n] = pair();
    const inv = inviteTx(n.dag, keys, P1, A);
    step("one-role invite", o, n, [inv]);
    step("  acceptance", o, n, [acceptTx(n.dag, keys, P1, inv.tx_id, A + 100)]);
  }

  console.log("\nPhase 3, after activation, an invite with extra roles (old nodes must be gone by now)");
  {
    const [o, n] = pair();
    step("invite with signed extra_roles splits an un-upgraded node", o, n,
      [inviteTx(n.dag, keys, P1, A, { extra: ["editor", "reviewer"], signExtra: true })], "split");
  }

  console.log(failures === 0 ? "\nALL CHECKS PASSED" : `\n${failures} CHECK(S) FAILED`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
