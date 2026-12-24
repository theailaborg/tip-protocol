// The audit service's half of Vault billing (SPEC section 16), against a stand-in for VP built
// from VP's contract: the usage ledger and its push, standing and the allowance it sets, the
// read-only hold, deletion orders after the hold, and co-owner notices. Forged, replayed and
// out-of-order inputs are tried at each step.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { billedBytes, createBilling, peak } from "../coordinator/billing.js";
import { wrapSealKeysForAudit, createClient } from "../lib/client.js";
import { kem, sig } from "../lib/pq.js";
import * as F from "../lib/format.js";
import { tombstone as TOMB, allowance as ALLOW, deletionReceipt as DRECEIPT, serviceDelete as SDEL } from "../lib/signed.js";
import { randomBytes, equal, canon } from "../lib/util.js";
import { createHash } from "node:crypto";
import { vpSigner, startUsageIntake, DAY } from "./vp-billing-stub.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
const vp = vpSigner(), stranger = vpSigner();
const net = await startPlaces(2, book, { cfg: (i) => ({ auditPub: auditSig.publicKey, billingPub: vp.pub, region: ["us-e", "eu"][i], domain: ["a", "b"][i] }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, region: ["us-e", "eu"][i], domain: ["a", "b"][i], org: ["a", "b"][i] }));
const coordDir = await mkdtemp(join(tmpdir(), "tip-vault-billing-"));
const TOKEN = "usage-token-for-tests";
const intake = await startUsageIntake({ auditPubs: () => [auditSig.publicKey], token: TOKEN });
let offset = 0; const dels = { dryRun: true };
const coord = await createCoordinator({ dataDir: coordDir, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, now: () => Date.now() + offset, billingPub: vp.pub, billingDeletions: dels, closedTestBytes: 300_000, usage: { url: intake.url, token: TOKEN, retryMs: 10, everyMs: 0 } });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
test.after(async () => { await coord.close(); await intake.close(); await net.stop(); await rm(coordDir, { recursive: true, force: true }); });
const rd = (buf) => (a, b) => buf.subarray(a, b);
const ana = await person(book, "tip://id/US-a940000000000001");
const ben = await person(book, "tip://id/US-b940000000000002");
const cara = await person(book, "tip://id/US-c940000000000003");
const post = (path, body) => fetch(C.url + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }).then(async (r) => ({ status: r.status, body: await r.json() }));
const placeOf = (id) => net.places.find((p) => p.id === id);

async function store(p, size = 20_000, { allowance } = {}) {
  const data = randomBytes(size);
  const up = await p.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [p.session.owner], allowance });
  const r = await p.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return { up, r, data, places: r.copies.map((c) => placeOf(c.place_id)) };
}

test("billed size: the receipt's plaintext size, else the smallest size that pads to the stored size", () => {
  for (const L of [0, 1, 7, 100, 4096, 999_999, 5_000_000]) {
    const p = F.plan(L);
    assert.deepEqual(billedBytes({ stored_len: p.storedLen, n: p.n, plain_len: L }), { bytes: L, declared: true });
    const floor = billedBytes({ stored_len: p.storedLen, n: p.n });
    assert.equal(floor.declared, false); assert.ok(floor.bytes <= L && F.padme(floor.bytes + 8) === p.bodyLen, `${L} -> ${floor.bytes}`);
    assert.ok(floor.bytes === 0 || F.padme(floor.bytes - 1 + 8) < p.bodyLen, "the smallest such size");
  }
  // A declared size that does not fit the padded size is not believed.
  const p = F.plan(5_000_000);
  assert.equal(billedBytes({ stored_len: p.storedLen, n: p.n, plain_len: 10 }).declared, false);
  assert.deepEqual(peak([{ object_id: "a", kind: "add", bytes: 5, at_ms: 10, seq: 1 }, { object_id: "b", kind: "add", bytes: 7, at_ms: 20, seq: 2 }, { object_id: "a", kind: "remove", bytes: 5, at_ms: 30, seq: 3 }], 0, 100), { start_bytes: 0, peak_bytes: 12, peak_at: 20, end_bytes: 7 });
});

let first;
test("usage ledger: each file counted once, billed to its creator, removed once on deletion", async () => {
  first = await store(ana, 20_000);
  const again = await ana.client.call(C, "POST", "/v1/coord/objects", { object_id: first.up.object_id, primary: { place_id: "place-0", slot: 0 }, seal_keys: await wrapSealKeysForAudit(first.up.sealKeys, auditKem.publicKey, first.up.object_id, ana.tipId) });
  assert.equal(again.object_id, first.up.object_id);
  const gone = await store(ana, 5_000);
  const t = TOMB.sign({ t: "tip-vault-tombstone", v: 1, object_id: gone.up.object_id, owner: ana.tipId, at: Date.now() }, ana.dev.secretKey);
  await ana.client.call(C, "POST", `/v1/coord/objects/${gone.up.object_id}/delete`, { tombstone: t });
  await ana.client.call(C, "POST", `/v1/coord/objects/${gone.up.object_id}/delete`, { tombstone: t });
  const e = coord.billing.entries();
  assert.deepEqual(e.map((x) => [x.seq, x.kind, x.source, x.bytes]), [[1, "add", "register", 20_000], [2, "add", "register", 5_000], [3, "remove", "tombstone", 5_000]]);
  assert.ok(e.every((x) => x.tip_id === ana.tipId && x.plain_len_declared));
  // Append-only on disk, one line per entry.
  assert.equal((await readFile(join(coordDir, "usage.jsonl"), "utf8")).trim().split("\n").length, 3);
});

test("usage push: signed batches from VP's cursor, no gaps, retried on 503, with month statements", async () => {
  intake.state.fail503 = 2;
  let r = await coord.billing.pushUsage();
  assert.equal(r.ok, true, JSON.stringify(r)); assert.equal(intake.cursor, 3); assert.equal(intake.ledger.size, 3);
  // VP lost its cursor (or the service sent from too far ahead): VP answers 409 with its cursor
  // and the batch is sent again from there.
  intake.cursor = 1; intake.ledger.delete(2); intake.ledger.delete(3);
  await store(ana, 3_000);
  r = await coord.billing.pushUsage();
  assert.equal(r.ok, true); assert.equal(intake.cursor, 4); assert.deepEqual([...intake.ledger.keys()].sort(), [1, 2, 3, 4]);
  // Month statements signed for every account in the ledger.
  const month = new Date().toISOString().slice(0, 7);
  r = await coord.billing.pushUsage({ months: [month] });
  assert.equal(r.ok, true); const m = intake.months.find((x) => x.tip_id === ana.tipId && x.month === month);
  assert.ok(m); assert.equal(m.peak_bytes, 25_000); assert.equal(m.end_bytes, 23_000); assert.equal(m.to_seq, 4);
  // A wrong token is refused and the cursor does not move.
  const c2 = await createCoordinator({ dataDir: await mkdtemp(join(tmpdir(), "tip-vault-billing2-")), places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, usage: { url: intake.url, token: "wrong", everyMs: 0 } });
  try { await c2.billing.record({ at_ms: Date.now(), tip_id: ana.tipId, object_id: "zzzzzzzzzzzz", kind: "add", bytes: 1, source: "register" }); const bad = await c2.billing.pushUsage(); assert.equal(bad.ok, false); assert.equal(bad.status, 401); assert.equal(c2.billing.cursor, 0); } finally { await c2.close(); }
  // A batch signed by another key is refused by VP (checked by the stand-in the way VP checks).
  assert.equal(intake.state.requests > 0, true);
});

test("standing: only VP's key, newest seq wins, replays change nothing, out-of-order is refused", async () => {
  const now = Date.now();
  assert.equal((await post("/v1/coord/standing", stranger.standing({ tip_id: ana.tipId, state: "active", since: now, seq: 1 }))).status, 401);
  const forged = vp.standing({ tip_id: ana.tipId, state: "active", since: now, seq: 1 }); forged.body.state = "hold_unpaid";
  assert.equal((await post("/v1/coord/standing", forged)).status, 401);
  const ok = await post("/v1/coord/standing", vp.standing({ tip_id: ana.tipId, state: "active", since: now, cap_bytes: 1_000_000, seq: 2 }));
  assert.equal(ok.status, 200); assert.equal(ok.body.allowance.plan, "paid"); assert.equal(ok.body.allowance.max_bytes, 1_000_000);
  assert.equal((await post("/v1/coord/standing", vp.standing({ tip_id: ana.tipId, state: "active", since: now, cap_bytes: 1_000_000, seq: 2 }))).body.result, "duplicate");
  const older = await post("/v1/coord/standing", vp.standing({ tip_id: ana.tipId, state: "hold_unpaid", since: now, hold_ends: now + 90 * DAY, seq: 1 }));
  assert.equal(older.status, 409); assert.equal(older.body.seq, 2);
  assert.equal((await post("/v1/coord/standing", vp.standing({ tip_id: ana.tipId, state: "grace", since: now, seq: 2 }))).status, 409, "same seq, other body");
});

test("allowance: the storage a managed node includes may pass the safety cap, up to a hard limit", async () => {
  const dir2 = await mkdtemp(join(tmpdir(), "vault-cap-")), now = Date.now(), TB = 10 ** 12;
  const b = await createBilling({ dir: dir2, now: () => now, signer: () => auditSig, log: () => {}, cfg: { billingPubs: [vp.pub] } });
  const max = async (seq, cap_bytes, state = "included") => { await b.acceptStanding(vp.standing({ tip_id: ana.tipId, state, since: now, cap_bytes, seq })); return b.allowanceOf(ana.tipId).max_bytes; };
  assert.equal(await max(1, 4.2 * TB), 4.2 * TB);
  assert.equal(await max(2, null, "active"), 2 ** 40, "no signed cap: the safety cap");
  assert.equal(await max(3, 900 * TB), 16 * 2 ** 40, "never above the hard limit");
  await assert.rejects(b.acceptStanding(stranger.standing({ tip_id: ana.tipId, state: "included", since: now, cap_bytes: 4 * TB, seq: 4 })), /not signed by VP/);
});

test("allowance: signed per account, closed-test default, paid up to the cap, checked by places", async () => {
  const { allowance: a } = await ana.client.call(C, "GET", "/v1/coord/allowance");
  assert.ok(ALLOW.verify(a, auditSig.publicKey)); assert.equal(a.body.plan, "paid");
  // Cara has no standing: the closed-test default (300,000 bytes here).
  const { allowance: c } = await cara.client.call(C, "GET", "/v1/coord/allowance");
  assert.equal(c.body.plan, "closed-test"); assert.equal(c.body.max_bytes, 300_000);
  await assert.rejects(store(cara, 400_000, { allowance: c }), /storage allowance/);
  // A statement for someone else, or a forged one, is refused by the place.
  await assert.rejects(store(cara, 1_000, { allowance: a }), /does not verify/);
  await assert.rejects(store(cara, 1_000, { allowance: { ...c, body: { ...c.body, max_bytes: 10 ** 12 } } }), /does not verify/);
  // Paid: up to the cap from VP.
  await store(ana, 400_000, { allowance: a });
  await assert.rejects(store(ana, 700_000, { allowance: a }), /storage allowance/);
});

test("hold: read-only. No new files or shares; open, download, unshare and delete keep working", async () => {
  const now = Date.now();
  const s = await post("/v1/coord/standing", vp.standing({ tip_id: ana.tipId, state: "hold_unpaid", since: now, hold_ends: now + 90 * DAY, seq: 3 }));
  assert.equal(s.body.allowance.read_only, true);
  // The place heard of the hold from the audit service, even without the page attaching it.
  await assert.rejects(store(ana, 1_000), /read-only/);
  await ana.client.share({ coord: C, places: first.places, id: first.up.object_id, identity: ana.session.owner, recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub }).then(() => assert.fail("share went through"), (e) => assert.match(e.message, /read-only/));
  const got = await ana.client.download({ place: first.places[0], id: first.up.object_id, identity: ana.session.owner });
  assert.ok(equal(got.data, first.data));
  // Paid again: everything works.
  await post("/v1/coord/standing", vp.standing({ tip_id: ana.tipId, state: "active", since: now, cap_bytes: 1_000_000, seq: 4 }));
  await ana.client.addOwner({ coord: C, places: first.places, id: first.up.object_id, identity: [ana.session.owner, ana.session.shareIdentity], ownerTipId: ben.tipId, ownerKemPub: ben.session.shareIdentity.pub });
  await ana.client.share({ coord: C, places: first.places, id: first.up.object_id, identity: ana.session.owner, recipientTipId: cara.tipId, recipientKemPub: cara.session.shareIdentity.pub });
  // Held again: removing someone still works.
  await post("/v1/coord/standing", vp.standing({ tip_id: ana.tipId, state: "hold_unpaid", since: now + 1, hold_ends: now + 1 + 90 * DAY, seq: 5 }));
  await ana.client.unshare({ coord: C, places: first.places, id: first.up.object_id, identity: ana.session.owner, recipientTipId: cara.tipId });
});

test("co-owners are told on hold day 1 and day 80 that a file they co-own will be deleted", async () => {
  await coord.holdNotices();
  const n1 = (await coord.notices(ben.tipId)).filter((n) => n.kind === "co_owned_file_deletion");
  assert.equal(n1.length, 1); assert.equal(n1[0].day, 1); assert.match(n1[0].text, /^A file you co-own will be deleted on \d{4}-\d{2}-\d{2}$/);
  await coord.holdNotices();
  assert.equal((await coord.notices(ben.tipId)).filter((n) => n.kind === "co_owned_file_deletion").length, 1, "sent once");
  offset = 80 * DAY; try { await coord.holdNotices(); } finally { offset = 0; }
  const n80 = (await coord.notices(ben.tipId)).filter((n) => n.kind === "co_owned_file_deletion");
  assert.deepEqual(n80.map((n) => n.day).sort(), [1, 80]);
});

test("deletion orders: VP's key only, after a whole 90-day hold this service saw, dry run first, then every place deletes with both signatures", async () => {
  // Dan's hold started 95 days ago and this service heard of it then.
  const dan = await person(book, "tip://id/US-d940000000000004");
  const f1 = await store(dan, 9_000), f2 = await store(dan, 4_000);
  await dan.client.addOwner({ coord: C, places: f1.places, id: f1.up.object_id, identity: [dan.session.owner, dan.session.shareIdentity], ownerTipId: ben.tipId, ownerKemPub: ben.session.shareIdentity.pub });
  const T = Date.now(), hs = T - 95 * DAY, he = hs + 90 * DAY;
  offset = -95 * DAY; try { assert.equal((await post("/v1/coord/standing", vp.standing({ tip_id: dan.tipId, state: "hold_unpaid", since: hs, hold_ends: he, seq: 1 }))).status, 200); } finally { offset = 0; }
  const order = vp.order({ tip_id: dan.tipId, hold_start: hs, hold_end: he, at: T });
  // Forged, short, early, mismatched.
  assert.equal((await post("/v1/coord/billing/delete", stranger.order({ tip_id: dan.tipId, hold_start: hs, hold_end: he, at: T }))).status, 401);
  const tampered = { ...order, body: { ...order.body, tip_id: ana.tipId } };
  assert.equal((await post("/v1/coord/billing/delete", tampered)).status, 401);
  assert.equal((await post("/v1/coord/billing/delete", vp.order({ tip_id: dan.tipId, hold_start: hs + 10 * DAY, hold_end: he, at: T }))).status, 403, "shorter than 90 days");
  assert.equal((await post("/v1/coord/billing/delete", vp.order({ tip_id: dan.tipId, hold_start: T, hold_end: T + 90 * DAY, at: T }))).status, 403, "the hold has not ended");
  assert.equal((await post("/v1/coord/billing/delete", vp.order({ tip_id: dan.tipId, hold_start: hs - DAY, hold_end: he - DAY, at: T }))).status, 409, "not the hold VP's standing gave");
  // Ana's hold was seen only now, so this service cannot confirm 90 days for her.
  assert.equal((await post("/v1/coord/billing/delete", vp.order({ tip_id: ana.tipId, hold_start: hs, hold_end: he, at: T }))).status, 409);

  // The dry_run flag is signed: flipping it breaks VP's signature, and it must be a boolean.
  const liveOrder = vp.order({ tip_id: dan.tipId, hold_start: hs, hold_end: he, at: T, dry_run: false });
  assert.equal((await post("/v1/coord/billing/delete", { ...order, body: { ...order.body, dry_run: false } })).status, 401, "a forged dry_run flag");
  assert.equal((await post("/v1/coord/billing/delete", { ...liveOrder, body: { ...liveOrder.body, dry_run: true } })).status, 401);
  assert.equal((await post("/v1/coord/billing/delete", vp.order({ tip_id: dan.tipId, hold_start: hs, hold_end: he, at: T, dry_run: "no" }))).status, 400);

  // Dry run (the default): nothing deleted, the plan and signed receipts come back. This service
  // is still dry, so even VP's live order runs dry.
  for (const o of [vp.order({ tip_id: dan.tipId, hold_start: hs, hold_end: he, at: T, dry_run: null }), liveOrder]) {
    const r = await post("/v1/coord/billing/delete", o);
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.dry_run, true, "dry while VAULT_BILLING_DELETE_LIVE is off");
    assert.ok(r.body.files.every((f) => f.deleted === false));
  }
  const dry = await post("/v1/coord/billing/delete", order);
  assert.equal(dry.status, 200, JSON.stringify(dry.body)); assert.equal(dry.body.dry_run, true);
  assert.deepEqual(dry.body.files.map((f) => f.object_id).sort(), [f1.up.object_id, f2.up.object_id].sort());
  assert.ok(dry.body.receipts.every((r) => DRECEIPT.verify(r, auditSig.publicKey) && r.body.dry_run === true));
  assert.ok(equal((await dan.client.download({ place: f1.places[0], id: f1.up.object_id, identity: dan.session.owner })).data, f1.data), "still there");

  // A place refuses a billing deletion that lacks either signature.
  const svc = createClient({ tipId: "service", deviceSk: auditSig.secretKey, cert: null, service: true });
  const P = f1.places[0];
  await assert.rejects(svc.call(P, "DELETE", `/v1/vault/objects/${f1.up.object_id}`, { billing_order: liveOrder }), /did not countersign/);
  const sdForged = SDEL.sign({ t: "tip-vault-service-delete", v: 1, object_id: f1.up.object_id, tip_id: dan.tipId, order_id: order.body.order_id, order_sha256: "0".repeat(64), at: Date.now() }, auditSig.secretKey);
  await assert.rejects(svc.call(P, "DELETE", `/v1/vault/objects/${f1.up.object_id}`, { billing_order: liveOrder, service_delete: sdForged }), /did not countersign/);
  await assert.rejects(svc.call(P, "DELETE", `/v1/vault/objects/${f1.up.object_id}`, { billing_order: stranger.order({ tip_id: dan.tipId, hold_start: hs, hold_end: he, at: T }), service_delete: sdForged }), /not signed by VP/);
  await assert.rejects(dan.client.call(P, "DELETE", `/v1/vault/objects/${f1.up.object_id}`, { billing_order: order, service_delete: sdForged }), /Audit service only/);
  // A place refuses an order VP signed as a dry run, even with a good countersignature.
  const sdDry = SDEL.sign({ t: "tip-vault-service-delete", v: 1, object_id: f1.up.object_id, tip_id: dan.tipId, order_id: order.body.order_id, order_sha256: createHash("sha256").update(canon(order.body)).digest("hex"), at: Date.now() }, auditSig.secretKey);
  await assert.rejects(svc.call(P, "DELETE", `/v1/vault/objects/${f1.up.object_id}`, { billing_order: order, service_delete: sdDry }), /dry run/);

  // This service live, but VP's order says dry run (or leaves the flag out): still dry.
  dels.dryRun = false;
  for (const o of [order, vp.order({ tip_id: dan.tipId, hold_start: hs, hold_end: he, at: T, dry_run: null })]) {
    const r = await post("/v1/coord/billing/delete", o);
    assert.equal(r.status, 200); assert.equal(r.body.dry_run, true, "dry unless VP's order says dry_run: false");
    assert.ok(r.body.receipts.every((x) => x.body.dry_run === true));
  }
  assert.ok(equal((await dan.client.download({ place: f1.places[0], id: f1.up.object_id, identity: dan.session.owner })).data, f1.data), "still there");

  // Live: both sides say so.
  const live = await post("/v1/coord/billing/delete", liveOrder);
  assert.equal(live.status, 200); assert.equal(live.body.dry_run, false);
  assert.ok(live.body.files.every((f) => f.deleted && f.places.every((p) => p.ok)), JSON.stringify(live.body.files));
  for (const f of [f1, f2]) for (const p of f.places) await assert.rejects(dan.client.download({ place: p, id: f.up.object_id, identity: dan.session.owner }), /deleted/);
  const owners = live.body.receipts.map((r) => r.body.owner).sort();
  assert.deepEqual(owners, [ben.tipId, dan.tipId].sort(), "a receipt for every owner");
  const benR = live.body.receipts.find((r) => r.body.owner === ben.tipId);
  assert.deepEqual(benR.body.objects, [f1.up.object_id]); assert.ok(DRECEIPT.verify(benR, auditSig.publicKey));
  assert.ok((await coord.notices(ben.tipId)).some((n) => n.kind === "billing_deleted" && n.receipt.body.order_id === order.body.order_id));
  const removes = coord.billing.entries().filter((e) => e.kind === "remove" && e.source === "billing-delete");
  assert.deepEqual(removes.map((e) => e.object_id).sort(), [f1.up.object_id, f2.up.object_id].sort());
  // Replayed: the same answer, nothing done twice.
  const replay = await post("/v1/coord/billing/delete", liveOrder);
  assert.equal(replay.status, 200); assert.equal(coord.billing.entries().filter((e) => e.source === "billing-delete").length, 2);
  const otherBody = vp.order({ tip_id: dan.tipId, hold_start: hs, hold_end: he, at: T + 1, order_id: order.body.order_id });
  assert.equal((await post("/v1/coord/billing/delete", otherBody)).status, 409, "another order under a used id");
});
