// Deleting a whole vault at its owner's request (SPEC section 24), against real places and the
// real audit service. Date.now moves for everybody at once, so 30 days pass in a moment.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { readFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { identityBook, startPlaces, person, signInAgain } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit, createClient } from "../lib/client.js";
import * as K from "../lib/keys.js";
import { kem, sig } from "../lib/pq.js";
import { vaultErase as VERASE, accountErase as ACCERASE, erasureCertificate as ECERT } from "../lib/signed.js";
import { sha256hex } from "../lib/vpsig.js";
import { canon, b64, randomBytes } from "../lib/util.js";

const DAY = 86400e3, realNow = Date.now; let offset = 0;
Date.now = () => realNow() + offset;
const book = identityBook(), auditSig = sig.keygen(), auditKem = kem.keygen();
const told = []; let vpUp = true;
const vp = http.createServer((q, r) => { let s = ""; q.on("data", (c) => (s += c)); q.on("end", () => { if (vpUp) told.push(JSON.parse(s)); r.writeHead(vpUp ? 200 : 503); r.end("{}"); }); });
await new Promise((r) => vp.listen(0, "127.0.0.1", r));
const net = await startPlaces(2, book, { cfg: () => ({ auditPub: auditSig.publicKey, eraseFrom: 0, requireTicket: true }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, region: ["us-e", "us-w"][i], domain: ["a", "b"][i], org: "lab", account: "acct-" + i }));
const dir = await mkdtemp(join(tmpdir(), "tip-vault-erasure-")), OPS = "ops-token";
const coord = await createCoordinator({ dataDir: dir, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, eraseFrom: 0, requireTicket: true,
  allowShare: true, allowOwners: true, allowLinks: true, allowComments: true, notifyUrl: `http://127.0.0.1:${vp.address().port}/`, notifyToken: "t", opsTokenSha256: createHash("sha256").update(OPS).digest("hex") });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
test.after(async () => { await coord.close(); await net.stop(); vp.close(); await rm(dir, { recursive: true, force: true }); });

async function eraser(p) {
  const cert = await K.certifyErase({ tipId: p.tipId, devicePub: p.dev.publicKey, identityPub: p.id.publicKey, identitySk: p.id.secretKey, now: Date.now() });
  return Object.assign(createClient({ tipId: p.tipId, deviceSk: p.dev.secretKey, cert, keyOf: book.resolver.at }), { cert });
}
async function store(p, n = 5000) {
  const data = randomBytes(n), place = net.places[0];
  const up = await p.client.upload({ place, slot: 0, length: n, readData: (a, b) => data.subarray(a, b), recipients: [p.session.owner], meta: { name: "plan.pdf" }, getTicket: (id) => p.client.ticket({ coord: C, id, placeId: place.id }) });
  await p.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: place.id, slot: 0 }, want: 2, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return up.object_id;
}
async function member(tip) {
  const p = await person(book, tip);
  for (const pl of net.places) await p.client.call(pl, "PUT", "/v1/vault/account", { record: p.record });
  return p;
}
const later = async (p) => Object.assign(p, await signInAgain(book, p));
const refused = (fn, re) => assert.rejects(fn, (e) => { assert.match(e.message, re); return true; });
const sweep = async () => { for (const p of net.places) { await p.gw.sweep(); await p.gw.sweep(); } };
const rows = (sql, ...a) => coord.repo.db.prepare(sql).all(...a);
const opsList = async () => (await (await fetch(C.url + "/v1/coord/ops/erasures", { headers: { "x-tip-vault-ops": OPS } })).json()).erasures;

test("the request needs a fresh check, stops new files, and can be taken back for 30 days", async () => {
  const ana = await member("tip://id/US-a900000000000001"), id = await store(ana);
  await refused(() => ana.client.eraseVault(C), /fresh fingerprint/);
  const r = await (await eraser(ana)).eraseVault(C);
  assert.equal(r.state, "waiting"); assert.equal(r.until - r.at, 30 * DAY);
  assert.deepEqual(told.shift(), { tip_id: ana.tipId, kind: "vault_erase_started", until: r.until });
  await refused(() => store(ana), /set to be deleted/);
  assert.equal((await opsList()).length, 1);
  // A file is only ever moved to Trash by its owner: the request alone deletes nothing.
  assert.equal((await ana.client.status(C, id)).file.trash, null);
  // Nobody else can take it back.
  const eve = await member("tip://id/US-e900000000000009");
  await refused(() => eve.client.keepVault(C, r.request_id), /No such request/);
  assert.equal((await ana.client.keepVault(C, r.request_id)).state, "kept");
  assert.equal(told.shift().kind, "vault_erase_kept");
  await store(ana); assert.equal((await opsList()).length, 0);
  assert.equal((await (await fetch(C.url + "/v1/coord/ops/erasures")).status), 401);
});

test("a vault is deleted everywhere, one confirmed step at a time, and the certificate says what is true", async () => {
  try {
    const ben = await member("tip://id/US-b900000000000002"), cara = await member("tip://id/US-c900000000000003");
    const ids = [await store(ben), await store(ben), await store(ben)], other = await store(cara);
    const folder = await ben.client.createFolder({ coord: C, ownerKey: ben.session.owner.key, name: "Work" });
    assert.ok(folder.id);
    vpUp = false;
    const r = await (await eraser(ben)).eraseVault(C);
    assert.equal(told.length, 0); vpUp = true;
    for (const id of ids.slice(0, 2)) await ben.client.trash({ coord: C, id });
    // VP was away: it is told on the next pass, once.
    await coord.auditAll(); assert.deepEqual(told.map((x) => x.kind), ["vault_erase_started"]); await coord.auditAll(); assert.equal(told.length, 1); told.length = 0;

    offset = 31 * DAY + 60e3; await later(ben);
    await refused(() => ben.client.keepVault(C, r.request_id), /30 days are over/);
    // One file never went to Trash: nothing finishes without the owner's signature on it.
    await coord.auditAll();
    assert.deepEqual((await ben.client.eraseStatus(C)).waiting_on, { in_trash: 0, not_in_trash: 1 });
    await ben.client.trash({ coord: C, id: ids[2] });
    offset += 31 * DAY; await sweep(); await coord.auditAll(); await coord.auditAll();
    // The places swept once, just now: every file is deleted, and its bytes stay 7 more days.
    assert.deepEqual((await opsList()).map((x) => x.waiting_on), [{ places_deleting: 3 }]);
    // A legal hold at one place keeps the request open, and says so.
    const P = net.places[1], mt = await P.gw.store.getMeta(ids[2]); mt.legal_hold = true; await P.gw.store.putMeta(ids[2], mt);
    offset += 9 * DAY; await sweep(); await coord.auditAll();
    assert.deepEqual((await opsList()).map((x) => x.waiting_on), [{ legal_hold: 1 }]);
    mt.legal_hold = false; await P.gw.store.putMeta(ids[2], mt); await sweep(); await coord.auditAll();
    // Gone from every place; the storage's own recovery copies take 7 more days.
    assert.ok((await opsList())[0].waiting_on.storage_backups_until > Date.now());
    assert.ok(await P.gw.store.getAccount(ben.tipId));
    assert.equal(told.length, 0);
    offset += 7 * DAY + 60e3; await coord.auditAll();

    await later(ben);
    const done = await ben.client.eraseStatus(C), cert = done.certificates[0], b = cert.body;
    assert.equal(done.state, "done"); assert.ok(ECERT.verify(cert, auditSig.publicKey));
    assert.equal(b.tip_id, ben.tipId); assert.equal(b.files, 3); assert.equal(b.files_sha256, sha256hex(canon([...ids].sort())));
    assert.deepEqual(b.places, [{ place_id: "place-0", files: 3 }, { place_id: "place-1", files: 3 }]);
    assert.deepEqual(b.account_records, ["place-0", "place-1"]);
    assert.deepEqual(told.map((x) => x.kind), ["vault_erased"]); assert.deepEqual(told.shift().certificate, cert);
    for (const p of net.places) { assert.equal(await p.gw.store.getAccount(ben.tipId), null); for (const id of ids) { assert.equal(await p.gw.store.getMeta(id), null); assert.ok(await p.gw.store.getTombstone(id)); } }
    // The service keeps the usage ledger, the request and the certificate, and nothing else about them.
    for (const t of ["objects", "tickets", "resources", "links", "drop_requests", "drop_uploads", "comments", "scope_members"]) assert.ok(!JSON.stringify(rows(`SELECT * FROM ${t}`)).includes(ben.tipId), t);
    assert.deepEqual(rows("SELECT kind FROM person_docs WHERE json LIKE ? OR tip = ?", `%${ben.tipId}%`, ben.tipId).map((x) => x.kind), ["erase"]);
    assert.ok(!readFileSync(join(dir, "audit.db")).includes(folder.id), "deleted rows are blanked on disk");
    // Someone else's vault is untouched, and a deleted file's id is never taken again.
    await later(cara); assert.equal((await cara.client.status(C, other)).tombstoned, false);
    await refused(() => ben.client.ticket({ coord: C, id: ids[0], placeId: "place-0" }), /already kept/);
    await coord.auditAll(); assert.equal(told.length, 0);

    // They may start again, and the old request cannot delete the new vault's files.
    const again = await member(ben.tipId); const nid = await store(again);
    const old = coord.repo.docs.get("erase", ben.tipId); assert.equal(old.statement, undefined);
    assert.equal((await again.client.status(C, nid)).tombstoned, false);
  } finally { offset = 0; }
});

test("a place deletes an account record only with the owner's request, 30 days old, and the audit service's order", async () => {
  const dan = await member("tip://id/US-d900000000000004"), eve = book.keys.get("tip://id/US-e900000000000009"), pl = net.places[0];
  const svc = createClient({ tipId: "service", deviceSk: auditSig.secretKey, cert: null, service: true });
  const fresh = await eraser(dan), at = Date.now();
  const make = (over = {}, sk = dan.dev.secretKey) => VERASE.sign({ t: "tip-vault-erase", v: 1, op: "erase", request_id: b64(randomBytes(16)), by: dan.tipId, at, ...over }, sk);
  const order = (rq, sk = auditSig.secretKey) => ACCERASE.sign({ t: "tip-vault-account-erase", v: 1, tip_id: rq.body.by, request_id: rq.body.request_id, request_sha256: sha256hex(canon(rq.body)), at: Date.now() }, sk);
  const del = (rq, cert, ord, by = svc) => by.call(pl, "DELETE", "/v1/vault/account", { request: rq, cert, order: ord });
  const rq = make();
  await refused(() => del(rq, fresh.cert, order(rq)), /cannot delete a vault/);
  const id = await store(dan);
  try {
    offset = 30 * DAY + 60e3;
    await refused(() => del(rq, dan.cert, order(rq)), /did not sign/);                       // no fresh check
    await refused(() => del(make({}, eve.secretKey), fresh.cert, order(rq)), /did not sign/); // another key
    const keep = make({ op: "keep" }); await refused(() => del(keep, fresh.cert, order(keep)), /cannot delete a vault/);
    await refused(() => del(rq, fresh.cert, order(make())), /audit service did not sign/);    // an order for another request
    await refused(() => del(rq, fresh.cert, order(rq, eve.secretKey)), /audit service did not sign/);
    await later(dan); await refused(() => del(rq, fresh.cert, order(rq), dan.client), /Audit service only/);
    await refused(() => del(rq, fresh.cert, order(rq)), /still keeps files/);                 // files the owner kept
    await dan.client.trash({ coord: C, id }); offset += 32 * DAY; await sweep(); await sweep();
    assert.deepEqual(await del(rq, fresh.cert, order(rq)), { ok: true });
    assert.equal(await pl.gw.store.getAccount(dan.tipId), null);
  } finally { offset = 0; }
});
