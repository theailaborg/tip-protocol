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
import { ERASURE_KEPT, STORAGE_BACKUP_DAYS } from "../lib/erase.js";
import { openRepo } from "../coordinator/repo.js";
import { createErasure } from "../coordinator/erasure.js";
import { createIndex } from "../server/store-fs.js";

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
  await refused(() => ana.client.eraseVault(C, ana.record.acct_pub), /fresh fingerprint/);
  const before = await store(ana); await ana.client.trash({ coord: C, id: before });
  await new Promise((d) => setTimeout(d, 5));
  const r = await (await eraser(ana)).eraseVault(C, ana.record.acct_pub);
  assert.equal(r.state, "waiting"); assert.equal(r.until - r.at, 30 * DAY);
  assert.deepEqual(told.shift(), { tip_id: ana.tipId, kind: "vault_erase_started", until: r.until, keep_until: r.until - DAY, request_id: r.request_id });
  await refused(() => store(ana), /set to be deleted/);
  assert.equal((await opsList()).length, 1);
  // A file is only ever moved to Trash by its owner: the request alone deletes nothing.
  assert.equal((await ana.client.status(C, id)).file.trash, null);
  // Nobody else can take it back.
  const eve = await member("tip://id/US-e900000000000009");
  await refused(() => eve.client.keepVault(C, r.request_id), /No such request/);
  // Two files: one was in Trash before the request, one goes there because of it.
  assert.deepEqual((await ana.client.eraseStatus(C)).to_trash, [{ id, by_me: true }]);
  await refused(() => ana.client.trash({ coord: C, id, forErase: "x".repeat(22) }), /no longer set to be deleted/);
  await ana.client.trash({ coord: C, id, forErase: r.request_id }); assert.deepEqual((await ana.client.eraseStatus(C)).to_trash, []);
  const kept = await ana.client.keepVault(C, r.request_id);
  assert.equal(kept.state, "kept"); assert.deepEqual(kept.to_restore, [{ id, by_me: true }]);
  // A page that closed before the files were back finds them again on the next open.
  assert.deepEqual((await ana.client.eraseStatus(C)).to_restore, [{ id, by_me: true }]);
  await ana.client.restore({ coord: C, id }); assert.deepEqual((await ana.client.keepVault(C, r.request_id)).to_restore, []);
  // Another tab still moving files stops, and a file put in Trash by hand later stays there.
  await refused(() => ana.client.trash({ coord: C, id, forErase: r.request_id }), /no longer set to be deleted/);
  assert.equal((await ana.client.status(C, id)).file.trash, null);
  await ana.client.trash({ coord: C, id }); assert.equal((await ana.client.eraseStatus(C)).to_restore_total, 0);
  assert.deepEqual(told.shift(), { tip_id: ana.tipId, kind: "vault_erase_kept", until: r.until - 3600e3, request_id: r.request_id });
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
    const r = await (await eraser(ben)).eraseVault(C, ben.record.acct_pub);
    assert.equal(told.length, 0); vpUp = true;
    for (const id of ids.slice(0, 2)) await ben.client.trash({ coord: C, id });
    // VP was away: it is told on the next pass, once.
    await coord.auditAll(); assert.deepEqual(told.map((x) => x.kind), ["vault_erase_started"]); await coord.auditAll(); assert.equal(told.length, 1); told.length = 0;

    offset = 31 * DAY + 60e3; await later(ben);
    await refused(() => ben.client.keepVault(C, r.request_id), /too late to keep/);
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
    offset += STORAGE_BACKUP_DAYS * DAY + 60e3; await coord.auditAll();

    await later(ben);
    const done = await ben.client.eraseStatus(C), cert = done.certificates[0], b = cert.body;
    assert.equal(done.state, "done"); assert.ok(ECERT.verify(cert, auditSig.publicKey));
    assert.equal(b.tip_id, ben.tipId); assert.equal(b.files, 3); assert.equal(b.files_sha256, sha256hex(canon([...ids].sort())));
    assert.deepEqual(b.places, [{ place_id: "place-0", files: 3 }, { place_id: "place-1", files: 3 }]);
    assert.deepEqual(b.places_asked, ["place-0", "place-1"]); assert.deepEqual(b.kept, Object.keys(ERASURE_KEPT));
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
  const make = (over = {}, sk = dan.dev.secretKey) => VERASE.sign({ t: "tip-vault-erase", v: 1, op: "erase", request_id: b64(randomBytes(16)), acct_pub: dan.record.acct_pub, by: dan.tipId, at, ...over }, sk);
  const order = (rq, sk = auditSig.secretKey) => ACCERASE.sign({ t: "tip-vault-account-erase", v: 1, tip_id: rq.body.by, request_id: rq.body.request_id, request_sha256: sha256hex(canon(rq.body)), at: Date.now() }, sk);
  const del = (rq, cert, ord, by = svc) => by.call(pl, "DELETE", "/v1/vault/account", { request: rq, cert, order: ord });
  const rq = make();
  const old = make({ acct_pub: "another" }), none = make({ acct_pub: null });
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
    // A request made for another vault of the same TIP-ID, as after setting up again.
    assert.deepEqual(await del(old, fresh.cert, order(old)), { ok: true, other_vault: true });
    assert.ok(await pl.gw.store.getAccount(dan.tipId), "the vault it does not name stays");
    await refused(() => del(none, fresh.cert, order(none)), /must name the vault/);
    assert.deepEqual(await del(rq, fresh.cert, order(rq)), { ok: true });
    assert.equal(await pl.gw.store.getAccount(dan.tipId), null);
  } finally { offset = 0; }
});

test("a co-owner's waiting request, or two co-owners restoring, never hold up the owner", async () => {
  const [ana, ben, cy, dee] = await Promise.all(["f1", "f2", "f3", "f4"].map((x) => member(`tip://id/US-${x}00000000000000`)));
  const id = await store(ana), at = (t, who = ana) => who.client.status(C, id).then((x) => x.file[t]);
  const add = (by, who) => by.client.addOwner({ coord: C, places: net.places, id, identity: [by.session.owner, by.session.shareIdentity], ownerTipId: who.tipId, kind: "person", ownerKemPub: who.session.shareIdentity.pub });
  await add(ana, ben); await add(ana, cy);
  await ben.client.requestDelete({ coord: C, id }); assert.ok(await at("deletion"));
  await ana.client.trash({ coord: C, id }); assert.ok(await at("trash")); assert.equal(await at("deletion"), null);
  const r = await (await eraser(ana)).eraseVault(C, ana.record.acct_pub);
  await refused(() => ben.client.askRestore({ coord: C, id }), /being deleted/);
  // The owner still may, and once the vault is kept everybody may again.
  await ana.client.keepVault(C, r.request_id);
  await ben.client.askRestore({ coord: C, id });
  const d = coord.repo.docs.get("erase", ana.tipId); assert.equal(d.statement, undefined); assert.equal(d.cert, undefined);
  assert.ok(dee); told.length = 0;
});

test("a place counts files billed to the account that others made, and uploads still waiting", () => {
  const ix = createIndex(), me = "tip://id/US-1100000000000000", you = "tip://id/US-2200000000000000", m = (o) => ({ state: "stored", stored_len: 1, ...o });
  ix.index("mine", m({ owner: me })); ix.index("theirs-billed-to-me", m({ owner: you, payer: me })); ix.index("mine-billed-to-them", m({ owner: me, payer: you })); ix.index("drop", m({ owner: me, state: "quarantined", drop: { request_id: "r" } }));
  assert.deepEqual(ix.billedObjects(me).map((e) => [e.owner, e.state]), [[me, "stored"], [you, "stored"], [me, "quarantined"]]);
  assert.equal(ix.billedObjects(you).length, 1);
});

// The finishing pass alone, over a real store and places that answer as told.
async function rig(files, answer, ids = ["p1", "p2", "p3"], call = async () => ({})) {
  const d = await mkdtemp(join(tmpdir(), "tip-vault-erase-rig-")), repo = openRepo(d), tip = "tip://id/US-aa00000000000000", asked = [], sent = []; let refuse = () => false;
  for (let i = 0; i < files; i++) repo.objects.put({ object_id: "f" + String(i).padStart(6, "0"), owner: tip, tombstoned: true, copies: [{ place_id: "p1" }], events: [] });
  repo.docs.put("erase", tip, { tip_id: tip, id: "r", at: 0, until: 0, state: "waiting", statement: { body: {} }, cert: {}, tell: [], certificates: [] });
  const inPool = async (a, n, fn) => { const q = [...a]; await Promise.all(Array.from({ length: n }, async () => { while (q.length) try { await fn(q.shift()); } catch {} })); };
  const e = createErasure({ repo, places: new Map(ids.map((id) => [id, { id }])), now: () => Date.now(), signer: () => ({ sk: auditSig.secretKey }), inPool, lockFile: async () => () => {}, allPlacesAccept: async () => true, hasErase: () => true, skewMs: 3e5,
    tell: async (_t, n) => { if (refuse(n)) return false; sent.push(n.kind); return true; }, svc: () => ({ call, meta: async (pl, id) => { asked.push(pl.id); return answer(pl.id, id); } }) });
  return { repo, e, tip, asked, sent, state: () => repo.docs.get("erase", tip), refuse: (fn) => { refuse = fn; }, end: async () => { repo.close(); await rm(d, { recursive: true, force: true }); } };
}
const gone = () => { throw Object.assign(new Error("No such file."), { status: 404 }); };

test("a place that does not answer is left alone after a few tries, and the certificate names only places that had files", async () => {
  let p2 = "down", p3Has = true; const g = await rig(250, (pl, id) => { if (pl === "p2" && p2 === "down") throw new Error("timed out"); if (pl === "p3" && p3Has && id === "f000007") return {}; return gone(); });
  try {
    await g.e.run();
    assert.ok(g.asked.filter((x) => x === "p2").length <= 7, "not once per file");
    assert.deepEqual(g.state().waiting_on, { places_deleting: 250 });
    p2 = "up"; p3Has = false; await g.e.run(); assert.ok(g.state().waiting_on.storage_backups_until > Date.now());
    const n = g.asked.length; offset = (STORAGE_BACKUP_DAYS + 1) * DAY; await Promise.all([g.e.run(), g.e.run()]);
    assert.equal(g.asked.length, n, "no place is asked again about a file it confirmed");
    const b = g.state().certificates[0].body; assert.equal(g.state().certificates.length, 1); assert.equal(b.files, 250);
    assert.deepEqual(b.places, [{ place_id: "p1", files: 250 }, { place_id: "p3", files: 1 }]); assert.deepEqual(b.places_asked, ["p1", "p2", "p3"]);
    // A finished row is final: a late write of the old record does not bring it back.
    g.repo.objects.put({ object_id: "f000001", owner: g.tip, tombstoned: false, copies: [], events: [] });
    assert.equal(g.repo.objects.get("f000001").owner, "erased");
  } finally { offset = 0; await g.end(); }
});

test("one message VP refuses does not hold back the others", async () => {
  const g = await rig(0, gone);
  try {
    g.repo.docs.put("erase", g.tip, { ...g.state(), until: Date.now() + DAY, tell: [{ kind: "bad" }, { kind: "good" }] });
    g.refuse((n) => n.kind === "bad"); await g.e.run(); assert.deepEqual(g.sent, ["good"]);
    g.refuse(() => false); await g.e.run(); await g.e.run(); assert.deepEqual(g.sent, ["good", "bad"]);
  } finally { await g.end(); }
});

test("keeping is refused in the last day, a request that names another vault is refused, and more than one list of files comes back", async () => {
  const flo = await member("tip://id/US-ab00000000000000"), id = await store(flo);
  await refused(() => eraser(flo).then((c) => c.eraseVault(C, "another")), /names another vault/);
  const r = await (await eraser(flo)).eraseVault(C, flo.record.acct_pub);
  await flo.client.trash({ coord: C, id, forErase: r.request_id });
  try {
    offset = 29 * DAY + 60e3; await later(flo); await refused(() => flo.client.keepVault(C, r.request_id), /too late to keep/);
    offset = 29 * DAY - 60e3; await later(flo); await flo.client.keepVault(C, r.request_id); await flo.client.restore({ coord: C, id });
  } finally { offset = 0; told.length = 0; }
  // A list holds 2,000 files; files that were in Trash before the request never crowd it out.
  const g = await rig(0, gone);
  try {
    const until = Date.now() + 20 * DAY, put = (i, over) => g.repo.objects.put({ object_id: "t" + String(i).padStart(6, "0"), owner: g.tip, tombstoned: false, state: { trash: { by: g.tip, at: 1, until } }, copies: [], events: [], ...over });
    for (let i = 0; i < 2500; i++) put(i, {});
    for (let i = 2500; i < 5000; i++) put(i, { erase_for: "r" });
    put(9999, { erase_for: "r", state: { trash: { by: g.tip, at: 1, until: Date.now() + 60e3 } } });   // too late for this one
    g.repo.docs.put("erase", g.tip, { ...g.state(), state: "kept" });
    const v = g.e.view(g.tip, { restore: true }); assert.equal(v.to_restore.length, 2000); assert.equal(v.to_restore_total, 2500);
    for (const x of v.to_restore) g.repo.objects.put({ ...g.repo.objects.get(x.id), state: { trash: null }, erase_for: undefined });
    assert.equal(g.e.view(g.tip, { restore: true }).to_restore.length, 500);
  } finally { await g.end(); }
});

test("a file no record names holds the deletion, and says so; the certificate dates the account record's recovery copies", async () => {
  let keeps = true; const g = await rig(1, gone, ["p1", "p2"], async (pl, m) => { if (m === "DELETE" && pl.id === "p2" && keeps) throw Object.assign(new Error("This place still keeps files of this vault."), { status: 409 }); return {}; });
  try {
    await g.e.run(); offset = (STORAGE_BACKUP_DAYS + 1) * DAY; await g.e.run(); assert.deepEqual(g.state().waiting_on, { unlisted_files: ["p2"] });
    keeps = false; await g.e.run(); const b = g.state().certificates[0].body; assert.equal(b.account_backups_until, b.issued_at + STORAGE_BACKUP_DAYS * DAY);
  } finally { offset = 0; await g.end(); }
});
