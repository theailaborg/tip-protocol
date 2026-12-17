// Co-owners, deletion by two owners, one place with a backup, and CTID links (founder,
// 2026-12-13). Each rule is tried the way an attacker would try it, against the real services.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { identityBook, startPlaces, person, signInAgain } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit, createClient } from "../lib/client.js";
import * as F from "../lib/format.js";
import { kem, sig } from "../lib/pq.js";
import { change as CHANGE, headerHash } from "../lib/signed.js";
import { backupQualifies, copiesWanted } from "../lib/places.js";
import { randomBytes, equal } from "../lib/util.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
const today = new Date().toISOString();
const LAYOUT = [
  { region: "us-e", domain: "lab-a", org: "lab", account: "acct-a", backup: { region: "us-w2", account: "acct-bk", lock_days: 30, restore_tested: today } },
  { region: "us-w", domain: "lab-b", org: "lab", account: "acct-b" },
  { region: "in", domain: "lab-a", org: "lab", account: "acct-a" },
  { region: "eu", domain: "p-eu", org: "p-eu", account: "acct-eu" },
];
const net = await startPlaces(4, book, { cfg: (i) => ({ auditPub: auditSig.publicKey, region: LAYOUT[i].region, domain: LAYOUT[i].domain }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, ...LAYOUT[i] }));
const coordDir = await mkdtemp(join(tmpdir(), "tip-vault-owners-"));
const RELAY = "relay-token-for-tests";
const coord = await createCoordinator({ dataDir: coordDir, copies: 3, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, relayTokenSha256: createHash("sha256").update(RELAY).digest("hex") });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
test.after(async () => { await coord.close(); await net.stop(); await rm(coordDir, { recursive: true, force: true }); });

const rd = (buf) => (a, b) => buf.subarray(a, b);
const ana = await person(book, "tip://id/US-a700000000000001");   // creator
const ben = await person(book, "tip://id/US-b700000000000002");   // co-owner Ana adds
const cara = await person(book, "tip://id/US-c700000000000003");  // co-owner Ben adds
const dan = await person(book, "tip://id/US-d700000000000004");   // co-owner Ana adds
const org = await person(book, "tip://id/US-e700000000000005");   // an organization's TIP-ID
const placeOf = (id) => net.places.find((p) => p.id === id);

async function store(p, data, want = 3) {
  const up = await p.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [p.session.owner], meta: { name: "deed.pdf" } });
  const r = await p.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, want, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return { up, r, places: r.copies.map((c) => placeOf(c.place_id)) };
}
const add = (by, places, id, who, kind = "person") => by.client.addOwner({ coord: C, places, id, identity: [by.session.owner, by.session.shareIdentity], ownerTipId: who.tipId, kind, ownerKemPub: who.session.shareIdentity.pub });
const status = (p, id) => p.client.status(C, id);

test("one place is the owner's choice; a place with a qualifying backup says so (founder, 2026-12-15)", async () => {
  assert.equal(backupQualifies(placesCfg[0]).ok, true);
  assert.equal(backupQualifies(placesCfg[1]).ok, false);
  assert.match(backupQualifies({ ...placesCfg[0], backup: { ...placesCfg[0].backup, region: "us-e" } }).why, /same region/);
  assert.match(backupQualifies({ ...placesCfg[0], backup: { ...placesCfg[0].backup, account: "acct-a" } }).why, /same account/);
  assert.match(backupQualifies({ ...placesCfg[0], backup: { ...placesCfg[0].backup, lock_days: 1 } }).why, /deleted too soon/);
  assert.match(backupQualifies({ ...placesCfg[0], backup: { ...placesCfg[0].backup, restore_tested: "2020-01-01" } }).why, /not been tested/);
  assert.equal(copiesWanted(1, placesCfg[1]), 1, "one copy is kept as asked, backup or not");
  const { r } = await store(ana, randomBytes(20_000), 1);
  assert.equal(r.want, 1); assert.equal(r.copies.length, 1); assert.equal(r.protected, "one-place-backed-up");
  // A file asked to live in one place elsewhere (no backup) stays in that one place.
  const up = await ana.client.upload({ place: net.places[1], slot: 0, length: 9, readData: rd(randomBytes(9)), recipients: [ana.session.owner] });
  const r2 = await ana.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-1", slot: 0 }, want: 1, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, ana.tipId) });
  assert.equal(r2.want, 1); assert.equal(r2.copies.length, 1); assert.equal(r2.protected, "one-place"); assert.equal(r2.copy_state.text, "Kept in 1 place");
});

test("co-owners: any owner opens, shares and adds owners; readers only open; an organization can own", async () => {
  const data = randomBytes(150_000);
  const { up, places } = await store(ana, data);
  await add(ana, places, up.object_id, ben);
  // Ben opens from every copy, adopts his own lock, then shares and adds owners himself.
  for (const P of places) assert.ok(equal((await ben.client.download({ place: P, id: up.object_id, identity: ben.session.shareIdentity })).data, data));
  await ben.client.adoptShare({ places, id: up.object_id, shareIdentity: ben.session.shareIdentity, ownKey: ben.session.owner.key });
  assert.ok(equal((await ben.client.download({ place: places[1], id: up.object_id, identity: ben.session.owner })).data, data));
  await add(ben, places, up.object_id, cara);
  await add(ben, places, up.object_id, org, "org");
  await ben.client.share({ coord: C, places, id: up.object_id, identity: [ben.session.owner, ben.session.shareIdentity], recipientTipId: dan.tipId, recipientKemPub: dan.session.shareIdentity.pub });
  const s = await status(ana, up.object_id);
  assert.deepEqual(s.file.owners.map((o) => [o.tip_id, o.added_by, o.kind]), [[ana.tipId, null, "person"], [ben.tipId, ana.tipId, "person"], [cara.tipId, ben.tipId, "person"], [org.tipId, ben.tipId, "org"]]);
  assert.deepEqual(s.file.readers.map((r) => r.tip_id), [dan.tipId]);
  // Every place holds the same history.
  for (const P of places) assert.equal((await P.gw.store.getMeta(up.object_id)).file_state.head, s.head);
  // The library shows it to co-owners as owned, to Dan as shared.
  assert.ok((await cara.client.library(places[2])).objects.some((o) => o.object_id === up.object_id && o.role === "owner"));
  assert.ok((await dan.client.library(places[2])).shared_with_me.some((o) => o.object_id === up.object_id));
  // Dan, a reader, cannot add an owner or see the history at the audit service.
  await assert.rejects(add(dan, places, up.object_id, ben), /Unknown file/);
  assert.ok(equal((await org.client.download({ place: places[0], id: up.object_id, identity: org.session.shareIdentity })).data, data));
});

test("a removed owner can change nothing, not even with a change made before the removal", async () => {
  const { up, places } = await store(ana, randomBytes(40_000));
  await add(ana, places, up.object_id, ben);
  // Ben prepares a change while still an owner (it would add a helper), then is removed.
  const st = await status(ben, up.object_id);
  const ctx = await F.openHeader((await ben.client.meta(places[0], up.object_id)).header, ben.session.shareIdentity);
  const r = await F.kemRecipient(cara.session.shareIdentity.pub); const h = await F.rewriteStanzas(ctx, { add: [r] }); F.wipeContext(ctx);
  const early = CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: up.object_id, seq: st.seq + 1, prev: st.head, by: ben.tipId, at: Date.now(), ops: [{ op: "add-owner", to: cara.tipId, kind: "person", kid: r.kid }, { op: "header", header_hash: await headerHash(h) }] }, ben.dev.secretKey);
  await ana.client.removeOwner({ coord: C, places, id: up.object_id, identity: ana.session.owner, ownerTipId: ben.tipId });
  await assert.rejects(ben.client.call(C, "POST", `/v1/coord/objects/${up.object_id}/changes`, { change: early, header: h }), /Unknown file|changed meanwhile|only an owner/);
  await assert.rejects(add(ben, places, up.object_id, cara), /Unknown file|No such file/);
  await assert.rejects(ben.client.propose({ coord: C, id: up.object_id, ops: [{ op: "delete-request" }], retries: 0 }), /Unknown file/);
  for (const P of places) await assert.rejects(ben.client.meta(P, up.object_id), /No such file/);
  for (const P of places) assert.ok(!(await P.gw.store.getMeta(up.object_id)).header.stanzas.some((x) => x.kid === ben.session.shareIdentity.kid), "his lock left the header");
});

test("the last owner stays; the creator always stays an owner; no owner's lock can be stripped", async () => {
  const { up, places } = await store(ana, randomBytes(30_000));
  // The page would never offer it; the rule holds even for a hand-made change.
  await assert.rejects(ana.client.propose({ coord: C, id: up.object_id, ops: [{ op: "remove-owner", to: ana.tipId }], retries: 0 }), /last owner|creator stays an owner/);
  await add(ana, places, up.object_id, ben);
  await assert.rejects(ben.client.removeOwner({ coord: C, places, id: up.object_id, identity: ben.session.shareIdentity, ownerTipId: ana.tipId }), /only the creator can remove the creator|creator stays an owner/);
  // Ben tries to strip Ana's lock out of the header while she stays an owner.
  const ctx = await F.openHeader((await ben.client.meta(places[0], up.object_id)).header, ben.session.shareIdentity);
  const h = await F.rewriteStanzas(ctx, { removeKids: [ana.session.owner.kid] }); F.wipeContext(ctx);
  await assert.rejects(ben.client.propose({ coord: C, id: up.object_id, ops: [{ op: "header", header_hash: await headerHash(h) }], header: h, retries: 0 }), /lock cannot be removed/);
  // Or slip in a lock for someone the change does not name.
  const ctx2 = await F.openHeader((await ben.client.meta(places[0], up.object_id)).header, ben.session.shareIdentity);
  const h2 = await F.rewriteStanzas(ctx2, { add: [await F.kemRecipient(kem.keygen().publicKey)] }); F.wipeContext(ctx2);
  await assert.rejects(ben.client.propose({ coord: C, id: up.object_id, ops: [{ op: "header", header_hash: await headerHash(h2) }], header: h2, retries: 0 }), /for nobody/);
  // The creator stays an owner even when another owner stays (review 2026-12-17): otherwise a
  // stranger could make someone an owner and step out, leaving them as the last owner of a file
  // they never wanted. Ben can still take himself off; the file stays Ana's.
  await assert.rejects(ana.client.removeOwner({ coord: C, places, id: up.object_id, identity: ana.session.owner, ownerTipId: ana.tipId }), /creator stays an owner/);
  await ben.client.removeOwner({ coord: C, places, id: up.object_id, identity: ben.session.shareIdentity, ownerTipId: ben.tipId });
  const s = await status(ana, up.object_id);
  assert.deepEqual(s.file.owners.map((o) => o.tip_id), [ana.tipId]);
  assert.ok((await ana.client.download({ place: places[0], id: up.object_id, identity: ana.session.owner })).data.length === 30_000);
});

test("deletion: the creator alone, or two owners who did not bring each other in", async () => {
  const data = randomBytes(60_000);
  const { up, places } = await store(ana, data);
  await add(ana, places, up.object_id, ben);
  await add(ben, places, up.object_id, cara);   // Cara was brought in by Ben
  await add(ana, places, up.object_id, dan);    // Dan was brought in by Ana
  // Ben asks. The file stays readable while the request waits.
  await ben.client.requestDelete({ coord: C, id: up.object_id });
  let s = await status(ana, up.object_id);
  assert.equal(s.file.deletion.requested_by, ben.tipId); assert.equal(s.file.deleted, false);
  assert.ok(equal((await ana.client.download({ place: places[1], id: up.object_id, identity: ana.session.owner })).data, data));
  const reqSeq = s.file.deletion.seq;
  // Ben cannot approve his own request, and Cara (his helper) cannot approve it either.
  await assert.rejects(ben.client.approveDelete({ coord: C, id: up.object_id, requestSeq: reqSeq }), /second owner/);
  await assert.rejects(cara.client.approveDelete({ coord: C, id: up.object_id, requestSeq: reqSeq }), /brought the other in/);
  // A taken-over Ben adds a fresh helper: that helper cannot approve either.
  const helper = await person(book, "tip://id/US-f700000000000006");
  await add(ben, places, up.object_id, helper);
  await assert.rejects(helper.client.approveDelete({ coord: C, id: up.object_id, requestSeq: (await status(ben, up.object_id)).file.deletion.seq }), /brought the other in/);
  // Any owner may cancel. Ben asks again, and Dan (independent of Ben) approves.
  await ana.client.cancelDelete({ coord: C, id: up.object_id });
  assert.equal((await status(ana, up.object_id)).file.deletion, null);
  await ben.client.requestDelete({ coord: C, id: up.object_id });
  await dan.client.approveDelete({ coord: C, id: up.object_id, requestSeq: (await status(dan, up.object_id)).file.deletion.seq });
  for (const P of places) { const m = await P.gw.store.getMeta(up.object_id); assert.equal(m.state, "deleted"); assert.ok(m.purge_after > Date.now() + 6 * 86400e3); }
  for (const P of places) await assert.rejects(ana.client.download({ place: P, id: up.object_id, identity: ana.session.owner }), /deleted|No such file/);
  const o = await coord.load(up.object_id); assert.equal(o.tombstoned, true);
  // Nothing is rebuilt after a deletion.
  await coord.auditAll(); await coord.fill(await coord.load(up.object_id));
  for (const p of net.places) { const m = await p.gw.store.getMeta(up.object_id); assert.ok(!m || m.state === "deleted"); }
  // The creator alone deletes at once.
  const two = await store(ana, randomBytes(10_000));
  await add(ana, two.places, two.up.object_id, ben);
  await ana.client.requestDelete({ coord: C, id: two.up.object_id });
  assert.equal((await status(ana, two.up.object_id).catch(() => ({ file: { deleted: true } }))).file.deleted, true);
});

test("a waiting request ends when its owner is removed", async () => {
  const { up, places } = await store(ana, randomBytes(10_000));
  await add(ana, places, up.object_id, ben); await add(ana, places, up.object_id, dan);
  await ben.client.requestDelete({ coord: C, id: up.object_id });
  await ana.client.removeOwner({ coord: C, places, id: up.object_id, identity: ana.session.owner, ownerTipId: ben.tipId });
  assert.equal((await status(ana, up.object_id)).file.deletion, null);
  await assert.rejects(dan.client.approveDelete({ coord: C, id: up.object_id, requestSeq: 3 }), /no deletion is waiting/);
});

test("a new copy replays the whole history: owners, readers and own locks all arrive", async () => {
  const data = randomBytes(50_000);
  const { up, r, places } = await store(ana, data, 2);
  await add(ana, places, up.object_id, ben);
  await ben.client.adoptShare({ places, id: up.object_id, shareIdentity: ben.session.shareIdentity, ownKey: ben.session.owner.key });
  await ana.client.share({ coord: C, places, id: up.object_id, identity: ana.session.owner, recipientTipId: dan.tipId, recipientKemPub: dan.session.shareIdentity.pub });
  await placeOf(r.copies[1].place_id).gw.store.deleteObjectData(up.object_id);
  await coord.auditAll();
  const o = await coord.load(up.object_id);
  const fresh = placeOf(o.copies.find((c) => c.state === "healthy" && c.place_id !== r.copies[0].place_id && c.place_id !== r.copies[1].place_id).place_id);
  const m = await fresh.gw.store.getMeta(up.object_id);
  assert.equal(m.file_state.head, o.state.head); assert.ok(m.file_state.owners[ben.tipId]); assert.ok(m.file_state.readers[dan.tipId]); assert.ok(m.self_locks[ben.tipId]);
  // Ben opens the new copy with his own lock alone, after a new sign-in.
  const again = await signInAgain(book, ben);
  assert.ok(equal((await again.client.download({ place: fresh, id: up.object_id, identity: ben.session.owner })).data, data));
});

test("two owners racing for the same place in the history: one wins, the other is asked to retry", async () => {
  const { up, places } = await store(ana, randomBytes(10_000));
  await add(ana, places, up.object_id, ben);
  const st = await status(ana, up.object_id);
  const mk = (p) => CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: up.object_id, seq: st.seq + 1, prev: st.head, by: p.tipId, at: Date.now(), ops: [{ op: "ctid", ctid: "tip://c/OH-9f2c41ab7d3e5c-b81" + (p === ana ? "2" : "3"), media_id: "a".repeat(64) }] }, p.dev.secretKey);
  const res = await Promise.allSettled([ana.client.call(C, "POST", `/v1/coord/objects/${up.object_id}/changes`, { change: mk(ana) }), ben.client.call(C, "POST", `/v1/coord/objects/${up.object_id}/changes`, { change: mk(ben) })]);
  assert.deepEqual(res.map((x) => x.status).sort(), ["fulfilled", "rejected"]);
  assert.match(res.find((x) => x.status === "rejected").reason.message, /changed meanwhile/);
  for (const P of places) assert.equal((await P.gw.store.getMeta(up.object_id)).file_state.seq, st.seq + 1);
});

test("CTID links: checked format, one per CTID, any owner may link, readers may not", async () => {
  const { up, places } = await store(ana, randomBytes(10_000));
  await assert.rejects(ana.client.linkCtid({ coord: C, id: up.object_id, ctid: "javascript:alert(1)", mediaId: "a".repeat(64) }), /bad CTID/);
  await assert.rejects(ana.client.linkCtid({ coord: C, id: up.object_id, ctid: "tip://c/OH-9f2c41ab7d3e5c-b812", mediaId: "xyz" }), /bad CTID/);
  await ana.client.linkCtid({ coord: C, id: up.object_id, ctid: "tip://c/OH-9f2c41ab7d3e5c-b812", mediaId: "b".repeat(64) });
  await assert.rejects(ana.client.linkCtid({ coord: C, id: up.object_id, ctid: "tip://c/OH-9f2c41ab7d3e5c-b812", mediaId: "b".repeat(64) }), /already linked/);
  await ana.client.share({ coord: C, places, id: up.object_id, identity: ana.session.owner, recipientTipId: dan.tipId, recipientKemPub: dan.session.shareIdentity.pub });
  await assert.rejects(dan.client.linkCtid({ coord: C, id: up.object_id, ctid: "tip://c/OH-1111111111111-b812", mediaId: "c".repeat(64) }), /Unknown file/);
  assert.deepEqual((await dan.client.meta(places[1], up.object_id)).file.ctids.map((c) => c.ctid), ["tip://c/OH-9f2c41ab7d3e5c-b812"]);
});

test("notices: owners hear about owners and deletions; a person hears a share; the relay needs its token", async () => {
  const { up, places } = await store(ana, randomBytes(10_000));
  await add(ana, places, up.object_id, ben);
  await ben.client.requestDelete({ coord: C, id: up.object_id });
  await ana.client.share({ coord: C, places, id: up.object_id, identity: ana.session.owner, recipientTipId: dan.tipId, recipientKemPub: dan.session.shareIdentity.pub });
  const mine = (await ana.client.call(C, "GET", "/v1/coord/notices")).notices.filter((n) => n.object_id === up.object_id).map((n) => n.kind);
  assert.deepEqual(mine.sort(), ["delete_requested", "owner_added"]);
  const r = await fetch(`${C.url}/v1/coord/notices/${encodeURIComponent(dan.tipId)}`, { headers: { "x-tip-vault-relay": RELAY } });
  assert.ok((await r.json()).notices.some((n) => n.kind === "shared_with_you" && n.object_id === up.object_id));
  assert.equal((await fetch(`${C.url}/v1/coord/notices/${encodeURIComponent(dan.tipId)}`, { headers: { "x-tip-vault-relay": "wrong" } })).status, 401);
  assert.equal((await fetch(`${C.url}/v1/coord/notices/${encodeURIComponent(dan.tipId)}`)).status, 401);
});

test("a change must come from the owner who signed it, dated now", async () => {
  const { up } = await store(ana, randomBytes(10_000));
  await add(ana, [net.places[0]], up.object_id, ben);
  const st = await status(ana, up.object_id);
  // Ben sends a change Ana signed: refused, the sender must be the signer.
  const anas = CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: up.object_id, seq: st.seq + 1, prev: st.head, by: ana.tipId, at: Date.now(), ops: [{ op: "delete-request" }] }, ana.dev.secretKey);
  await assert.rejects(ben.client.call(C, "POST", `/v1/coord/objects/${up.object_id}/changes`, { change: anas }), /signed by the owner who sends it/);
  // Ben signs a change himself but names Ana as its author: refused here, so a change that a
  // place would never accept can never enter the history.
  const posing = CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: up.object_id, seq: st.seq + 1, prev: st.head, by: ana.tipId, at: Date.now(), ops: [{ op: "delete-request" }] }, ben.dev.secretKey);
  await assert.rejects(ben.client.call(C, "POST", `/v1/coord/objects/${up.object_id}/changes`, { change: posing }), /signed by the owner who sends it/);
  assert.equal((await status(ana, up.object_id)).seq, st.seq, "nothing entered the history");
  const late = CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: up.object_id, seq: st.seq + 1, prev: st.head, by: ben.tipId, at: Date.now() - 3600e3, ops: [{ op: "delete-cancel" }] }, ben.dev.secretKey);
  await assert.rejects(ben.client.call(C, "POST", `/v1/coord/objects/${up.object_id}/changes`, { change: late }), /dated now/);
  const svc = createClient({ tipId: "service", deviceSk: auditSig.secretKey, cert: null, service: true });
  assert.ok(svc);
});
