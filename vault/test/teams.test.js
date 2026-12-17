// Editors of an organization's team manage the files that organization owns, and a place can
// keep files only for TIP-IDs its operator approved (founder, 2026-12-13). Each rule is tried
// the way an attacker would try it, against the real services.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { identityBook, startPlaces, person, signInAgain } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { createGateway } from "../server/gateway.js";
import { createMembershipResolver } from "../server/membership.js";
import { wrapSealKeysForAudit, createClient, checkSharedFile } from "../lib/client.js";
import { kem, sig } from "../lib/pq.js";
import { change as CHANGE } from "../lib/signed.js";
import { apply as applyChange, initialState } from "../lib/state.js";
import { sequence } from "../lib/history.js";
import { randomBytes, equal } from "../lib/util.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
const T0 = Date.now() - 3600e3;
const ana = await person(book, "tip://id/US-a600000000000001");   // creator
const ben = await person(book, "tip://id/US-b600000000000002");   // a person co-owner
const org = await person(book, "tip://id/US-e600000000000005");   // an organization's TIP-ID
const ed = await person(book, "tip://id/US-ed00000000000006");    // editor of org's team
const eve = await person(book, "tip://id/US-ee00000000000007");   // another editor
const wes = await person(book, "tip://id/US-f600000000000008");   // author (not editor) of org's team
const nobody = await person(book, "tip://id/US-0600000000000009");
// The org's roster, as the TIP read replica would serve it. Tests change it in place.
const roster = { [org.tipId]: [
  { member_tip_id: ed.tipId, roles: ["editor"], accepted_at: T0, removed_at: null },
  { member_tip_id: eve.tipId, roles: ["author", "editor"], accepted_at: T0, removed_at: null },
  { member_tip_id: wes.tipId, roles: ["author"], accepted_at: T0, removed_at: null },
] };
const membership = createMembershipResolver({ rows: roster });
const LAYOUT = [
  { region: "us-e", domain: "lab-a", org: "lab", account: "a" }, { region: "us-w", domain: "lab-b", org: "lab", account: "b" },
  { region: "in", domain: "lab-a", org: "lab", account: "a" }, { region: "eu", domain: "p-eu", org: "p-eu", account: "eu", restricted: true },
];
const ADMIN = "admin-token-for-tests";
const net = await startPlaces(4, book, { cfg: (i) => ({ auditPub: auditSig.publicKey, region: LAYOUT[i].region, domain: LAYOUT[i].domain, membership, adminTokenSha256: createHash("sha256").update(ADMIN).digest("hex"), ...(i === 3 ? { accessMode: "approved", allow: [{ tip_id: ana.tipId, kind: "person" }, { tip_id: org.tipId, kind: "org" }] } : {}) }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, ...LAYOUT[i] }));
const coordDir = await mkdtemp(join(tmpdir(), "tip-vault-teams-"));
const coord = await createCoordinator({ dataDir: coordDir, copies: 3, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, membership, quiet: true });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
const firstGw = net.places[3].gw;
test.after(async () => { await coord.close(); if (net.places[3].gw !== firstGw) await net.places[3].gw.close(); await net.stop(); await rm(coordDir, { recursive: true, force: true }); });

const rd = (buf) => (a, b) => buf.subarray(a, b);
const placeOf = (id) => net.places.find((p) => p.id === id);
const both = (p) => [p.session.owner, p.session.shareIdentity];
async function store(p, data, { want = 3, primary = 0, residency = null } = {}) {
  const P = net.places[primary];
  const up = await p.client.upload({ place: P, slot: 0, length: data.length, readData: rd(data), recipients: [p.session.owner] });
  const r = await p.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: P.id, slot: 0 }, want, residency, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return { up, r, places: r.copies.map((c) => placeOf(c.place_id)) };
}
const status = (p, id) => p.client.status(C, id);
async function orgOwnedFile(data = randomBytes(40_000)) {
  const f = await store(ana, data);
  await ana.client.addOwner({ coord: C, places: f.places, id: f.up.object_id, identity: ana.session.owner, ownerTipId: org.tipId, kind: "org", ownerKemPub: org.session.shareIdentity.pub });
  return { ...f, data };
}
const giveTeamLock = (by, f, who, as = null) => by.client.teamLock({ coord: C, places: f.places, id: f.up.object_id, identity: both(by), org: org.tipId, editorTipId: who.tipId, editorKemPub: who.session.shareIdentity.pub, as });

test("an editor of an owning organization opens the file with a team lock and manages it for the organization", async () => {
  const f = await orgOwnedFile();
  // The organization's own vault gives Ed a team lock; Ed opens and adopts his own lock.
  await giveTeamLock(org, f, ed);
  for (const P of f.places) assert.ok(equal((await ed.client.download({ place: P, id: f.up.object_id, identity: ed.session.shareIdentity })).data, f.data));
  await ed.client.adoptShare({ places: f.places, id: f.up.object_id, shareIdentity: ed.session.shareIdentity, ownKey: ed.session.owner.key });
  assert.ok((await ed.client.library(f.places[1])).objects.some((o) => o.object_id === f.up.object_id && o.role === "editor"));
  // Ed acts for the organization: he gives Eve a team lock and shares with Ben.
  await giveTeamLock(ed, f, eve, org.tipId);
  await ed.client.share({ coord: C, places: f.places, id: f.up.object_id, identity: both(ed), recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub, as: org.tipId });
  const s = await status(ana, f.up.object_id);
  assert.deepEqual(s.file.editors.map((e) => [e.tip_id, e.org, e.by]), [[ed.tipId, org.tipId, org.tipId], [eve.tipId, org.tipId, org.tipId]]);
  assert.deepEqual(s.file.readers.map((r) => [r.tip_id, r.by]), [[ben.tipId, org.tipId]], "the organization is recorded as the one who acted");
  // A reader checking the file sees every step, the editor's included, as valid.
  const keyOf = async (t) => book.keys.get(t).publicKey;
  assert.equal(await checkSharedFile(await ben.client.meta(f.places[0], f.up.object_id), keyOf, ben.tipId, auditSig.publicKey, { isEditor: membership.isEditor }), true);
  assert.equal(await checkSharedFile(await ben.client.meta(f.places[0], f.up.object_id), keyOf, ben.tipId, auditSig.publicKey), false, "without the roster an editor's step cannot be checked");
});

test("a team member who is not an editor, or a stranger, cannot act for the organization or get a team lock", async () => {
  const f = await orgOwnedFile();
  await assert.rejects(wes.client.requestDelete({ coord: C, id: f.up.object_id, as: org.tipId }), /Unknown file/);
  await assert.rejects(giveTeamLock(org, f, wes), /not an editor/);
  await assert.rejects(giveTeamLock(org, f, nobody), /not an editor/);
  // An editor cannot act for an organization that does not own the file, or for a person owner.
  const g = await store(ana, randomBytes(9_000));
  await assert.rejects(ed.client.requestDelete({ coord: C, id: g.up.object_id, as: org.tipId }), /Unknown file/);
  await ana.client.addOwner({ coord: C, places: f.places, id: f.up.object_id, identity: ana.session.owner, ownerTipId: ben.tipId, ownerKemPub: ben.session.shareIdentity.pub });
  const st = await status(ana, f.up.object_id);
  const posing = CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: f.up.object_id, seq: st.seq + 1, prev: st.head, by: ed.tipId, as: ben.tipId, at: Date.now(), ops: [{ op: "delete-request" }] }, ed.dev.secretKey);
  await assert.rejects(ed.client.call(C, "POST", `/v1/coord/objects/${f.up.object_id}/changes`, { change: posing }), /only an owner, or an editor/);
});

test("an editor who leaves the team loses access at once, even with a team lock still in the history", async () => {
  const f = await orgOwnedFile();
  await giveTeamLock(org, f, ed);
  assert.ok((await ed.client.meta(f.places[0], f.up.object_id)).file);
  const row = roster[org.tipId].find((r) => r.member_tip_id === ed.tipId);
  row.removed_at = Date.now() - 1;
  try {
    for (const P of f.places) await assert.rejects(ed.client.meta(P, f.up.object_id), /No such file/);
    await assert.rejects(ed.client.requestDelete({ coord: C, id: f.up.object_id, as: org.tipId }), /Unknown file/);
    // Any owner clears the stale lock out of the header.
    await ana.client.teamUnlock({ coord: C, places: f.places, id: f.up.object_id, identity: ana.session.owner, editorTipId: ed.tipId });
    for (const P of f.places) assert.ok(!(await P.gw.store.getMeta(f.up.object_id)).header.stanzas.some((x) => x.kid === ed.session.shareIdentity.kid));
  } finally { row.removed_at = null; }
});

test("an editor's past change still checks out after they leave, so repair keeps working", async () => {
  const f = await orgOwnedFile();
  await giveTeamLock(org, f, ed);
  await ed.client.linkCtid({ coord: C, id: f.up.object_id, ctid: "tip://c/OH-7a2c41ab7d3e5c-b812", mediaId: "d".repeat(64), as: org.tipId });
  const row = roster[org.tipId].find((r) => r.member_tip_id === ed.tipId);
  row.removed_at = Date.now();
  try {
    await f.places[1].gw.store.deleteObjectData(f.up.object_id);
    await coord.auditAll();
    const o = await coord.load(f.up.object_id);
    assert.equal(o.copies.filter((c) => c.state === "healthy").length, 3, o.events.map((e) => e.what).join("; "));
  } finally { row.removed_at = null; }
});

test("deletion: an organization counts as one owner, however many editors it has", async () => {
  const f = await orgOwnedFile();
  await ana.client.addOwner({ coord: C, places: f.places, id: f.up.object_id, identity: ana.session.owner, ownerTipId: ben.tipId, ownerKemPub: ben.session.shareIdentity.pub });
  await giveTeamLock(org, f, eve);
  await ed.client.requestDelete({ coord: C, id: f.up.object_id, as: org.tipId });
  const d = (await status(ana, f.up.object_id)).file.deletion;
  assert.ok((await eve.client.call(C, "GET", "/v1/coord/notices")).notices.some((n) => n.object_id === f.up.object_id && n.kind === "delete_requested"), "an editor with a team lock hears about it");
  assert.equal(d.requested_by, org.tipId); assert.equal(d.via, ed.tipId);
  // A second editor of the same organization is the same owner, so cannot approve.
  await assert.rejects(eve.client.approveDelete({ coord: C, id: f.up.object_id, requestSeq: d.seq, as: org.tipId }), /second owner/);
  await assert.rejects(org.client.approveDelete({ coord: C, id: f.up.object_id, requestSeq: d.seq }), /second owner/);
  // Ben, an independent owner, approves.
  await ben.client.approveDelete({ coord: C, id: f.up.object_id, requestSeq: d.seq });
  for (const P of f.places) assert.equal((await P.gw.store.getMeta(f.up.object_id)).state, "deleted");
});

test("an organization removed as owner takes its editors' team locks with it", async () => {
  const f = await orgOwnedFile();
  await giveTeamLock(org, f, ed); await giveTeamLock(org, f, eve);
  await ana.client.removeOwner({ coord: C, places: f.places, id: f.up.object_id, identity: ana.session.owner, ownerTipId: org.tipId });
  const s = await status(ana, f.up.object_id);
  assert.deepEqual(s.file.editors, []);
  for (const P of f.places) { const h = (await P.gw.store.getMeta(f.up.object_id)).header; for (const p of [org, ed, eve]) assert.ok(!h.stanzas.some((x) => x.kid === p.session.shareIdentity.kid)); }
  await assert.rejects(ed.client.meta(f.places[0], f.up.object_id), /No such file/);
});

test("an approved-only place keeps files only for TIP-IDs its operator approved, or members of an approved organization", async () => {
  const P = net.places[3];
  const acc = async (p) => (await p.client.call(P, "GET", "/v1/vault/access")).approved;
  assert.equal(await acc(ana), true); assert.equal(await acc(wes), true, "a member of an approved organization"); assert.equal(await acc(ben), false);
  await assert.rejects(ben.client.upload({ place: P, length: 10, readData: rd(randomBytes(10)), recipients: [ben.session.owner] }), /operator approved/);
  await assert.rejects(ben.client.putAccount(P, ben.record), /operator approved/);
  await wes.client.upload({ place: P, length: 10, readData: rd(randomBytes(10)), recipients: [wes.session.owner] });
  // The audit service never copies a creator's file to a place that has not approved them.
  const b = await store(ben, randomBytes(20_000), { want: 3 });
  assert.ok(!b.r.copies.some((c) => c.place_id === P.id));
  assert.equal(b.r.copies.length, 3, "the place that has not approved him is skipped, and the next place takes the copy");
  const onlyEu = await store(ben, randomBytes(9_000), { want: 2, residency: ["us-e", "eu"] });
  assert.ok(!onlyEu.r.copies.some((c) => c.place_id === P.id), "even when it is the only place left in the chosen regions");
  // A copy relayed by the audit service for an unapproved creator is refused by the place itself.
  const svc = createClient({ tipId: "service", deviceSk: auditSig.secretKey, cert: null, service: true });
  const mt = await svc.meta(b.places[0], b.up.object_id);
  const hist = await svc.call(b.places[0], "GET", `/v1/vault/objects/${b.up.object_id}/history`);
  await assert.rejects(svc.call(P, "POST", "/v1/vault/objects", { object_id: b.up.object_id, header: mt.header, first_header: hist.first_header, log: hist.log, receipt: mt.receipt, owner_cert: mt.owner_cert, record: mt.record, slot: 5, n: mt.n, stored_len: mt.stored_len }), /operator approved/);
  // Ana's file may go there.
  const a = await store(ana, randomBytes(9_000), { want: 2, residency: ["us-e", "eu"] });
  assert.ok(a.r.copies.some((c) => c.place_id === P.id));
});

test("the operator approves and removes TIP-IDs with the admin token, and approvals survive a restart", async () => {
  const P = net.places[3];
  const admin = (body, tok = ADMIN) => fetch(P.url + "/v1/vault/admin/access", { method: "POST", headers: { "x-tip-vault-admin": tok, "content-type": "application/json" }, body: JSON.stringify(body) });
  assert.equal((await admin({ tip_id: ben.tipId }, "wrong")).status, 401);
  assert.equal((await admin({ tip_id: "tip://id/nope" })).status, 400);
  assert.equal((await admin({ tip_id: ben.tipId, kind: "person" })).status, 200);
  assert.equal((await ben.client.call(P, "GET", "/v1/vault/access")).approved, true);
  // A fresh gateway on the same data folder remembers it.
  await P.gw.close();
  const again = await createGateway({ dataDir: P.dir, placeId: P.id, identity: book.resolver, membership, auditPub: auditSig.publicKey, accessMode: "approved", adminTokenSha256: createHash("sha256").update(ADMIN).digest("hex"), quiet: true, sweepMs: 3600e3 });
  const P2 = { id: P.id, url: `http://127.0.0.1:${again.port}` };
  try {
    assert.equal((await ben.client.call(P2, "GET", "/v1/vault/access")).approved, true);
    assert.equal((await ana.client.call(P2, "GET", "/v1/vault/access")).approved, true, "the saved list holds every approval, the start-up ones included");
    assert.equal((await nobody.client.call(P2, "GET", "/v1/vault/access")).approved, false);
  } finally { await again.close(); }
  P.gw = await createGateway({ dataDir: P.dir, placeId: P.id, identity: book.resolver, membership, auditPub: auditSig.publicKey, accessMode: "approved", adminTokenSha256: createHash("sha256").update(ADMIN).digest("hex"), quiet: true, sweepMs: 3600e3, port: Number(new URL(P.url).port) });
  assert.equal((await admin({ tip_id: ben.tipId, allow: false })).status, 200);
  assert.equal((await ben.client.call(P, "GET", "/v1/vault/access")).approved, false);
});

test("each guard holds on its own: the history rules, the place and the audit service", async () => {
  // History rules alone: an editor can never act for a person owner, whatever a roster says.
  const st0 = await initialState({ objectId: "obj12345", creator: ana.tipId, header: { stanzas: [] } });
  const st = { ...st0, owners: { ...st0.owners, [ben.tipId]: { added_by: ana.tipId, kind: "person", at: 1 } } };
  const ch = CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: "obj12345", seq: 1, prev: st.head, by: ed.tipId, as: ben.tipId, at: Date.now(), ops: [{ op: "delete-cancel" }] }, ed.dev.secretKey);
  await assert.rejects(applyChange(st, { change: ch }, null, { headers: false, isEditor: async () => true }), /only an owner, or an editor/);
  // ...and acting for an organization needs the editor role at that time.
  const st2 = { ...st0, owners: { ...st0.owners, [org.tipId]: { added_by: ana.tipId, kind: "org", at: 1 } } };
  const ch2 = CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: "obj12345", seq: 1, prev: st2.head, by: wes.tipId, as: org.tipId, at: Date.now(), ops: [{ op: "delete-request" }] }, wes.dev.secretKey);
  await assert.rejects(applyChange(st2, { change: ch2 }, null, { headers: false, isEditor: membership.isEditor }), /only an owner, or an editor/);
  // A place on its own: a non-editor's change, even put in order with the real audit key, is refused.
  const f = await orgOwnedFile();
  const cur = await status(ana, f.up.object_id);
  const bad = CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: f.up.object_id, seq: cur.seq + 1, prev: cur.head, by: wes.tipId, as: org.tipId, at: Date.now(), ops: [{ op: "delete-request" }] }, wes.dev.secretKey);
  const svc = createClient({ tipId: "service", deviceSk: auditSig.secretKey, cert: null, service: true });
  await assert.rejects(svc.call(f.places[0], "POST", `/v1/vault/objects/${f.up.object_id}/changes`, { entries: [{ change: bad, cert: wes.cert, seq: await sequence(bad, auditSig.secretKey, Date.now()) }] }), /only an owner, or an editor/);
  // The audit service on its own: the same change sent straight to it is refused as unknown.
  await assert.rejects(wes.client.call(C, "POST", `/v1/coord/objects/${f.up.object_id}/changes`, { change: bad }), /Unknown file/);
});
