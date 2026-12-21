// Shared folders (SPEC section 19), tried the way an attacker would try them.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit } from "../lib/client.js";
import { kem, sig } from "../lib/pq.js";
import { resourceChange as RCHANGE } from "../lib/signed.js";
import { randomBytes } from "../lib/util.js";
import { applyResource, initialResource, MAX_MEMBERS } from "../lib/resources.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
const net = await startPlaces(2, book, { cfg: () => ({ auditPub: auditSig.publicKey }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, region: ["us-e", "us-w"][i], domain: ["a", "b"][i], org: "lab", account: "acct-" + i }));
const coordDir = await mkdtemp(join(tmpdir(), "tip-vault-shared-"));
const coord = await createCoordinator({ dataDir: coordDir, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, ipPerMinute: 100000, resourcePerMinute: 100000 });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
test.after(async () => { await coord.close(); await net.stop(); await rm(coordDir, { recursive: true, force: true }); });

const ana = await person(book, "tip://id/US-5a00000000000001");
const ben = await person(book, "tip://id/US-5b00000000000002");
const eve = await person(book, "tip://id/US-5e00000000000005");
const owner = (p) => p.session.owner.key;
const P = () => net.places.map((p) => ({ id: p.id, url: p.url }));
const rd = (b) => (x, y) => b.subarray(x, y);
async function stored(p, data = randomBytes(3000)) {
  const up = await p.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [p.session.owner] });
  await p.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, want: 2, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return up.object_id;
}
const refused = async (fn, re) => { await assert.rejects(fn, (e) => { if (re) assert.match(e.message, re); return true; }); };
const get = (p, kind, id) => p.client.call(C, "GET", `/v2/coord/resources/${kind}/${id}`);
const notices = async (p) => (await p.client.call(C, "GET", "/v1/coord/notices")).notices ?? [];
// The creator's side of keeping a shared folder ready: every item's key wrapped under the folder's.
async function wrapAll(root) {
  const r = await get(ana, "folder", root);
  const K = await ana.client.scopeKeyOf({ ownerKey: owner(ana), root: r });
  for (const it of await ana.client.scopeItems({ coord: C, id: root })) if (it.skey?.epoch !== r.scope.epoch) await ana.client.scopeWrap({ coord: C, ownerKey: owner(ana), item: it, root: r, scopeKey: K });
  return get(ana, "folder", root);
}

let team, plan, planObj;
test("share a folder: invited sees what it holds, accepts, then opens every name inside; no name in clear on the server", async () => {
  team = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), name: "Team 2027" });
  const sub = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), parent: team.id, name: "Budgets" });
  planObj = await stored(ana);
  plan = await ana.client.createFileEntry({ coord: C, ownerKey: owner(ana), parent: sub.id, name: "plan.xlsx", objectId: planObj });
  await ana.client.shareFolder({ coord: C, ownerKey: owner(ana), folder: await get(ana, "folder", team.id) });
  let root = await wrapAll(team.id);
  await ana.client.inviteMember({ coord: C, ownerKey: owner(ana), root, tipId: ben.tipId, kemPub: ben.session.shareIdentity.pub });
  // Ben: the invitation, the folder's name, nothing inside yet.
  const [sc] = await ben.client.scopes({ coord: C });
  assert.equal(sc.status, "invited"); assert.equal(sc.owner, ana.tipId);
  const K = await ben.client.memberScopeKey({ shareIdentity: ben.session.shareIdentity, root: sc.item });
  assert.equal(await ben.client.scopedName({ scopeKey: K, item: sc.item }), "Team 2027");
  // Invited: Ben sees what he is asked to accept.
  assert.equal((await ben.client.scopeItems({ coord: C, id: team.id })).length, 3);
  assert.ok((await notices(ben)).some((n) => n.kind === "folder_shared" && n.folder_id === team.id));
  // Accept: everything inside, names opened with the folder's key.
  await ben.client.acceptFolder({ coord: C, id: team.id });
  const items = await ben.client.scopeItems({ coord: C, id: team.id });
  assert.equal(items.length, 3);
  const names = await Promise.all(items.map((it) => ben.client.scopedName({ scopeKey: K, item: it })));
  assert.deepEqual(names.sort(), ["Budgets", "Team 2027", "plan.xlsx"]);
  assert.equal((await ben.client.children({ coord: C, parent: sub.id }))[0].current, planObj);
  const all = JSON.stringify(coord.repo.db.prepare("SELECT json FROM resources").all()) + JSON.stringify(coord.repo.db.prepare("SELECT json FROM resource_events").all());
  for (const n of ["Team 2027", "Budgets", "plan.xlsx"]) assert.ok(!all.includes(n));
  // A member sees who else is in it, never their envelopes, and never the creator's key wraps or history.
  const asBen = await get(ben, "folder", team.id);
  assert.equal(asBen.key, null); assert.equal(asBen.scope.owner_wrap, undefined);
  const hist = await ben.client.call(C, "GET", `/v2/coord/resources/folder/${team.id}?history=1`);
  assert.equal(hist.history, undefined);
});

test("a file shared because it is in the folder is told by the invitation, not one by one", async () => {
  await ana.client.share({ coord: C, places: P(), id: planObj, identity: [ana.session.owner, ana.session.shareIdentity], recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });
  assert.ok(!(await notices(ben)).some((n) => n.kind === "shared_with_you" && n.object_id === planObj));
  const d = await ben.client.download({ place: P()[0], id: planObj, identity: ben.session.shareIdentity });
  assert.ok(d.data.length > 0);
});

test("members change nothing but their own membership; strangers see nothing", async () => {
  const r = await get(ben, "folder", team.id);
  const forge = (by, sk, ops) => RCHANGE.sign({ t: "tip-vault-resource-change", v: 1, kind: "folder", id: team.id, seq: r.seq + 1, prev: r.head, by, at: Date.now(), ops }, sk);
  await refused(() => ben.client.call(C, "POST", `/v2/coord/resources/folder/${team.id}/changes`, { change: forge(ben.tipId, ben.dev.secretKey, [{ op: "member-invite", to: eve.tipId, role: "viewer", wrap: { kem: "a", iv: "b", ct: "c" } }]) }), /only the creator|Unknown item/);
  await refused(() => ben.client.call(C, "POST", `/v2/coord/resources/folder/${team.id}/changes`, { change: forge(ben.tipId, ben.dev.secretKey, [{ op: "member-accept", future: true }, { op: "member-leave" }]) }), /Unknown item|only the creator/);
  // Signed by Ben as Eve: refused.
  await refused(() => ben.client.call(C, "POST", `/v2/coord/resources/folder/${team.id}/changes`, { change: forge(eve.tipId, ben.dev.secretKey, [{ op: "member-leave" }]) }), /signed by the person/);
  await refused(() => eve.client.acceptFolder({ coord: C, id: team.id }), /Unknown item/);
  await refused(() => get(eve, "folder", team.id), /Unknown item/);
  await refused(() => eve.client.scopeItems({ coord: C, id: team.id }), /Unknown folder/);
  await refused(() => eve.client.children({ coord: C, parent: team.id }), /Unknown folder/);
  assert.deepEqual(await eve.client.scopes({ coord: C }), []);
  // The creator cannot accept for anyone, nor rename through a member op.
  await refused(() => ana.client.acceptFolder({ coord: C, id: team.id }), /does not accept/);
});

test("no shared folder inside another; a blocked or closed vault takes no invitation", async () => {
  const inner = (await ana.client.children({ coord: C, parent: team.id })).find((x) => x.kind === "folder");
  await refused(() => ana.client.shareFolder({ coord: C, ownerKey: owner(ana), folder: inner }), /inside a shared folder/);
  const other = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), name: "Other" });
  await ana.client.shareFolder({ coord: C, ownerKey: owner(ana), folder: await get(ana, "folder", other.id) });
  await refused(() => ana.client.moveItem({ coord: C, kind: "folder", id: other.id, parent: team.id }), /cannot go inside another shared folder/);
  const holder = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), name: "Holder" });
  await ana.client.moveItem({ coord: C, kind: "folder", id: other.id, parent: holder.id });
  await refused(() => ana.client.moveItem({ coord: C, kind: "folder", id: holder.id, parent: team.id }), /cannot go inside another shared folder/);
  const holderF = await get(ana, "folder", holder.id);
  await refused(() => ana.client.shareFolder({ coord: C, ownerKey: owner(ana), folder: holderF }), /inside this one is shared/);
  const otherRoot = await get(ana, "folder", other.id);
  await eve.client.setSharing(C, { block: ana.tipId });
  await refused(() => ana.client.inviteMember({ coord: C, ownerKey: owner(ana), root: otherRoot, tipId: eve.tipId, kemPub: eve.session.shareIdentity.pub }), /does not take files from you/);
  await eve.client.setSharing(C, { unblock: ana.tipId, nobody: true });
  await refused(() => ana.client.inviteMember({ coord: C, ownerKey: owner(ana), root: otherRoot, tipId: eve.tipId, kemPub: eve.session.shareIdentity.pub }), /does not take files from you/);
  await eve.client.setSharing(C, { nobody: false });
});

test("a file moved out of the shared folder leaves members' view; leaving and removal end access", async () => {
  await ana.client.moveItem({ coord: C, kind: "file", id: plan.id, parent: null });
  assert.ok(!(await ben.client.scopeItems({ coord: C, id: team.id })).some((x) => x.id === plan.id));
  await refused(() => get(ben, "file", plan.id), /Unknown item/);
  // Ben leaves: Ana hears, Ben's invitation notice goes, Ben sees nothing.
  await ben.client.leaveFolder({ coord: C, id: team.id });
  assert.ok((await notices(ana)).some((n) => n.kind === "folder_left" && n.by === ben.tipId));
  assert.ok(!(await notices(ben)).some((n) => n.kind === "folder_shared" && n.folder_id === team.id));
  await refused(() => ben.client.scopeItems({ coord: C, id: team.id }), /Unknown folder/);
  // Invited again, then removed by the creator.
  const root = await get(ana, "folder", team.id);
  await ana.client.inviteMember({ coord: C, ownerKey: owner(ana), root, tipId: ben.tipId, kemPub: ben.session.shareIdentity.pub });
  await ben.client.acceptFolder({ coord: C, id: team.id });
  assert.equal((await ben.client.scopes({ coord: C })).find((x) => x.root === team.id).status, "accepted");
  await ana.client.removeMember({ coord: C, id: team.id, tipId: ben.tipId });
  assert.ok(!(await ben.client.scopes({ coord: C })).some((x) => x.root === team.id));
  await refused(() => ben.client.acceptFolder({ coord: C, id: team.id }), /Unknown item/);
  // Stop sharing: the folder is private again.
  await ana.client.stopSharing({ coord: C, id: team.id });
  assert.equal(coord.repo.resources.scopeOf("folder", team.id), null);
});

test("at most 256 members, one role, a well-formed envelope", async () => {
  let s = await initialResource("folder", "f".repeat(22), ana.tipId);
  const ch = (ops, seq = s.seq + 1, by = ana.tipId) => ({ body: { t: "tip-vault-resource-change", v: 1, kind: "folder", id: s.id, seq, prev: s.head, by, at: Date.now(), ops } });
  const sealed = { iv: "a".repeat(16), ct: "b".repeat(64) }; const env = { kem: "k".repeat(1500), iv: "i".repeat(16), ct: "c".repeat(64) };
  s = await applyResource(s, ch([{ op: "create", parent: null, name: sealed, key: sealed }]));
  s = await applyResource(s, ch([{ op: "share-open", owner_wrap: sealed }]));
  for (let i = 0; i < MAX_MEMBERS; i++) s.scope.members[`tip://id/US-${i.toString(16).padStart(16, "0")}`] = { role: "viewer", status: "invited" };
  await assert.rejects(applyResource(s, ch([{ op: "member-invite", to: "tip://id/US-ffffffffffffffff", role: "viewer", wrap: env }])), /as many people/);
  s.scope.members = {};
  await assert.rejects(applyResource(s, ch([{ op: "member-invite", to: "tip://id/US-ffffffffffffffff", role: "owner", wrap: env }])), /bad role/);
  await assert.rejects(applyResource(s, ch([{ op: "member-invite", to: "tip://id/US-ffffffffffffffff", role: "viewer", wrap: { ...env, kem: "k".repeat(5000) } }])), /bad key envelope/);
  await assert.rejects(applyResource(s, ch([{ op: "member-invite", to: ana.tipId, role: "viewer", wrap: env }])), /bad person/);
});

test("review fixes: folder shares skip the daily share limits, leave does not block a resend, epochs rise, counters stay with the signer", async () => {
  const f = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), name: "Limits" });
  const objs = []; for (let i = 0; i < 3; i++) { const o = await stored(ana); objs.push(o); await ana.client.createFileEntry({ coord: C, ownerKey: owner(ana), parent: f.id, name: "f" + i, objectId: o }); }
  await ana.client.shareFolder({ coord: C, ownerKey: owner(ana), folder: await get(ana, "folder", f.id) });
  let root = await wrapAll(f.id);
  assert.equal(root.scope.epoch, 1);
  await ana.client.inviteMember({ coord: C, ownerKey: owner(ana), root, tipId: ben.tipId, kemPub: ben.session.shareIdentity.pub });
  const sentBefore = coord.repo.docs.get("shares-sent", ana.tipId, []).length;
  for (const o of objs) await ana.client.share({ coord: C, places: P(), id: o, identity: [ana.session.owner, ana.session.shareIdentity], recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });
  assert.equal(coord.repo.docs.get("shares-sent", ana.tipId, []).length, sentBefore, "folder shares are not counted");
  // Ben's accept is counted for Ben, not Ana.
  const anaDay = coord.repo.docs.get("res-day", ana.tipId, null).n;
  await ben.client.acceptFolder({ coord: C, id: f.id });
  assert.equal(coord.repo.docs.get("res-day", ana.tipId, null).n, anaDay);
  assert.equal(coord.repo.docs.get("res-day", ben.tipId, null).n >= 1, true);
  // Ben leaves one file while still in the folder: it can be sent to him again.
  await ben.client.leave({ coord: C, places: P(), id: objs[0] });
  assert.ok(!(coord.repo.docs.get("prefs", ben.tipId, null)?.left ?? []).includes(objs[0]));
  await ana.client.share({ coord: C, places: P(), id: objs[0], identity: [ana.session.owner, ana.session.shareIdentity], recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });
  // Stop and share again: a higher epoch, and members can open names again once wrapped anew.
  await ana.client.removeMember({ coord: C, id: f.id, tipId: ben.tipId });
  await ana.client.stopSharing({ coord: C, id: f.id });
  await ana.client.shareFolder({ coord: C, ownerKey: owner(ana), folder: await get(ana, "folder", f.id) });
  root = await get(ana, "folder", f.id); assert.equal(root.scope.epoch, 2);
  root = await wrapAll(f.id);
  for (const it of await ana.client.scopeItems({ coord: C, id: f.id })) assert.equal(it.skey.epoch, 2);
  // Sharing and moving in one change is refused.
  const r = await get(ana, "folder", f.id);
  const holder = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), name: "H" });
  const x = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), parent: holder.id, name: "X" });
  const xr = await get(ana, "folder", x.id);
  const change = RCHANGE.sign({ t: "tip-vault-resource-change", v: 1, kind: "folder", id: x.id, seq: xr.seq + 1, prev: xr.head, by: ana.tipId, at: Date.now(), ops: [{ op: "move", parent: f.id }, { op: "share-open", owner_wrap: { iv: "a".repeat(16), ct: "b".repeat(64) } }] }, ana.dev.secretKey);
  await refused(() => ana.client.call(C, "POST", `/v2/coord/resources/folder/${x.id}/changes`, { change }), /change of its own/);
  assert.ok(r);
});

test("at most 20 folder invitations a day for one person; a folder moved in shows up in a members' change list", async () => {
  const dave = await person(book, "tip://id/US-5d00000000000004");
  for (let i = 0; i < 20; i++) {
    const f = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), name: "inv" + i });
    await ana.client.shareFolder({ coord: C, ownerKey: owner(ana), folder: await get(ana, "folder", f.id) });
    await ana.client.inviteMember({ coord: C, ownerKey: owner(ana), root: await get(ana, "folder", f.id), tipId: dave.tipId, kemPub: dave.session.shareIdentity.pub });
  }
  const f = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), name: "inv20" });
  await ana.client.shareFolder({ coord: C, ownerKey: owner(ana), folder: await get(ana, "folder", f.id) });
  const f20 = await get(ana, "folder", f.id);
  await refused(() => ana.client.inviteMember({ coord: C, ownerKey: owner(ana), root: f20, tipId: dave.tipId, kemPub: dave.session.shareIdentity.pub }), /too many folders today/);
  // Paged changes: a folder moved into the shared folder appears after the last number seen.
  const seen = (await ana.client.call(C, "GET", `/v2/coord/scopes/${f.id}/items?after=0`)).next;
  const outside = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), name: "outside" });
  const inner = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), parent: outside.id, name: "inner" });
  await ana.client.moveItem({ coord: C, kind: "folder", id: outside.id, parent: f.id });
  const later = (await ana.client.call(C, "GET", `/v2/coord/scopes/${f.id}/items?after=${seen}`)).items.map((x) => x.item.id);
  assert.ok(later.includes(outside.id) && later.includes(inner.id));
});
