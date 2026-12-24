// Storage on an organization's own node: who may store there is what VP signed into the account's
// standing, checked by the audit service and again by the place. And a budget that starts small.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { identityBook, startPlaces, person } from "./helpers.js";
import { vpSigner } from "./vp-billing-stub.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { createGateway } from "../server/gateway.js";
import { wrapSealKeysForAudit } from "../lib/client.js";
import { kem, sig } from "../lib/pq.js";
import { tombstone as TOMB } from "../lib/signed.js";
import { randomBytes } from "../lib/util.js";

const book = identityBook(), auditSig = sig.keygen(), auditKem = kem.keygen(), vp = vpSigner();
const firm = await person(book, "tip://id/US-a700000000000001");    // the organization with the node
const member = await person(book, "tip://id/US-a700000000000002");    // its team, or a guest: VP says so
const other = await person(book, "tip://id/US-a700000000000003");   // stores elsewhere
const rival = await person(book, "tip://id/US-a700000000000004");   // another organization with a node
const ADMIN = "admin-token";
const LAYOUT = [{ region: "us-e", domain: "lab-a" }, { region: "us-w", domain: "lab-b" }, { region: "us-e", domain: "firm-a", node_org: firm.tipId }, { region: "us-w", domain: "firm-b", node_org: firm.tipId }];
const net = await startPlaces(4, book, { cfg: (i) => ({ auditPub: auditSig.publicKey, region: LAYOUT[i].region, domain: LAYOUT[i].domain, requireTicket: true, requireAllowance: true, adminTokenSha256: createHash("sha256").update(ADMIN).digest("hex"), ...(LAYOUT[i].node_org ? { nodeOrg: LAYOUT[i].node_org } : {}) }) });
const dir = await mkdtemp(join(tmpdir(), "tip-vault-node-org-"));
const coord = await createCoordinator({ allowEditors: true, dataDir: dir, copies: 2, copiesCap: 2, places: net.places.map((p, i) => ({ id: p.id, url: p.url, org: "x", account: LAYOUT[i].domain, ...LAYOUT[i] })), sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, billingPub: vp.pub, quiet: true });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
test.after(async () => { await coord.close(); await net.stop(); await rm(dir, { recursive: true, force: true }); });

let seq = 0;
const now = Date.now();
const standing = async (p, node_org, extra = {}) => {
  const r = await fetch(C.url + "/v1/coord/standing", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(vp.standing({ tip_id: p.tipId, state: "included", since: now, hold_ends: null, cap_bytes: 50_000_000, seq: ++seq, ...(node_org ? { node_org } : {}), ...extra })) });
  return { status: r.status, body: await r.json() };
};
const ticket = async (p, id, placeId) => { const r = await p.client.call(C, "POST", "/v1/coord/ticket", { object_id: id, place_id: placeId }); return r.ticket ?? r; };
const allowance = async (p) => { const r = await p.client.call(C, "GET", "/v1/coord/allowance"); return r.allowance ?? r; };
async function store(p, i, { data = randomBytes(60_000), want = 2 } = {}) {
  const P = net.places[i];
  const up = await p.client.upload({ place: P, slot: 0, length: data.length, readData: (a, b) => data.subarray(a, b), recipients: [p.session.owner], allowance: await allowance(p), getTicket: (id) => ticket(p, id, P.id) });
  const r = await p.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: P.id, slot: 0 }, want, residency: null, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return { up, r, at: r.copies.map((c) => c.place_id).sort() };
}
const approved = async (p, i) => (await p.client.call(net.places[i], "GET", "/v1/vault/access")).approved;

test("nobody stores on an organization's node until VP signs them onto its storage", async () => {
  assert.equal(await approved(firm, 2), false);
  await standing(firm, firm.tipId); await standing(member, firm.tipId); await standing(other, null); await standing(rival, rival.tipId);
  assert.equal(await approved(firm, 2), true); assert.equal(await approved(member, 2), true);
  assert.equal(await approved(other, 2), false); assert.equal(await approved(rival, 2), false, "another organization's node is not this one");
  await member.client.putAccount(net.places[2], member.record);
  await assert.rejects(other.client.putAccount(net.places[2], other.record), /for one organization/);
});

test("both copies stay on the organization's node, and other people's files never go there", async () => {
  assert.deepEqual((await store(member, 2)).at, ["place-2", "place-3"]);
  assert.deepEqual((await store(other, 0)).at, ["place-0", "place-1"], "a stranger's second copy skips the node");
  // Starting elsewhere, the second copy still goes to the node, in the other region.
  assert.deepEqual((await store(member, 0)).at, ["place-0", "place-3"]);
});

test("a file added to a shared folder follows the folder's owner, not the person adding it", async () => {
  const F = async (o, m) => {
    const key = o.session.owner.key, f = await o.client.createFolder({ coord: C, ownerKey: key, name: "Case" }), get = () => o.client.call(C, "GET", `/v2/coord/resources/folder/${f.id}`);
    await o.client.shareFolder({ coord: C, ownerKey: key, folder: await get() });
    await o.client.inviteMember({ coord: C, ownerKey: key, root: await get(), tipId: m.tipId, kemPub: m.session.shareIdentity.pub, role: "editor" });
    await m.client.acceptFolder({ coord: C, id: f.id });
    return f.id;
  };
  const where = (p, id) => p.client.call(C, "GET", `/v1/coord/folder-places?folder_id=${encodeURIComponent(id)}`).then((r) => r.node_places);
  const firms = await F(member, other), strangers = await F(other, member);
  assert.deepEqual(await where(other, firms), ["place-2", "place-3"], "into a folder on the node: the node, though this person stores elsewhere");
  assert.deepEqual(await where(member, strangers), [], "into someone else's folder: never this person's own node");
  await assert.rejects(where(rival, firms), /Unknown folder/);
  const add = (p, folderId, i) => { const d = randomBytes(1000); return p.client.upload({ place: net.places[i], slot: 0, length: d.length, readData: (a, b) => d.subarray(a, b), recipients: [p.session.owner], getTicket: (id) => p.client.uploadTicket({ coord: C, id, placeId: net.places[i].id, folderId, bytes: d.length }) }); };
  assert.ok((await add(other, firms, 2)).object_id);
  await assert.rejects(add(member, strangers, 2), /for one organization/);
  assert.ok((await add(member, strangers, 0)).object_id);
});

test("a stranger is refused by the audit service, and by the place when the audit service is skipped", async () => {
  await assert.rejects(store(other, 2), /for one organization/);
  await assert.rejects(store(rival, 2), /for one organization/);
  const d = randomBytes(1000), P = net.places[2];
  // A ticket for another place, a missing one, and somebody else's allowance do not open the door.
  const al = await allowance(member);
  await assert.rejects(other.client.upload({ place: P, slot: 0, length: d.length, readData: (a, b) => d.subarray(a, b), recipients: [other.session.owner], allowance: al }), /ticket|allowance|for one organization/);
});

test("a changed organization in a signed statement is refused", async () => {
  const al = structuredClone(await allowance(other)); al.body.node_org = firm.tipId;
  const d = randomBytes(1000);
  await assert.rejects(other.client.upload({ place: net.places[2], slot: 0, length: d.length, readData: (a, b) => d.subarray(a, b), recipients: [other.session.owner], allowance: al }), /does not verify|ticket|for one organization/);
  assert.equal(await approved(other, 2), false);
  assert.equal((await standing(other, "not a tip id")).status, 400);
  const stmt = vp.standing({ tip_id: other.tipId, state: "included", since: now, hold_ends: null, cap_bytes: 1, seq: ++seq }); stmt.body.node_org = firm.tipId;
  assert.equal((await fetch(C.url + "/v1/coord/standing", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(stmt) })).status, 401);
});

test("leaving stops new files at once; files already there still open and delete", async () => {
  const data = randomBytes(30_000), f = await store(member, 2, { data });
  await standing(member, null);
  assert.equal(await approved(member, 2), false);
  await assert.rejects(store(member, 2), /for one organization/);
  const got = await member.client.download({ place: net.places[2], id: f.up.object_id, identity: member.session.owner });
  assert.ok(Buffer.from(got.data).equals(Buffer.from(data)));
  const t = TOMB.sign({ t: "tip-vault-tombstone", v: 1, object_id: f.up.object_id, owner: member.tipId, at: Date.now() }, member.dev.secretKey);
  await member.client.call(net.places[2], "DELETE", `/v1/vault/objects/${f.up.object_id}`, { tombstone: t });
});

test("the place can never be opened to everyone, and a restart keeps who may store", async () => {
  const P = net.places[2];
  const r = await fetch(P.url + "/v1/vault/admin/access", { method: "POST", headers: { "content-type": "application/json", "x-tip-vault-admin": ADMIN }, body: JSON.stringify({ mode: "open" }) });
  assert.equal(r.status, 409);
  const again = await createGateway({ dataDir: P.dir, placeId: P.id, identity: book.resolver, auditPub: auditSig.publicKey, nodeOrg: firm.tipId, quiet: true, sweepMs: 3600e3 });
  try {
    const P2 = { ...P, url: `http://127.0.0.1:${again.port}` };
    assert.equal((await firm.client.call(P2, "GET", "/v1/vault/access")).approved, true);
    assert.equal((await other.client.call(P2, "GET", "/v1/vault/access")).approved, false);
  } finally { await again.close(); }
  await assert.rejects(createGateway({ dataDir: P.dir, placeId: P.id, identity: book.resolver, nodeOrg: firm.tipId, quiet: true }), /VAULT_AUDIT_PUB/);
  await assert.rejects(createGateway({ dataDir: P.dir, placeId: P.id, identity: book.resolver, auditPub: auditSig.publicKey, nodeOrg: "x", quiet: true }), /organization's TIP-ID/);
});

test("a budget starts small, doubles before it is full, survives a restart and stops at its limit", async () => {
  const b2 = identityBook(), n2 = await startPlaces(1, b2, { cfg: () => ({ placeBudgetStartBytes: 1_000_000, placeBudgetBytes: 7_000_000 }) });
  try {
    const P = n2.places[0], ana = await person(b2, "tip://id/US-a700000000000009");
    const put = (n) => { const d = randomBytes(n); return ana.client.upload({ place: P, slot: 0, length: n, readData: (a, b) => d.subarray(a, b), recipients: [ana.session.owner] }); };
    const st = async () => (await (await fetch(P.url + "/v1/vault/health")).json()).storage;
    assert.deepEqual([(await st()).budget_now_bytes, (await st()).budget_bytes], [1_000_000, 7_000_000]);
    await put(200_000); assert.equal((await st()).budget_now_bytes, 1_000_000, "little used: no step");
    await put(2_500_000); assert.equal((await st()).budget_now_bytes, 4_000_000, "one big file takes two steps and is never refused");
    await put(2_000_000); assert.equal((await st()).budget_now_bytes, 7_000_000, "the last step stops at the limit");
    await assert.rejects(put(4_000_000), /This place is full/);
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(JSON.parse(await readFile(join(P.dir, "storage-budget.json"), "utf8")).budget_bytes, 7_000_000);
    const again = await createGateway({ dataDir: P.dir, placeId: P.id, identity: b2.resolver, quiet: true, sweepMs: 3600e3, placeBudgetStartBytes: 1_000_000, placeBudgetBytes: 7_000_000 });
    try { assert.equal((await (await fetch(`http://127.0.0.1:${again.port}/v1/vault/health`)).json()).storage.budget_now_bytes, 7_000_000); } finally { await again.close(); }
    await assert.rejects(createGateway({ dataDir: P.dir, placeId: P.id, identity: b2.resolver, quiet: true, placeBudgetStartBytes: 9e9, placeBudgetBytes: 7_000_000 }), /START_BYTES/);
  } finally { await n2.stop(); }
});

test("a node added after its people were signed on hears about them when the audit service starts", async () => {
  const b3 = identityBook(), org = await person(b3, "tip://id/US-a700000000000021"), ana = await person(b3, "tip://id/US-a700000000000022");
  const n3 = await startPlaces(2, b3, { cfg: (i) => ({ auditPub: auditSig.publicKey, ...(i === 1 ? { nodeOrg: org.tipId } : {}) }) });
  const d3 = await mkdtemp(join(tmpdir(), "tip-vault-node-late-"));
  const start = (places) => createCoordinator({ dataDir: d3, copies: 1, copiesCap: 1, places, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: b3.resolver, billingPub: vp.pub, quiet: true });
  const at = (i, extra = {}) => ({ id: n3.places[i].id, url: n3.places[i].url, region: "us-e", domain: "d" + i, org: "x", account: "a" + i, ...extra });
  let c = await start([at(0)]);
  try {
    const r = await fetch(`http://127.0.0.1:${c.port}/v1/coord/standing`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(vp.standing({ tip_id: ana.tipId, state: "included", since: now, cap_bytes: 1e6, seq: 1, node_org: org.tipId })) });
    assert.equal(r.status, 200); await c.close();
    const access = async () => (await ana.client.call(n3.places[1], "GET", "/v1/vault/access")).approved;
    assert.equal(await access(), false);
    c = await start([at(0), at(1, { node_org: org.tipId })]);
    for (let i = 0; i < 50 && !(await access()); i++) await new Promise((ok) => setTimeout(ok, 100));
    assert.equal(await access(), true);
    await assert.rejects(start([at(0), at(1, { node_org: "x" })]), /node_org/);
  } finally { await c.close(); await n3.stop(); await rm(d3, { recursive: true, force: true }); }
});

test("taking someone off reaches a node that was away, even across a restart; a node hears only of its own people; statements end and are renewed", async () => {
  const b4 = identityBook(), org = await person(b4, "tip://id/US-a700000000000031"), ana = await person(b4, "tip://id/US-a700000000000032"), rival2 = await person(b4, "tip://id/US-a700000000000033");
  const n4 = await startPlaces(2, b4, { cfg: (i) => ({ auditPub: auditSig.publicKey, ...(i === 1 ? { nodeOrg: org.tipId } : {}) }) });
  const d4 = await mkdtemp(join(tmpdir(), "tip-vault-node-away-"));
  const start = (away = false, extra = {}) => createCoordinator({ ...extra, dataDir: d4, copies: 1, copiesCap: 1, lagRetryMs: extra.lagRetryMs ?? 3600e3, places: n4.places.map((p, i) => ({ id: p.id, url: i && away ? "http://127.0.0.1:9" : p.url, region: "us-e", domain: "d" + i, org: "x", account: "a" + i, ...(i ? { node_org: org.tipId } : {}) })), sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: b4.resolver, billingPub: vp.pub, quiet: true });
  let c = await start(), n = 0;
  const again = async (away, extra) => { const old = c; c = null; await old.close(); c = await start(away, extra); };
  const stand = async (p, node_org) => assert.equal((await fetch(`http://127.0.0.1:${c.port}/v1/coord/standing`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(vp.standing({ tip_id: p.tipId, state: "included", since: now, cap_bytes: 1e6, seq: ++n, node_org })) })).status, 200);
  const known = async (i) => { try { return JSON.parse(await readFile(join(n4.places[i].dir, "allowances.json"), "utf8")); } catch { return {}; } };
  const until = async (want) => { for (let i = 0; i < 50; i++) { if (Boolean((await known(1))[ana.tipId]?.body.node_org) === want) return; await new Promise((ok) => setTimeout(ok, 100)); } assert.fail("the node was not told"); };
  try {
    await stand(ana, org.tipId); await stand(rival2, rival2.tipId); await until(true);
    assert.equal((await known(1))[rival2.tipId], undefined, "another organization's people stay unknown here");
    assert.equal((await known(0))[ana.tipId].body.node_org, undefined, "an ordinary place is not told whose node an account uses");
    assert.equal((await known(0))[rival2.tipId].body.node_org, undefined);
    // No ticket, no upload, whatever the switch says.
    const d = randomBytes(1000);
    await assert.rejects(ana.client.upload({ place: n4.places[1], slot: 0, length: d.length, readData: (a, b) => d.subarray(a, b), recipients: [ana.session.owner] }), /ticket/);
    await again(true); await stand(ana, null);
    assert.ok((await known(1))[ana.tipId].body.node_org, "it missed the change");
    await again(); await until(false);
    // A statement nobody renews ends by itself.
    await stand(ana, org.tipId); await until(true);
    const issued = (await known(1))[ana.tipId].body;
    assert.ok(issued.expires_at - issued.issued_at <= 7 * 86400e3);
    await again(false, { lagRetryMs: 100, nodeRenewMs: 50, allowanceTtlMs: 1500 });
    const at = [];
    for (let i = 0; i < 100 && at.length < 4; i++) { const t = (await known(1))[ana.tipId].body.issued_at; if (!at.includes(t)) at.push(t); await new Promise((ok) => setTimeout(ok, 50)); }
    assert.ok(at.length >= 4, "renewed again and again without a restart");
    const old = c; c = null; await old.close();
    const approved4 = async () => (await ana.client.call(n4.places[1], "GET", "/v1/vault/access")).approved;
    assert.equal(await approved4(), true);
    await new Promise((ok) => setTimeout(ok, 1700));
    assert.equal(await approved4(), false, "nobody renews it: it ends by itself");
  } finally { await c?.close(); await n4.stop(); await rm(d4, { recursive: true, force: true }); }
});
