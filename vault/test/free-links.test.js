// The month's link downloads of an account on free storage (SPEC section 20).
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person } from "./helpers.js";
import { vpSigner } from "./vp-billing-stub.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit } from "../lib/client.js";
import { kem, sig } from "../lib/pq.js";
import { randomBytes, unb64, equal } from "../lib/util.js";
import { openLink, linkInfo } from "../lib/links.js";

const DAY = 86400e3, LIMIT = 1_000_000, SIZE = 300_000;
const book = identityBook(), vp = vpSigner(), auditSig = sig.keygen(), auditKem = kem.keygen();
let offset = 0; const now = () => Date.now() + offset;
const net = await startPlaces(2, book, { cfg: () => ({ auditPub: auditSig.publicKey, now }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, region: ["us-e", "us-w"][i], domain: ["a", "b"][i], org: "lab", account: "acct-" + i }));
const placeUrls = Object.fromEntries(net.places.map((p) => [p.id, p.url]));
const dirs = [], made = [];
async function service(o = {}) {
  const dataDir = o.dataDir ?? await mkdtemp(join(tmpdir(), "tip-vault-free-links-")); dirs.push(dataDir);
  const c = await createCoordinator({ dataDir, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, now, ipPerMinute: 1e5, linkPerMinute: 1e5, linkIdPerMinute: 1e5, linkMakePerMinute: 1e5, billingPub: vp.pub, freeLinkBytes: LIMIT, ...o });
  made.push(c); return { c, dataDir, C: { url: `http://127.0.0.1:${c.port}`, aud: "audit" } };
}
const S = await service();
test.after(async () => { for (const c of made) await c.close().catch(() => {}); await net.stop(); for (const d of dirs) await rm(d, { recursive: true, force: true }); });
let n = 0; const someone = () => person(book, "tip://id/US-" + (0xf000000000000000n + BigInt(++n)).toString(16));
const P = () => net.places.map((p) => ({ id: p.id, url: p.url }));
async function stored(p, size = SIZE, s = S) {
  const data = randomBytes(size);
  const up = await p.client.upload({ place: net.places[0], slot: 0, length: size, readData: (a, b) => data.subarray(a, b), recipients: [p.session.owner], meta: { name: "a.pdf", mime: "application/pdf", size } });
  await p.client.call(s.C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, want: 2, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return { id: up.object_id, data };
}
const mk = (p, id, o = {}, s = S) => p.client.createLink({ coord: s.C, places: P(), id, identity: [p.session.owner, p.session.shareIdentity], ...o });
const open = (l, o = {}, s = S) => openLink({ coordUrl: s.C.url, id: l.link_id, secret: unb64(l.secret), placeUrls, ...o });
const info = (l, s = S) => linkInfo({ coordUrl: s.C.url, id: l.link_id });
const mine = async (p, s = S) => (await p.client.call(s.C, "GET", "/v1/coord/allowance")).link_downloads;
const ofMonth = (l) => (e) => { assert.equal(e.status, 429); assert.match(e.message, /downloads for this month/); return true; };
const nextFirst = (t) => { const d = new Date(t); return Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1); };
const seq = new Map();
const standing = async (p, state, extra = {}) => { const k = (seq.get(p.tipId) ?? 0) + 1; seq.set(p.tipId, k); const r = await fetch(S.C.url + "/v1/coord/standing", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(vp.standing({ tip_id: p.tipId, state, since: now(), seq: k, ...extra })) }); assert.equal(r.status, 200, await r.text()); };

test("openings count the file's size, all links together, and new links do not add room", async () => {
  const ana = await someone(), f = await stored(ana);
  const l = await mk(ana, f.id);
  for (let i = 1; i <= 3; i++) { assert.ok(equal((await open(l)).data, f.data)); assert.equal((await mine(ana)).used_bytes, i * SIZE); }
  await assert.rejects(() => open(l), ofMonth());
  const l2 = await mk(ana, f.id);
  await assert.rejects(() => open(l2), ofMonth());
  const i = await info(l2);
  assert.equal(i.state, "paused"); assert.equal(i.resumes_at, nextFirst(now()));
  const m = await mine(ana);
  assert.deepEqual([m.limit_bytes, m.used_bytes, m.resets_at], [LIMIT, 3 * SIZE, nextFirst(now())]);
  // A refusal is not a download of the link, and a smaller file that fits still opens, to the byte.
  assert.equal((await ana.client.links({ coord: S.C, id: f.id })).find((x) => x.link_id === l.link_id).downloads, 3);
  const small = await stored(ana, LIMIT - 3 * SIZE), ls = await mk(ana, small.id);
  assert.ok(equal((await open(ls)).data, small.data));
  assert.equal((await mine(ana)).used_bytes, LIMIT);
  await assert.rejects(() => open(ls), ofMonth());
  // Someone else's links are not touched.
  const ben = await someone(), g = await stored(ben); await open(await mk(ben, g.id));
});

test("the owner's own downloads and the people it is shared with never count", async () => {
  const ana = await someone(), ben = await someone(), f = await stored(ana, 400_000);
  const l = await mk(ana, f.id); await open(l); await open(l);
  await assert.rejects(() => open(l), ofMonth());
  await ana.client.share({ coord: S.C, places: P(), id: f.id, identity: [ana.session.owner, ana.session.shareIdentity], recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });
  for (let i = 0; i < 3; i++) assert.ok(equal((await ana.client.download({ place: net.places[0], id: f.id, identity: ana.session.owner })).data, f.data));
  assert.ok(equal((await ben.client.download({ place: net.places[0], id: f.id, identity: ben.session.shareIdentity })).data, f.data));
  assert.equal((await mine(ana)).used_bytes, 800_000);
});

test("many openings at the same moment, over many links, cannot go over the limit together", async () => {
  const ana = await someone(), f = await stored(ana), links = [];
  for (let i = 0; i < 12; i++) links.push(await mk(ana, f.id));
  const got = await Promise.all(links.map((l) => fetch(`${S.C.url}/v1/link/${l.link_id}/open`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" }).then((r) => r.status)));
  assert.equal(got.filter((s) => s === 200).length, 3); assert.equal(got.filter((s) => s === 429).length, 9);
  assert.equal((await mine(ana)).used_bytes, 3 * SIZE);
  const told = (await S.c.notices(ana.tipId)).filter((x) => x.kind === "links_paused");
  assert.equal(told.length, 1); assert.equal(told[0].until, nextFirst(now())); assert.equal(told[0].object_id, f.id);
});

test("a wrong password counts nothing, and still says the password is wrong while paused", async () => {
  const ana = await someone(), f = await stored(ana), l = await mk(ana, f.id, { password: "correct horse 2027" });
  await assert.rejects(() => open(l, { password: "nope" }), /not right/);
  assert.equal((await mine(ana)).used_bytes, 0);
  for (let i = 0; i < 3; i++) await open(l, { password: "correct horse 2027" });
  await assert.rejects(() => open(l, { password: "nope" }), /not right/);
  await assert.rejects(() => open(l, { password: "correct horse 2027" }), ofMonth());
});

test("a counted opening may finish after the limit is reached", async () => {
  const ana = await someone(), f = await stored(ana), l = await mk(ana, f.id);
  const post = (path, b) => fetch(`${S.C.url}/v1/link/${l.link_id}/${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(b) });
  const first = await (await post("open", {})).json();
  await open(l); await open(l); assert.equal((await post("open", {})).status, 429);
  const again = await post("renew", { session: first.session });
  assert.equal(again.status, 200); assert.ok((await again.json()).passes.length);
  assert.equal((await mine(ana)).used_bytes, 3 * SIZE);
});

test("paid storage and a gift lift the limit at once; free storage brings it back; a hold stops links as before", async () => {
  const ana = await someone(), f = await stored(ana), l = await mk(ana, f.id);
  for (let i = 0; i < 3; i++) await open(l);
  await assert.rejects(() => open(l), ofMonth());
  await standing(ana, "active", { cap_bytes: 10 ** 9 });
  for (let i = 0; i < 4; i++) await open(l);
  assert.equal((await info(l)).state, "open"); assert.equal(await mine(ana), undefined);
  await standing(ana, "included", { cap_bytes: 5 * 10 ** 7 }); await open(l);
  await standing(ana, "hold_unpaid", { hold_ends: now() + 90 * DAY });
  await assert.rejects(() => open(l), (e) => e.status === 403 && /paused for now/.test(e.message));
  // Nothing was counted while paid.
  const ben = await someone(), g = await stored(ben); await standing(ben, "active", { cap_bytes: 10 ** 9 });
  const lb = await mk(ben, g.id); for (let i = 0; i < 5; i++) await open(lb);
  assert.equal(S.c.repo.docs.get("link-bytes", ben.tipId, null), null);
});

test("the count starts again on the first of the month and survives a restart", async () => {
  const s = await service(), ana = await someone(), f = await stored(ana, SIZE, s), l = await mk(ana, f.id, {}, s);
  for (let i = 0; i < 3; i++) await open(l, {}, s);
  await s.c.close();
  const s2 = await service({ dataDir: s.dataDir });
  assert.equal((await mine(ana, s2)).used_bytes, 3 * SIZE);
  await assert.rejects(() => open(l, {}, s2), ofMonth());
  // Only the audit service's month is read here: the kept count belongs to an earlier month.
  const d = s2.c.repo.docs.get("link-bytes", ana.tipId); s2.c.repo.docs.put("link-bytes", ana.tipId, { ...d, month: "2020-01" });
  assert.equal((await mine(ana, s2)).used_bytes, 0);
  assert.equal((await info(l, s2)).state, "open"); await open(l, {}, s2);
  assert.deepEqual(s2.c.repo.docs.get("link-bytes", ana.tipId), { month: new Date(now()).toISOString().slice(0, 7), bytes: SIZE, told: false });
});

test("nothing counts or pauses before the start date, or with the limit off", async () => {
  const from = Date.now() + 40 * DAY, s = await service({ freeLinkFrom: from }), ana = await someone(), f = await stored(ana, SIZE, s), l = await mk(ana, f.id, {}, s);
  for (let i = 0; i < 5; i++) await open(l, {}, s);
  const m = await mine(ana, s); assert.deepEqual([m.used_bytes, m.from, m.resets_at], [0, from, nextFirst(from)]);
  const off = await service({ freeLinkBytes: undefined }), ben = await someone(), g = await stored(ben, SIZE, off), lb = await mk(ben, g.id, {}, off);
  for (let i = 0; i < 5; i++) await open(lb, {}, off);
  assert.equal(await mine(ben, off), undefined); assert.equal((await info(lb, off)).state, "open");
});

test("deleting a vault removes its count", async () => {
  const ana = await someone(), f = await stored(ana); await open(await mk(ana, f.id));
  assert.ok(S.c.repo.docs.get("link-bytes", ana.tipId, null));
  S.c.repo.eraseAccount(ana.tipId, [f.id], now());
  assert.equal(S.c.repo.docs.get("link-bytes", ana.tipId, null), null);
});
