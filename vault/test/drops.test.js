// Request links (SPEC section 22), tried the way an attacker would.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { kem, sig } from "../lib/pq.js";
import { dropPass as DROPPASS } from "../lib/signed.js";
import { randomBytes, b64, te, equal } from "../lib/util.js";
import { dropInfo, sendDrop } from "../lib/drops.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
const net = await startPlaces(2, book, { cfg: () => ({ auditPub: auditSig.publicKey }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, region: ["us-e", "us-w"][i], domain: ["a", "b"][i], org: "lab", account: "acct-" + i }));
const placeUrls = Object.fromEntries(net.places.map((p) => [p.id, p.url]));
const coordDir = await mkdtemp(join(tmpdir(), "tip-vault-drops-"));
const coord = await createCoordinator({ dataDir: coordDir, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, ipPerMinute: 100000, dropPerMinute: 100000, dropIdPerMinute: 100000 });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
const coordUrl = C.url;
test.after(async () => { await coord.close(); await net.stop(); await rm(coordDir, { recursive: true, force: true }); });

const ana = await person(book, "tip://id/US-2a00000000000001");
const ben = await person(book, "tip://id/US-2b00000000000002");
const refused = async (fn, re) => { await assert.rejects(fn, (e) => { if (re) assert.match(e.message, re); return true; }); };
const mkReq = (o = {}) => ana.client.createDropRequest({ coord: C, sharePub: ana.session.shareIdentity.pub, title: "Send me your tax papers", ...o });
const send = async (req, data, name = "w2.pdf") => sendDrop({ coordUrl, id: req.request_id, info: await dropInfo({ coordUrl, id: req.request_id }), placeUrls, length: data.length, readData: (a, z) => data.subarray(a, z), meta: { name, mime: "application/pdf", size: data.length, from: "Sam (says so)" } });
const placeOf = (pid) => net.places.find((p) => p.id === pid);

let req1;
test("someone without a TIP-ID uploads; it waits for the owner, who alone opens it, and accepts", async () => {
  req1 = await mkReq({ budgetBytes: 4 * 2 ** 20, maxFiles: 3 });
  const info = await dropInfo({ coordUrl, id: req1.request_id });
  assert.equal(info.state, "open"); assert.equal(info.owner, ana.tipId); assert.equal(info.title, "Send me your tax papers");
  const data = randomBytes(1_300_000);
  const { object_id } = await send(req1, data);
  const [w] = await ana.client.waitingDrops({ coord: C });
  assert.equal(w.object_id, object_id); assert.equal(w.title, "Send me your tax papers");
  assert.ok((await ana.client.call(C, "GET", "/v1/coord/notices")).notices.some((n) => n.kind === "upload_waiting" && n.object_id === object_id));
  // Only the owner reads it at its place, and only through the quarantine route.
  const place = placeOf(w.place_id);
  const r = await ana.client.openDrop({ place, id: object_id, shareIdentity: ana.session.shareIdentity });
  assert.ok(equal(r.data, data)); assert.equal(r.record.name, "w2.pdf"); assert.equal(r.record.from, "Sam (says so)");
  await refused(() => ben.client.openDrop({ place, id: object_id, shareIdentity: ben.session.shareIdentity }), /No such upload/);
  await refused(() => ana.client.call(place, "GET", `/v1/vault/objects/${object_id}`), /No such file/);
  assert.equal((await fetch(`${place.url}/v1/vault/drops/${object_id}`)).status, 401);
  await ana.client.settleDrop({ coord: C, objectId: object_id, op: "accepted" });
  assert.deepEqual(await ana.client.waitingDrops({ coord: C }), []);
  await refused(() => ana.client.call(place, "GET", `/v1/vault/drops/${object_id}`), /No such upload/);
});

test("the budget, the largest file and the number of files hold", async () => {
  const r = await mkReq({ budgetBytes: 2 ** 20, maxFileBytes: 700_000, maxFiles: 2 });
  await refused(() => send(r, randomBytes(800_000)), /larger than the request allows/);
  await send(r, randomBytes(600_000));
  await refused(() => send(r, randomBytes(600_000)), /does not fit/);
  await send(r, randomBytes(100_000));
  await refused(() => send(r, randomBytes(1000)), /as many files/);
  const listed = (await ana.client.dropRequests({ coord: C })).find((x) => x.request_id === r.request_id);
  assert.equal(listed.files, 2);
});

test("passes are for one file at one place; nothing else goes in or out with them", async () => {
  const r = await mkReq();
  const st = await (await fetch(`${coordUrl}/v1/drop/${r.request_id}/start`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ object_id: "A".repeat(24), stored_len: 5000, n: 1 }) })).json();
  const hdr = (p) => ({ "content-type": "application/json", "x-tip-vault-drop-pass": b64(te.encode(JSON.stringify(p))) });
  const other = net.places.find((p) => p.id !== st.place_id);
  assert.equal((await fetch(`${other.url}/v1/vault/drops`, { method: "POST", headers: hdr(st.pass), body: "{}" })).status, 403, "another place");
  const forged = DROPPASS.sign({ ...st.pass.body, max_len: 10 ** 9 }, sig.keygen().secretKey);
  assert.equal((await fetch(`${placeOf(st.place_id).url}/v1/vault/drops`, { method: "POST", headers: hdr(forged), body: "{}" })).status, 403, "forged");
  // A header that does not give the passed id is refused.
  assert.equal((await fetch(`${placeOf(st.place_id).url}/v1/vault/drops`, { method: "POST", headers: hdr(st.pass), body: JSON.stringify({ object_id: "B".repeat(24), header: {}, record: {}, n: 1, stored_len: 5000 }) })).status, 403);
});

test("signed by the owner only; revoked or switched off links take nothing", async () => {
  const r = await mkReq();
  await refused(() => ben.client.revokeDropRequest({ coord: C, requestId: r.request_id }), /Unknown request link/);
  await ana.client.revokeDropRequest({ coord: C, requestId: r.request_id });
  await refused(() => send(r, randomBytes(1000)), /took this link back/);
  await refused(() => ana.client.createDropRequest({ coord: C, sharePub: ana.session.shareIdentity.pub, days: 45 }).then((x) => { if (x.expires_at - x.created_at > 30 * 86400e3) throw new Error("too long"); return Promise.reject(new Error("capped")); }), /capped/);
  const dir2 = await mkdtemp(join(tmpdir(), "tip-vault-drops-off-"));
  const c2 = await createCoordinator({ dataDir: dir2, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, allowLinks: false });
  try {
    await refused(() => ana.client.createDropRequest({ coord: { url: `http://127.0.0.1:${c2.port}`, aud: "audit" }, sharePub: ana.session.shareIdentity.pub }), /switched off/);
  } finally { await c2.close(); await rm(dir2, { recursive: true, force: true }); }
});

test("declining deletes the waiting upload at its place", async () => {
  const r = await mkReq();
  const { object_id } = await send(r, randomBytes(50_000));
  const [w] = (await ana.client.waitingDrops({ coord: C })).filter((x) => x.object_id === object_id);
  await ana.client.settleDrop({ coord: C, objectId: object_id, op: "declined" });
  await refused(() => ana.client.call(placeOf(w.place_id), "GET", `/v1/vault/drops/${object_id}`), /No such upload/);
  await refused(() => ben.client.settleDrop({ coord: C, objectId: object_id, op: "accepted" }), /No such upload/);
});

test("review fixes: a used pass sends nothing again; strangers never block the owner's own uploads; one file is at most 2 GB", async () => {
  await refused(() => mkReq({ budgetBytes: 5 * 2 ** 30, maxFileBytes: 3 * 2 ** 30 }), /at most 2 GB/);
  const r = await mkReq({ maxFiles: 10 });
  // Three uploads started and left open: the owner can still upload her own files.
  for (let i = 0; i < 3; i++) {
    const st = await (await fetch(`${coordUrl}/v1/drop/${r.request_id}/start`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ object_id: "Q" + String(i).repeat(23), stored_len: 5000, n: 1 }) })).json();
    assert.ok(st.pass);
  }
  const data = randomBytes(20_000);
  await ana.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: (a, z) => data.subarray(a, z), recipients: [ana.session.owner] });
  // Declined, then the same pass tries again: refused.
  const info = await dropInfo({ coordUrl, id: r.request_id });
  const d2 = randomBytes(30_000);
  const F = await import("../lib/format.js");
  const { header, ctx, plan } = await F.createFile(d2.length, [await F.kemRecipient((await import("../lib/util.js")).unb64(info.owner_kem))], { owner: info.owner });
  const oid = await F.objectId(header); const record = await F.sealRecord(ctx, { name: "x" }); F.wipeContext(ctx);
  const st = await (await fetch(`${coordUrl}/v1/drop/${r.request_id}/start`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ object_id: oid, stored_len: plan.storedLen, n: plan.n }) })).json();
  const url = placeOf(st.place_id).url, h = { "content-type": "application/json", "x-tip-vault-drop-pass": b64(te.encode(JSON.stringify(st.pass))) };
  const body = JSON.stringify({ object_id: oid, header, record, n: plan.n, stored_len: plan.storedLen });
  assert.equal((await fetch(`${url}/v1/vault/drops`, { method: "POST", headers: h, body })).status, 200);
  await ana.client.settleDrop({ coord: C, objectId: oid, op: "declined" });
  assert.equal((await fetch(`${url}/v1/vault/drops`, { method: "POST", headers: h, body })).status, 409);
});

test("review fixes: a lapsed reservation counts until its place says; finished ones wait for the owner, unfinished ones are freed", async () => {
  const r = await mkReq({ budgetBytes: 2 ** 20, maxFiles: 2 });
  const done = await send(r, randomBytes(400_000));
  // Pretend the sender never said they finished: the row is back to reserved and its 3 hours passed.
  const row = JSON.parse(coord.repo.db.prepare("SELECT json FROM drop_uploads WHERE object_id = ?").get(done.object_id).json);
  coord.repo.drops.putUpload({ ...row, state: "reserved", reserved_until: Date.now() - 1 });
  // A reservation with nothing at its place, also lapsed.
  await (await fetch(`${coordUrl}/v1/drop/${r.request_id}/start`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ object_id: "Z".repeat(24), stored_len: 500_000, n: 1 }) })).json();
  const z = JSON.parse(coord.repo.db.prepare("SELECT json FROM drop_uploads WHERE object_id = ?").get("Z".repeat(24)).json);
  coord.repo.drops.putUpload({ ...z, reserved_until: Date.now() - 1 });
  // The next start reconciles: the finished one waits (and still counts), the other is freed.
  await send(r, randomBytes(100_000));
  const states = Object.fromEntries(coord.repo.db.prepare("SELECT object_id, state FROM drop_uploads WHERE request_id = ?").all(r.request_id).map((x) => [x.object_id, x.state]));
  assert.equal(states[done.object_id], "waiting"); assert.equal(states["Z".repeat(24)], "lapsed");
  await refused(() => send(r, randomBytes(1000)), /as many files/);
});

test("request link emails: VP is told a file waits, with its end date, never a name, title or sender", async () => {
  const http = await import("node:http");
  const got = [];
  const srv = http.createServer((req, res) => { let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => { got.push({ token: req.headers["x-tip-vault-notify"], body: JSON.parse(b) }); res.end("{}"); }); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const dir3 = await mkdtemp(join(tmpdir(), "tip-vault-drop-notify-"));
  const c3 = await createCoordinator({ dataDir: dir3, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, notifyUrl: `http://127.0.0.1:${srv.address().port}/api/vault/notify`, notifyToken: "tok-drop" });
  try {
    const C3 = { url: `http://127.0.0.1:${c3.port}`, aud: "audit" };
    const r = await ana.client.createDropRequest({ coord: C3, sharePub: ana.session.shareIdentity.pub, title: "Secret title of the request" });
    const data = randomBytes(40_000);
    const info = await dropInfo({ coordUrl: C3.url, id: r.request_id });
    const { object_id } = await sendDrop({ coordUrl: C3.url, id: r.request_id, info, placeUrls, length: data.length, readData: (a, z) => data.subarray(a, z), meta: { name: "secret-file-name.pdf", mime: "application/pdf", from: "Secret Sender" } });
    for (let i = 0; i < 60 && !got.length; i++) await new Promise((res) => setTimeout(res, 50));
    assert.equal(got.length, 1);
    assert.equal(got[0].token, "tok-drop");
    assert.deepEqual(Object.keys(got[0].body).sort(), ["expires_at", "kind", "tip_id"]);
    assert.equal(got[0].body.tip_id, ana.tipId); assert.equal(got[0].body.kind, "upload_waiting");
    assert.ok(Number.isSafeInteger(got[0].body.expires_at) && got[0].body.expires_at > Date.now());
    const s = JSON.stringify(got);
    for (const x of ["secret-file-name", "Secret title", "Secret Sender", object_id]) assert.ok(!s.includes(x), x);
  } finally { await c3.close(); await rm(dir3, { recursive: true, force: true }); srv.close(); }
});
