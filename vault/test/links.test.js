// Share links for people without a TIP-ID (SPEC section 20), tried the way an attacker would.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit } from "../lib/client.js";
import { kem, sig } from "../lib/pq.js";
import { linkPass as LINKPASS } from "../lib/signed.js";
import { randomBytes, b64, unb64, te, equal } from "../lib/util.js";
import { openLink, linkInfo } from "../lib/links.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
const net = await startPlaces(2, book, { cfg: () => ({ auditPub: auditSig.publicKey }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, region: ["us-e", "us-w"][i], domain: ["a", "b"][i], org: "lab", account: "acct-" + i }));
const placeUrls = Object.fromEntries(net.places.map((p) => [p.id, p.url]));
const coordDir = await mkdtemp(join(tmpdir(), "tip-vault-links-"));
const OPS = "ops-token-for-tests";
const { createHash } = await import("node:crypto");
const coord = await createCoordinator({ dataDir: coordDir, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, ipPerMinute: 100000, linkPerMinute: 100000, linkMakePerMinute: 100000, opsTokenSha256: createHash("sha256").update(OPS).digest("hex") });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
const coordUrl = C.url;
test.after(async () => { await coord.close(); await net.stop(); await rm(coordDir, { recursive: true, force: true }); });

const ana = await person(book, "tip://id/US-1a00000000000001");
const ben = await person(book, "tip://id/US-1b00000000000002");
const P = () => net.places.map((p) => ({ id: p.id, url: p.url }));
const rd = (b) => (x, y) => b.subarray(x, y);
async function stored(p, data, name = "report.pdf") {
  const up = await p.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [p.session.owner], meta: { name, mime: "application/pdf", size: data.length } });
  await p.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, want: 2, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return up.object_id;
}
const mk = (p, id, o = {}) => p.client.createLink({ coord: C, places: P(), id, identity: [p.session.owner, p.session.shareIdentity], ...o });
const open = (l, o = {}) => openLink({ coordUrl, id: l.link_id, secret: unb64(l.secret), placeUrls, ...o });
const refused = async (fn, re) => { await assert.rejects(fn, (e) => { if (re) assert.match(e.message, re); return true; }); };

const data = randomBytes(2_500_000);
let fileId;
test("a link opens the file for anyone holding it, decrypted on their side; the server holds no key", async () => {
  fileId = await stored(ana, data);
  const l = await mk(ana, fileId);
  assert.equal(l.password, false); assert.ok(l.expires_at - l.created_at <= 30 * 86400e3);
  const info = await linkInfo({ coordUrl, id: l.link_id });
  assert.equal(info.state, "open"); assert.equal(info.password, false);
  const r = await open(l);
  assert.ok(equal(r.data, data)); assert.equal(r.name, "report.pdf"); assert.equal(r.owner, ana.tipId);
  const row = coord.repo.db.prepare("SELECT json FROM links WHERE id = ?").get(l.link_id).json;
  assert.ok(!row.includes(l.secret) && !row.includes("report.pdf"));
  // The wrong secret opens nothing.
  await refused(() => openLink({ coordUrl, id: l.link_id, secret: randomBytes(32), placeUrls }));
});

test("a password is needed and checked; wrong guesses are limited, then the link locks", async () => {
  const l = await mk(ana, fileId, { password: "correct horse 2027" });
  assert.equal((await linkInfo({ coordUrl, id: l.link_id })).password, true);
  await refused(() => open(l), /not right/);
  await refused(() => open(l, { password: "wrong" }), /not right/);
  assert.ok(equal((await open(l, { password: "correct horse 2027" })).data, data));
  for (let i = 0; i < 8; i++) await refused(() => open(l, { password: "nope" + i }), /not right/);
  await refused(() => open(l, { password: "correct horse 2027" }), /Too many wrong passwords/);
});

test("a download limit, revoke, expiry and Trash each stop a link", async () => {
  const once = await mk(ana, fileId, { maxDownloads: 1 });
  await open(once);
  await refused(() => open(once), /used as many times/);
  assert.equal((await linkInfo({ coordUrl, id: once.link_id })).state, "used_up");
  const r = await mk(ana, fileId);
  await ana.client.revokeLink({ coord: C, linkId: r.link_id, objectId: fileId });
  await refused(() => open(r), /took it back/);
  // The server holds the 30 days itself, whatever a device sends.
  const { linkStatement: LST } = await import("../lib/signed.js");
  const at = Date.now();
  const long = LST.sign({ t: "tip-vault-link", v: 1, op: "create", link_id: b64(randomBytes(16)), object_id: fileId, by: ana.tipId, at, expires_at: at + 45 * 86400e3, max_downloads: null, check: null, package: { v: 1, iv: "a".repeat(16), ct: "b".repeat(64) } }, ana.dev.secretKey);
  await refused(() => ana.client.call(C, "POST", "/v1/coord/links", { statement: long }), /at most 30 days/);
  const forged = LST.sign({ t: "tip-vault-link", v: 1, op: "create", link_id: b64(randomBytes(16)), object_id: fileId, by: ana.tipId, at, expires_at: at + 86400e3, max_downloads: 5000, check: null, package: { v: 1, iv: "a".repeat(16), ct: "b".repeat(64) } }, ana.dev.secretKey);
  await refused(() => ana.client.call(C, "POST", "/v1/coord/links", { statement: forged }), /1 to 1,000/);
  const capped = await mk(ana, fileId, { days: 45 });
  assert.ok(capped.expires_at - capped.created_at <= 30 * 86400e3);
  const other = await stored(ana, randomBytes(4000), "x.bin");
  const t = await mk(ana, other);
  await ana.client.trash({ coord: C, id: other });
  await refused(() => open(t), /no longer kept/);
  // A pass made before the Trash is refused by the places too.
  const listed = await ana.client.links({ coord: C, id: fileId });
  assert.ok(listed.some((x) => x.link_id === r.link_id && x.revoked_at));
});

test("only the file's creator makes links; nobody else lists them", async () => {
  await ana.client.share({ coord: C, places: P(), id: fileId, identity: [ana.session.owner, ana.session.shareIdentity], recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });
  await refused(() => ben.client.createLink({ coord: C, places: P(), id: fileId, identity: [ben.session.owner, ben.session.shareIdentity] }), /Unknown file/);
  await refused(() => ben.client.links({ coord: C, id: fileId }), /Unknown file/);
  const l = await mk(ana, fileId);
  await refused(() => ben.client.revokeLink({ coord: C, linkId: l.link_id, objectId: fileId }), /Unknown link/);
});

test("places serve only with a real, current pass for that file and that place", async () => {
  const l = await mk(ana, fileId);
  const o = await (await fetch(`${coordUrl}/v1/link/${l.link_id}/open`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" })).json();
  const p0 = o.passes.find((p) => p.body.place_id === net.places[0].id);
  const hdr = (p) => ({ "x-tip-vault-link-pass": b64(te.encode(JSON.stringify(p))) });
  const at = (i, path, p) => fetch(net.places[i].url + path, { headers: hdr(p) });
  assert.equal((await at(0, `/v1/vault/objects/${fileId}`, p0)).status, 200);
  // The pass for place 0 at place 1; for another file; forged; altered; expired.
  assert.equal((await at(1, `/v1/vault/objects/${fileId}`, p0)).status, 403);
  const other = await stored(ana, randomBytes(3000), "y.bin");
  assert.equal((await at(0, `/v1/vault/objects/${other}`, p0)).status, 403);
  const forged = LINKPASS.sign({ ...p0.body }, sig.keygen().secretKey);
  assert.equal((await at(0, `/v1/vault/objects/${fileId}`, forged)).status, 403);
  assert.equal((await at(0, `/v1/vault/objects/${fileId}`, { ...p0, body: { ...p0.body, expires_at: p0.body.expires_at + 3600e3 } })).status, 403);
  const old = LINKPASS.sign({ ...p0.body, issued_at: Date.now() - 3600e3, expires_at: Date.now() - 1000 }, auditSig.secretKey);
  assert.equal((await at(0, `/v1/vault/objects/${fileId}`, old)).status, 403);
  // The pass reads only what decrypting needs: no history, no owners list.
  const mt = await (await at(0, `/v1/vault/objects/${fileId}`, p0)).json();
  assert.equal(mt.log, undefined); assert.equal(mt.file, undefined); assert.equal(mt.self_locks, undefined);
  // Only the header's core: no locks, so nobody learns who else the file is shared with.
  assert.equal(mt.header.stanzas, undefined); assert.equal(mt.header.mac, undefined);
  // Without a pass the same read needs a TIP-ID.
  assert.equal((await fetch(net.places[0].url + `/v1/vault/objects/${fileId}`)).status, 401);
});

test("The AI Lab can switch off one link; the creator hears; limits per file hold", async () => {
  const l = await mk(ana, fileId);
  const r = await fetch(`${coordUrl}/v1/coord/ops/links/${l.link_id}`, { method: "POST", headers: { "x-tip-vault-ops": OPS, "content-type": "application/json" }, body: "{}" });
  assert.equal(r.status, 200);
  await refused(() => open(l), /switched off/);
  assert.ok((await ana.client.call(C, "GET", "/v1/coord/notices")).notices.some((n) => n.kind === "link_disabled"));
  assert.equal((await fetch(`${coordUrl}/v1/coord/ops/links/${l.link_id}`, { method: "POST", headers: { "x-tip-vault-ops": "wrong" } })).status, 401);
  const f = await stored(ana, randomBytes(2000), "z.bin");
  for (let i = 0; i < 20; i++) await mk(ana, f);
  await refused(() => mk(ana, f), /as many open links/);
});

test("review fixes: renewal per opening stops with the link; a default cap; the check value needs the secret", async () => {
  const l = await mk(ana, fileId);
  assert.equal(l.max_downloads, 1000);
  const o = await (await fetch(`${coordUrl}/v1/link/${l.link_id}/open`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" })).json();
  assert.ok(o.session && o.passes.every((p) => p.body.expires_at - p.body.issued_at <= 2 * 60e3));
  const renew = (session) => fetch(`${coordUrl}/v1/link/${l.link_id}/renew`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ session }) });
  assert.equal((await renew(o.session)).status, 200);
  assert.equal((await renew("made-up")).status, 403);
  assert.equal(JSON.parse(coord.repo.db.prepare("SELECT json FROM links WHERE id = ?").get(l.link_id).json).downloads, 1, "renewal counts nothing");
  await ana.client.revokeLink({ coord: C, linkId: l.link_id, objectId: fileId });
  assert.equal((await renew(o.session)).status, 410);
  const { linkKeys } = await import("../lib/links.js");
  const a = await linkKeys(randomBytes(32), "x".repeat(22), "same password"), b = await linkKeys(randomBytes(32), "x".repeat(22), "same password");
  assert.notEqual(a.check, b.check, "a password alone does not make the check value");
});

test("The AI Lab can stop one person's links; links switched off stop opening but can still be revoked", async () => {
  const l = await mk(ana, fileId);
  const ops = (path, body) => fetch(`${coordUrl}/v1/coord/ops/${path}`, { method: "POST", headers: { "x-tip-vault-ops": OPS, "content-type": "application/json" }, body: JSON.stringify(body) });
  assert.equal((await ops(`links-owner/${encodeURIComponent(ana.tipId)}`, { blocked: true })).status, 200);
  await refused(() => open(l), /switched off/);
  await refused(() => mk(ana, fileId), /not available for this vault/);
  assert.equal((await ops(`links-owner/${encodeURIComponent(ana.tipId)}`, { blocked: false })).status, 200);
  assert.ok((await open(l)).data.length > 0);
  // A separate audit service with links off, on the same places.
  const dir2 = await mkdtemp(join(tmpdir(), "tip-vault-links-off-"));
  const at = Date.now(); // the clock stands still, so no new minute starts in the middle of the count
  const c2 = await createCoordinator({ dataDir: dir2, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, allowLinks: false, trustCfIp: true, linkPerMinute: 2, now: () => at });
  try {
    const C2 = { url: `http://127.0.0.1:${c2.port}`, aud: "audit" };
    const f2 = await (async () => { const d = randomBytes(3000); const up = await ana.client.upload({ place: net.places[0], slot: 0, length: d.length, readData: rd(d), recipients: [ana.session.owner], meta: { name: "q" } }); await ana.client.call(C2, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, want: 2, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, ana.tipId) }); return up.object_id; })();
    await refused(() => ana.client.createLink({ coord: C2, places: P(), id: f2, identity: [ana.session.owner, ana.session.shareIdentity] }), /switched off/);
    assert.equal((await fetch(`${C2.url}/v1/link/${"a".repeat(22)}`, { headers: { "cf-connecting-ip": "203.0.113.1" } })).status, 403);
    // Limits per visitor address from Cloudflare's header: two from one address, then a third address still gets in.
    assert.equal((await fetch(`${C2.url}/v1/link/${"a".repeat(22)}`, { headers: { "cf-connecting-ip": "203.0.113.1" } })).status, 403);
    assert.equal((await fetch(`${C2.url}/v1/link/${"a".repeat(22)}`, { headers: { "cf-connecting-ip": "203.0.113.1" } })).status, 429);
    assert.equal((await fetch(`${C2.url}/v1/link/${"b".repeat(22)}`, { headers: { "cf-connecting-ip": "203.0.113.2" } })).status, 403);
  } finally { await c2.close(); await rm(dir2, { recursive: true, force: true }); }
});

test("share emails: VP is told who shared with whom, never a name; nothing for others' notices", async () => {
  const http = await import("node:http");
  const got = [];
  const srv = http.createServer((req, res) => { let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => { got.push({ token: req.headers["x-tip-vault-notify"], body: JSON.parse(b) }); res.end("{}"); }); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const dir3 = await mkdtemp(join(tmpdir(), "tip-vault-notify-"));
  const c3 = await createCoordinator({ dataDir: dir3, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, notifyUrl: `http://127.0.0.1:${srv.address().port}/api/vault/notify`, notifyToken: "tok-123" });
  try {
    const C3 = { url: `http://127.0.0.1:${c3.port}`, aud: "audit" };
    const d = randomBytes(3000); const up = await ana.client.upload({ place: net.places[0], slot: 0, length: d.length, readData: rd(d), recipients: [ana.session.owner], meta: { name: "secret-name.pdf" } });
    await ana.client.call(C3, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, want: 2, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, ana.tipId) });
    await ana.client.share({ coord: C3, places: P(), id: up.object_id, identity: [ana.session.owner, ana.session.shareIdentity], recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });
    for (let i = 0; i < 50 && !got.length; i++) await new Promise((r) => setTimeout(r, 50));
    assert.equal(got.length, 1);
    assert.equal(got[0].token, "tok-123");
    assert.deepEqual({ tip_id: got[0].body.tip_id, kind: got[0].body.kind, by: got[0].body.by }, { tip_id: ben.tipId, kind: "shared_with_you", by: ana.tipId });
    assert.ok(!JSON.stringify(got).includes("secret-name"));
    assert.deepEqual(Object.keys(got[0].body).sort(), ["by", "kind", "tip_id"], "nothing about the file");
  } finally { await c3.close(); await rm(dir3, { recursive: true, force: true }); srv.close(); }
});
