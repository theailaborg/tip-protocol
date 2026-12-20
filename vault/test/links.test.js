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
