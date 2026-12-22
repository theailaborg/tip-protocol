// A seeded simulation of deleting vaults (SPEC section 24): several people keep, share, trash and
// restore files, ask to delete their vaults and change their minds, over about 200 days, while
// places go down, hold files for legal reasons, and the audit service restarts or VP is away.
// After every step the same rules must hold. Another run: ERASE_SIM_SEED=7 node --test test/erasure-sim.test.js
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person, signInAgain } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit, createClient } from "../lib/client.js";
import * as K from "../lib/keys.js";
import { kem, sig } from "../lib/pq.js";
import { erasureCertificate as ECERT } from "../lib/signed.js";
import { sha256hex } from "../lib/vpsig.js";
import { canon, randomBytes } from "../lib/util.js";

const SEED = Number(process.env.ERASE_SIM_SEED ?? 1), STEPS = Number(process.env.ERASE_SIM_STEPS ?? 25);
let x = (SEED * 2654435761) >>> 0 || 1;
const rnd = () => { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x / 2 ** 32; };
const pick = (a) => a[Math.floor(rnd() * a.length)], chance = (p) => rnd() < p;
const DAY = 86400e3, realNow = Date.now; let offset = 0;
Date.now = () => realNow() + offset;

test(`simulation, seed ${SEED}`, async () => {
  const book = identityBook(), auditSig = sig.keygen(), auditKem = kem.keygen(), told = []; let vpUp = true;
  const vp = http.createServer((q, r) => { let s = ""; q.on("data", (c) => (s += c)); q.on("end", () => { if (vpUp) told.push(JSON.parse(s)); r.writeHead(vpUp ? 200 : 503); r.end("{}"); }); });
  await new Promise((r) => vp.listen(0, "127.0.0.1", r));
  const reg = ["us-e", "us-w", "in"], net = await startPlaces(3, book, { cfg: (i) => ({ auditPub: auditSig.publicKey, eraseFrom: 0, requireTicket: true, region: reg[i], domain: "abc"[i] }) });
  const dir = await mkdtemp(join(tmpdir(), "tip-vault-erase-sim-")), down = new Set();
  const cfg = { dataDir: dir, copies: 2, places: net.places.map((p, i) => ({ id: p.id, url: p.url, region: reg[i], domain: "abc"[i], org: "abc"[i], account: "acct-" + i })), sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, eraseFrom: 0, requireTicket: true,
    ipPerMinute: 1e6, resourcePerMinute: 1e6, allowShare: true, allowOwners: true, allowEditors: true, notifyUrl: `http://127.0.0.1:${vp.address().port}/`, notifyToken: "t",
    fetch: (u, o) => { const p = net.places.find((y) => String(u).startsWith(y.url)); return p && down.has(p.id) ? Promise.reject(new Error("down")) : fetch(u, o); } };
  let coord = await createCoordinator(cfg); const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
  const people = [], files = new Map(), stats = {}; const count = (k) => (stats[k] = (stats[k] ?? 0) + 1);
  const rd = (b) => (a, z) => b.subarray(a, z), okey = (p) => p.session.owner.key;
  const account = async (p) => { for (const pl of net.places) await p.client.call(pl, "PUT", "/v1/vault/account", { record: p.record }); };
  // Something another action already settled (a file in Trash, a vault set to be deleted) is a
  // refusal, not a failure. Anything else fails the run.
  const may = async (what, fn) => { try { const r = await fn(); count(what); return r; } catch (e) { if (!(e.status >= 400 && e.status < 500) && !/not available|not reach|down|places/i.test(e.message)) throw Object.assign(e, { message: `${what}: ${e.message}` }); count(what + " refused"); return null; } };
  async function upload(p, folder = null) {
    const data = randomBytes(1500 + Math.floor(rnd() * 3000)), pl = pick(net.places);
    const up = await p.client.upload({ place: pl, slot: 0, length: data.length, readData: rd(data), recipients: [p.session.owner], getTicket: async (id) => (folder ? p.client.uploadTicket({ coord: C, id, placeId: pl.id, folderId: folder.id, bytes: data.length }) : p.client.ticket({ coord: C, id, placeId: pl.id })) });
    await p.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: pl.id, slot: 0 }, want: 2, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
    if (folder) await p.client.createFileEntry({ coord: C, ownerKey: okey(p), parent: folder.id, name: "f", objectId: up.object_id, ring: await p.client.scopeRing({ ownerKey: okey(p), shareIdentity: p.session.shareIdentity, root: await p.client.call(C, "GET", `/v2/coord/resources/folder/${folder.id}`), coord: C }) });
    files.set(up.object_id, { id: up.object_id, by: p, payer: folder ? folder.owner : p, trashed: false, asked: false });
  }
  const trash = (f, forErase = null) => (f.by === f.payer ? f.by.client.trash({ coord: C, id: f.id, forErase }) : f.payer.client.payerTrash({ coord: C, id: f.id, forErase }));
  const restore = (f) => (f.by === f.payer ? f.by.client.restore({ coord: C, id: f.id }) : f.payer.client.payerRestore({ coord: C, id: f.id }));
  const bin = async (f, forErase = null) => { if (await may("trash", () => trash(f, forErase))) { f.trashed = true; f.asked = true; f.forErase = !!forErase; } };
  const mine = (p) => [...files.values()].filter((f) => f.payer === p && !f.gone);

  try {
    for (let i = 0; i < 6; i++) { const p = await person(book, `tip://id/US-5${i}00000000000000`); p.erase = null; p.certs = 0; people.push(p); await account(p); }
    // Person 0 shares a folder with editors 1 and 2: what they add counts toward person 0.
    const folder = await people[0].client.createFolder({ coord: C, ownerKey: okey(people[0]), name: "Team" }); folder.owner = people[0];
    const root = () => people[0].client.call(C, "GET", `/v2/coord/resources/folder/${folder.id}`);
    await people[0].client.shareFolder({ coord: C, ownerKey: okey(people[0]), folder: await root() });
    for (const m of [people[1], people[2]]) { await people[0].client.inviteMember({ coord: C, ownerKey: okey(people[0]), root: await root(), tipId: m.tipId, kemPub: m.session.shareIdentity.pub, role: "editor" }); await m.client.acceptFolder({ coord: C, id: folder.id }); }
    for (const p of people) { await upload(p); await upload(p); }
    await upload(people[1], folder); await upload(people[2], folder);

    const check = async () => {
      for (const p of people) {
        const st = await p.client.eraseStatus(C);
        for (const c of st.certificates.slice(p.certs)) {
          p.certs++; count("certificates");
          assert.equal(p.erase?.state, "waiting", "only a waiting request ends in a certificate");
          assert.ok(ECERT.verify(c, auditSig.publicKey)); assert.equal(c.body.tip_id, p.tipId); assert.equal(c.body.request_id, p.erase.id);
          const theirs = mine(p);
          assert.equal(c.body.files, theirs.length); assert.equal(c.body.files_sha256, sha256hex(canon(theirs.map((f) => f.id).sort())));
          if (theirs.length) assert.ok(c.body.issued_at - p.erase.at >= 40 * DAY, "30 days, then the storage's 10");
          for (const pl of net.places) { assert.equal(await pl.gw.store.getAccount(p.tipId), null); for (const f of theirs) assert.equal(await pl.gw.store.getMeta(f.id), null, "no place keeps a byte"); }
          for (const f of theirs) { f.gone = true; assert.ok(f.asked, "nothing its owner did not put in Trash"); }
          p.erase = { ...p.erase, state: "done" };
        }
        if (p.erase?.state === "kept") assert.equal(st.state, "kept");
      }
      // A file nobody put in Trash is there, whatever happened to anyone else's vault.
      for (const f of files.values()) if (!f.gone && !f.trashed) { const o = await coord.load(f.id); assert.equal(o.tombstoned, false); assert.equal(o.state?.trash ?? null, null); }
    };

    const act = async () => {
      const p = pick(people), r = rnd(), waiting = p.erase?.state === "waiting";
      if (r < 0.22) { if (waiting) { const n = files.size; await may("upload while deleting", () => upload(p)); assert.equal(files.size, n, "no new file while deleting"); } else if (p.erase?.state !== "done") await may("upload", () => upload(p)); }
      else if (r < 0.3) { const e = pick([people[1], people[2]]); if (![people[0], e].some((q) => q.erase && q.erase.state !== "kept")) await may("editor upload", () => upload(e, folder)); }
      else if (r < 0.42) { const f = pick(mine(p).filter((y) => !y.trashed)); if (f && (p !== people[5] || chance(0.3))) await bin(f); }
      else if (r < 0.5) { const f = pick(mine(p).filter((y) => y.trashed)); if (f && !waiting && (await may("restore", () => restore(f)))) f.trashed = f.asked = f.forErase = false; }
      else if (r < 0.57) {
        // The last person never asks: nothing of theirs may ever go.
        if (p !== people[5] && !waiting && p.erase?.state !== "done") {
          const cert = await K.certifyErase({ tipId: p.tipId, devicePub: p.dev.publicKey, identityPub: p.id.publicKey, identitySk: p.id.secretKey, now: Date.now() });
          const v = await createClient({ tipId: p.tipId, deviceSk: p.dev.secretKey, cert, keyOf: book.resolver.at }).eraseVault(C, p.record.acct_pub); count("erase asked");
          p.erase = { id: v.request_id, at: v.at, state: "waiting" };
          for (const f of mine(p).filter((y) => !y.trashed)) if (chance(0.85)) await bin(f, v.request_id);
        }
      } else if (r < 0.7) { if (waiting && (await may("keep", () => p.client.keepVault(C, p.erase.id)))) {
        const old = p.erase.id; p.erase.state = "kept"; count("kept");
        // Another tab that did not hear of it cannot move one more file.
        const open = pick(mine(p).filter((y) => !y.trashed)); if (open) await assert.rejects(trash(open, old), /no longer set|not available|not reach|down/);
        // Exactly what the deletion moved comes back, sometimes only on a later open.
        const list = (await p.client.eraseStatus(C)).to_restore.map((y) => y.id).sort(), want = mine(p).filter((y) => y.trashed && y.forErase).map((y) => y.id).sort();
        assert.deepEqual(list, want);
        for (const f of want.map((id) => files.get(id))) if (chance(0.7) && (await may("restore", () => restore(f)))) f.trashed = f.asked = f.forErase = false;
      } }
      else if (r < 0.8) { const pl = pick(net.places); down.has(pl.id) ? down.delete(pl.id) : down.size || down.add(pl.id); count("place up or down"); }
      else if (r < 0.86) vpUp = !vpUp;
      else if (r < 0.92) { const f = pick([...files.values()].filter((y) => !y.gone)), pl = pick(net.places), mt = f && (await pl.gw.store.getMeta(f.id)); if (mt) { mt.legal_hold = !mt.legal_hold; await pl.gw.store.putMeta(f.id, mt); count("legal hold"); } }
      else { await coord.close(); coord = await createCoordinator(cfg); C.url = `http://127.0.0.1:${coord.port}`; count("restart"); }
    };
    const day = async (n) => {
      offset += n * DAY; for (const p of people) Object.assign(p, await signInAgain(book, p));
      for (const pl of net.places) await pl.gw.sweep();
      await coord.auditAll(); await check();
    };
    for (let i = 0; i < STEPS; i++) { for (let k = 0; k < 3; k++) await act(); await day(1 + Math.floor(rnd() * 5)); }

    // Everything recovers: every request still waiting ends, once its owner opens the vault again.
    down.clear(); vpUp = true;
    for (const f of files.values()) for (const pl of net.places) { const mt = await pl.gw.store.getMeta(f.id); if (mt?.legal_hold) { mt.legal_hold = false; await pl.gw.store.putMeta(f.id, mt); } }
    for (let i = 0; i < 12; i++) {
      for (const p of people) if (p.erase?.state === "waiting") {
        // The service names exactly the files still to go, and the owner's device sends them.
        const st = await p.client.eraseStatus(C), left = mine(p).filter((y) => !y.trashed);
        assert.deepEqual((st.to_trash ?? []).map((y) => y.id).sort(), left.map((y) => y.id).sort());
        for (const f of left) await bin(f, p.erase.id);
      }
      await day(6);
    }
    for (const p of people) {
      assert.notEqual(p.erase?.state, "waiting", "every request ends: " + JSON.stringify(await p.client.eraseStatus(C)));
      assert.equal(told.filter((t) => t.tip_id === p.tipId && t.kind === "vault_erased").length, p.certs, "VP hears of each certificate once");
    }
    // Files that stayed still open, from a place, with their owner's key.
    let opened = 0; for (const f of files.values()) if (!f.gone && !f.trashed) { const o = await coord.load(f.id), c = o.copies.find((y) => y.state === "healthy"); await f.by.client.download({ place: net.places.find((y) => y.id === c.place_id), id: f.id, identity: [f.by.session.owner, f.by.session.shareIdentity] }); opened++; }
    console.log(`seed ${SEED}, ${Math.round(offset / DAY)} days, ${files.size} files, ${opened} kept files opened`, JSON.stringify(stats));
  } finally { offset = 0; await coord.close(); await net.stop(); vp.close(); await rm(dir, { recursive: true, force: true }); }
});
