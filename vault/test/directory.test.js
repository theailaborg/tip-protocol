import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, person } from "./helpers.js";
import { createDirectory, createWitness } from "../directory/directory.js";
import { createDirectoryClient } from "../lib/directory-client.js";
import * as K from "../lib/keys.js";
import { sig, kem } from "../lib/pq.js";
import { checkpoint as CKPT } from "../lib/signed.js";
import { equal } from "../lib/util.js";

const book = identityBook();
const logKey = sig.keygen(), wKey = sig.keygen(), w2Key = sig.keygen();
const witness = createWitness({ sk: wKey.secretKey, logPub: logKey.publicKey });
const dir = await mkdtemp(join(tmpdir(), "tip-vault-dir-"));
const D = await createDirectory({ dataDir: dir, logSk: logKey.secretKey, identity: book.resolver, witnesses: [witness], quiet: true });
const url = `http://127.0.0.1:${D.port}`;
test.after(async () => { await D.close(); await rm(dir, { recursive: true, force: true }); });

const ana = await person(book, "tip://id/US-a200000000000001");
const ben = await person(book, "tip://id/US-b200000000000002");
async function publish(p, version) {
  const e = await K.vaultKeyEntry({ tipId: p.tipId, identityPub: p.id.publicKey, identitySk: p.id.secretKey, kemPub: p.session.shareIdentity.pub, version, now: Date.now() });
  const r = await fetch(url + "/v1/dir/keys", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ entry: e }) });
  return { status: r.status, body: await r.json() };
}

test("publish vault keys; a sharer finds Ben's key with inclusion and a witnessed checkpoint", async () => {
  assert.equal((await publish(ana, 1)).status, 200);
  assert.equal((await publish(ben, 1)).status, 200);
  const c = createDirectoryClient({ url, logPub: logKey.publicKey, witnessPubs: [wKey.publicKey] });
  const k = await c.vaultKeyOf(ben.tipId, ben.id.publicKey);
  assert.ok(equal(k.kemPub, ben.session.shareIdentity.pub));
  assert.equal(c.pin.size, 2);
});

test("an entry signed by someone else, or an older version, is refused", async () => {
  const fake = sig.keygen();
  const e = await K.vaultKeyEntry({ tipId: ben.tipId, identityPub: fake.publicKey, identitySk: fake.secretKey, kemPub: kem.keygen().publicKey, version: 9, now: Date.now() });
  const r = await fetch(url + "/v1/dir/keys", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ entry: e }) });
  assert.equal(r.status, 400);
  assert.equal((await publish(ben, 1)).status, 409);
});

test("a client without a trusted witness signature refuses the checkpoint", async () => {
  const c = createDirectoryClient({ url, logPub: logKey.publicKey, witnessPubs: [w2Key.publicKey] });
  await assert.rejects(c.vaultKeyOf(ben.tipId, ben.id.publicKey), /witness/);
});

test("pins only move forward: a rolled-back or forked checkpoint is refused", async () => {
  const c = createDirectoryClient({ url, logPub: logKey.publicKey, witnessPubs: [wKey.publicKey] });
  await c.vaultKeyOf(ana.tipId, ana.id.publicKey);
  const pinnedSize = c.pin.size;
  // Old checkpoint (size 1) signed by the log and a witness: still refused as a rollback.
  const old = CKPT.sign({ t: "tip-vault-checkpoint", v: 1, size: 1, root: c.pin.root, at: Date.now() }, logKey.secretKey);
  const w = (await import("../lib/signed.js")).witnessSig.sign({ t: "tip-vault-witness", v: 1, size: 1, root: c.pin.root, at: Date.now() }, wKey.secretKey);
  await assert.rejects(c.acceptCheckpoint({ checkpoint: old, cosigs: [w] }), /backwards/);
  const forked = CKPT.sign({ t: "tip-vault-checkpoint", v: 1, size: pinnedSize, root: "AAAA" + c.pin.root.slice(4), at: Date.now() }, logKey.secretKey);
  const w2 = (await import("../lib/signed.js")).witnessSig.sign({ t: "tip-vault-witness", v: 1, size: pinnedSize, root: forked.body.root, at: Date.now() }, wKey.secretKey);
  await assert.rejects(c.acceptCheckpoint({ checkpoint: forked, cosigs: [w2] }), /forked/);
});

test("the witness refuses a log that rewrote history", async () => {
  const w = createWitness({ sk: w2Key.secretKey, logPub: logKey.publicKey });
  const a = CKPT.sign({ t: "tip-vault-checkpoint", v: 1, size: 2, root: "r".repeat(43), at: 1 }, logKey.secretKey);
  await w.cosign({ checkpoint: a, getProof: async () => [] });
  const b = CKPT.sign({ t: "tip-vault-checkpoint", v: 1, size: 1, root: "q".repeat(43), at: 2 }, logKey.secretKey);
  await assert.rejects(w.cosign({ checkpoint: b, getProof: async () => [] }), /backwards/);
});

test("after a TIP-ID key change, only entries signed by the current key count", async () => {
  const newId = book.rotate(ana.tipId);
  const c = createDirectoryClient({ url, logPub: logKey.publicKey, witnessPubs: [wKey.publicKey] });
  await assert.rejects(c.vaultKeyOf(ana.tipId, newId.publicKey), /no vault key/);
  const e = await K.vaultKeyEntry({ tipId: ana.tipId, identityPub: newId.publicKey, identitySk: newId.secretKey, kemPub: ana.session.shareIdentity.pub, version: 1, now: Date.now() });
  // Versions count again from 1 under the new key: entries made with the old key do not count.
  const r = await fetch(url + "/v1/dir/keys", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ entry: e }) });
  assert.equal(r.status, 200);
  assert.equal((await c.vaultKeyOf(ana.tipId, newId.publicKey)).version, 1);
});

test("library states are logged with counters that only go up", async () => {
  const S = await import("../lib/signed.js");
  const st = (n) => S.library.sign({ t: "tip-vault-library", v: 1, owner: ben.tipId, counter: n, root: "r" + n, at: Date.now() }, ben.dev.secretKey);
  const C = { url, aud: "keylog" };
  await ben.client.call(C, "POST", "/v1/dir/library", { state: st(3) });
  await assert.rejects(ben.client.call(C, "POST", "/v1/dir/library", { state: st(2) }), /go up/);
  const got = await (await fetch(url + "/v1/dir/library/" + encodeURIComponent(ben.tipId))).json();
  assert.equal(got.item.entry.state.body.counter, 3);
});

test("a vault key entry signed by the session's device key (one fingerprint) is accepted through the certificate chain", async () => {
  const carl = await person(book, "tip://id/US-c200000000000003");
  const e = await K.vaultKeyEntry({ tipId: carl.tipId, identityPub: carl.id.publicKey, deviceSk: carl.dev.secretKey, cert: carl.cert, kemPub: carl.session.shareIdentity.pub, version: 1, now: Date.now() });
  const r = await fetch(url + "/v1/dir/keys", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ entry: e }) });
  assert.equal(r.status, 200);
  const c = createDirectoryClient({ url, logPub: logKey.publicKey, witnessPubs: [wKey.publicKey] });
  assert.ok(equal((await c.vaultKeyOf(carl.tipId, carl.id.publicKey)).kemPub, carl.session.shareIdentity.pub));
  // the same entry with someone else's certificate is refused
  const bad = { ...e, cert: ben.cert };
  assert.ok(!(await K.verifyVaultKeyEntry(bad, carl.id.publicKey)));
});

test("a remote witness server cosigns over HTTP, survives a restart, and refuses a rewritten log", async () => {
  const { createWitnessServer, remoteWitness } = await import("../directory/witness-server.js");
  const { mkdtemp } = await import("node:fs/promises");
  const wk = sig.keygen(); const dir2 = await mkdtemp(join(tmpdir(), "tip-vault-wit-")); const state = join(dir2, "state.json");
  const logK = sig.keygen(); const ddir = await mkdtemp(join(tmpdir(), "tip-vault-dir2-"));
  let ws = await createWitnessServer({ sk: wk.secretKey, logPub: logK.publicKey, logUrl: "http://127.0.0.1:1", stateFile: state });
  const wurl = () => `http://127.0.0.1:${ws.port}`;
  let D2;
  try {
  D2 = await createDirectory({ dataDir: ddir, logSk: logK.secretKey, identity: book.resolver, witnesses: [{ cosign: (x) => remoteWitness(wurl()).cosign(x) }], quiet: true });
  // point the witness at the real log URL now that it is known
  await ws.close(); ws = await createWitnessServer({ sk: wk.secretKey, logPub: logK.publicKey, logUrl: `http://127.0.0.1:${D2.port}`, stateFile: state });
  const p = await person(book, "tip://id/US-d200000000000004");
  const e = await K.vaultKeyEntry({ tipId: p.tipId, identityPub: p.id.publicKey, identitySk: p.id.secretKey, kemPub: p.session.shareIdentity.pub, version: 1, now: Date.now() });
  const r1 = await D2.append({ kind: "vault-key", entry: e });
  assert.equal(r1.cosigs.length, 1);
  await ws.close(); ws = await createWitnessServer({ sk: wk.secretKey, logPub: logK.publicKey, logUrl: `http://127.0.0.1:${D2.port}`, stateFile: state });
  const r2 = await D2.append({ kind: "vault-key", entry: { ...e, body: { ...e.body, version: 2 } } });
  assert.equal(r2.cosigs.length, 1, "after a restart the witness checks consistency from its saved checkpoint");
  // a checkpoint at a smaller size is refused (restored state remembers the size)
  const old = CKPT.sign({ t: "tip-vault-checkpoint", v: 1, size: 1, root: r1.checkpoint.body.root, at: 1 }, logK.secretKey);
  await assert.rejects(remoteWitness(wurl()).cosign({ checkpoint: old }), /backwards/);
  } finally { await ws?.close().catch(() => {}); await D2?.close().catch(() => {}); await rm(dir2, { recursive: true, force: true }); await rm(ddir, { recursive: true, force: true }); }
});

test("H6: a stolen, expired device key cannot backdate a vault key entry", async () => {
  const dev = sig.keygen();
  const longAgo = Date.now() - 30 * 24 * 3600e3;
  const cert = await K.certifyDevice({ tipId: ana.tipId, devicePub: dev.publicKey, identityPub: ana.id.publicKey, identitySk: ana.id.secretKey, now: longAgo });
  const evil = kem.keygen();
  for (const now of [longAgo + 1000, Date.now()]) {
    const e = await K.vaultKeyEntry({ tipId: ana.tipId, identityPub: ana.id.publicKey, deviceSk: dev.secretKey, cert, kemPub: evil.publicKey, version: 99, now });
    const r = await fetch(url + "/v1/dir/keys", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ entry: e }) });
    assert.equal(r.status, 400);
  }
});

test("an empty key log answers 'no vault key yet', not a bad checkpoint", async () => {
  const dir2 = await mkdtemp(join(tmpdir(), "tip-vault-dir2-"));
  const D2 = await createDirectory({ dataDir: dir2, logSk: logKey.secretKey, identity: book.resolver, witnesses: [], quiet: true });
  try {
    const c = createDirectoryClient({ url: `http://127.0.0.1:${D2.port}`, logPub: logKey.publicKey, witnessPubs: [wKey.publicKey] });
    await assert.rejects(c.vaultKeyOf(ana.tipId, ana.id.publicKey), /no vault key yet/);
  } finally { await D2.close(); await rm(dir2, { recursive: true, force: true }); }
});
