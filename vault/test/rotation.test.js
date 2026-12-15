// Signing key rotation for the audit service and the key log (SPEC section 8a): overlapping
// keys, both taken during the window, only the new one after it, every rotation in the log.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { createDirectory, createWitness } from "../directory/directory.js";
import { createDirectoryClient } from "../lib/directory-client.js";
import { wrapSealKeysForAudit, createClient } from "../lib/client.js";
import { keyRing, makeRotation, MAX_OVERLAP_MS } from "../lib/rotation.js";
import { kem, sig } from "../lib/pq.js";
import { checkpoint as CKPT, seqSig as SEQ, witnessSig as WIT } from "../lib/signed.js";
import { leafHash, verifyInclusion } from "../lib/translog.js";
import { randomBytes, equal, canon, unb64 } from "../lib/util.js";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rd = (buf) => (a, b) => buf.subarray(a, b);

test("a key ring takes a rotation signed by the old key and the new key, and nothing else", async () => {
  const a = sig.keygen(), b = sig.keygen(), x = sig.keygen(), t = Date.now();
  const ring = keyRing("audit", a.publicKey);
  const rot = await makeRotation({ service: "audit", oldSk: a.secretKey, oldPub: a.publicKey, newSk: b.secretKey, newPub: b.publicKey, at: t, overlapMs: 60_000 });
  // Forged: signed by a key the ring does not hold, by the old key without the new key's
  // signature, for the other service, or with an overlap past the limit.
  const forged = await makeRotation({ service: "audit", oldSk: x.secretKey, oldPub: x.publicKey, newSk: b.secretKey, newPub: b.publicKey, at: t });
  await assert.rejects(ring.apply(forged, t), /not signed by a key valid now/);
  await assert.rejects(ring.apply({ ...rot, sig: forged.sig }, t), /bad rotation signature/);
  await assert.rejects(ring.apply({ ...rot, new_sig: rot.sig }, t), /new key did not sign/);
  await assert.rejects(keyRing("keylog", a.publicKey).apply(rot, t), /not a rotation for this service/);
  await assert.rejects(makeRotation({ service: "audit", oldSk: a.secretKey, oldPub: a.publicKey, newSk: b.secretKey, newPub: b.publicKey, overlapMs: MAX_OVERLAP_MS + 1 }), /overlap/);
  const tampered = { ...rot, body: { ...rot.body, old_until: t + 30 * 86400e3 } };
  await assert.rejects(ring.apply(tampered, t), /signature/);
  assert.equal(await ring.apply(rot, t), true);
  assert.equal(await ring.apply(rot, t), false, "a replayed rotation changes nothing");
  // Overlap: both keys valid; after it only the new one. Statements dated inside the old key's
  // window still verify later.
  assert.equal(ring.at(t + 1000).length, 2);
  assert.equal(ring.at(t + 61_000).length, 1); assert.ok(equal(ring.at(t + 61_000)[0], b.publicKey));
  assert.ok(equal(ring.current, b.publicKey));
  const old = SEQ.sign({ t: "tip-vault-seq", v: 1, object_id: "x", seq: 1, change_hash: "h", at: t - 5000 }, a.secretKey);
  assert.ok(ring.verifyAt(old.body.at, (p) => SEQ.verify(old, p)), "an order signed before the rotation keeps verifying");
  const late = SEQ.sign({ t: "tip-vault-seq", v: 1, object_id: "x", seq: 2, change_hash: "h", at: t + 120_000 }, a.secretKey);
  assert.ok(!ring.verifyAt(late.body.at, (p) => SEQ.verify(late, p)), "the old key signs nothing dated after its window");
  // A ring saved and loaded keeps its windows.
  const again = keyRing("audit", JSON.parse(JSON.stringify(ring.toJSON())));
  assert.equal(again.at(t + 61_000).length, 1); assert.equal(again.rotations.length, 1);
  // Once the old key's window is over, a strict holder no longer takes a rotation it signed.
  const c = sig.keygen();
  const tooLate = await makeRotation({ service: "audit", oldSk: a.secretKey, oldPub: a.publicKey, newSk: c.secretKey, newPub: c.publicKey, at: t + 70_000 });
  await assert.rejects(ring.apply(tooLate, t + 70_000), /not signed by a key valid now/);
});

test("audit service: places take both keys during the overlap, the new key after it, old history still checks out, and the rotation is in the key log", async () => {
  const book = identityBook();
  const oldK = sig.keygen(), newK = sig.keygen(), auditKem = kem.keygen(), logKey = sig.keygen(), wKey = sig.keygen();
  const net = await startPlaces(3, book, { cfg: (i) => ({ auditPub: oldK.publicKey, region: ["us-e", "eu", "in"][i], domain: ["a", "b", "c"][i] }) });
  const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, region: ["us-e", "eu", "in"][i], domain: ["a", "b", "c"][i], org: ["a", "b", "c"][i] }));
  const kdir = await mkdtemp(join(tmpdir(), "tip-vault-rot-log-")), cdir = await mkdtemp(join(tmpdir(), "tip-vault-rot-"));
  const D = await createDirectory({ dataDir: kdir, logSk: logKey.secretKey, logPub: logKey.publicKey, auditPub: oldK.publicKey, identity: book.resolver, witnesses: [createWitness({ sk: wKey.secretKey, logPub: logKey.publicKey })], quiet: true });
  const coord = await createCoordinator({ dataDir: cdir, places: placesCfg, sigSk: oldK.secretKey, sigPub: oldK.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, keylogUrl: `http://127.0.0.1:${D.port}` });
  const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
  try {
    const ana = await person(book, "tip://id/US-a920000000000001"), ben = await person(book, "tip://id/US-b920000000000002");
    const data = randomBytes(40_000);
    const up = await ana.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner] });
    const reg = await ana.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, ana.tipId) });
    const places = reg.copies.map((c) => net.places.find((p) => p.id === c.place_id));
    // A change ordered under the old key.
    await ana.client.share({ coord: C, places, id: up.object_id, identity: ana.session.owner, recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });

    const r = await coord.rotateKey({ newSk: newK.secretKey, newPub: newK.publicKey, overlapMs: 2500 });
    assert.ok(r.places.every((x) => x.ok), JSON.stringify(r.places));
    assert.ok(r.keylog?.checkpoint, "recorded in the key log, under a checkpoint");
    assert.ok(equal(coord.signingPub, newK.publicKey));
    // A change ordered under the new key; every place takes it.
    await ana.client.unshare({ coord: C, places, id: up.object_id, identity: ana.session.owner, recipientTipId: ben.tipId });
    const o = await coord.load(up.object_id);
    assert.ok(SEQ.verify(o.log[0].seq, oldK.publicKey) && SEQ.verify(o.log[1].seq, newK.publicKey));
    for (const p of places) assert.equal((await ana.client.meta(p, up.object_id)).seq, 2);
    // During the overlap a request signed with the old key is still taken.
    const oldSvc = createClient({ tipId: "service", deviceSk: oldK.secretKey, cert: null, service: true });
    assert.ok((await oldSvc.meta(places[0], up.object_id)).object_id);
    // Repair after the rotation: the new place replays a history signed under both keys.
    const victim = reg.copies[1];
    const P = net.places.find((p) => p.id === victim.place_id);
    await P.gw.store.deleteObjectData(up.object_id);
    for (let k = 0; k < 1; k++) await coord.auditAll();
    const after = await coord.load(up.object_id);
    const fresh = after.copies.find((c) => c.state === "healthy" && !reg.copies.some((x) => x.place_id === c.place_id));
    assert.ok(fresh, after.events.map((e) => e.what).join("; "));
    assert.equal((await ana.client.meta(net.places.find((p) => p.id === fresh.place_id), up.object_id)).seq, 2);
    // After the overlap the old key is refused, the new key works.
    await sleep(2700);
    await assert.rejects(oldSvc.meta(places[0], up.object_id), /Service signature refused/);
    assert.ok((await coord.auditAll()).every((x) => x.state === "healthy"));
    // The rotation sits in the witnessed log with an inclusion proof.
    const rl = await (await fetch(`http://127.0.0.1:${D.port}/v1/dir/rotations?service=audit`)).json();
    assert.equal(rl.items.length, 1);
    const it = rl.items[0], ck = rl.checkpoint.checkpoint.body;
    assert.ok(await verifyInclusion(await leafHash(canon(it.entry)), it.index, ck.size, it.proof.map(unb64), unb64(ck.root)));
    assert.equal(rl.checkpoint.cosigs.length, 1);
    // A forged rotation (signed by a stranger) is refused by places and the log.
    const x = sig.keygen(), y = sig.keygen();
    const forged = await makeRotation({ service: "audit", oldSk: x.secretKey, oldPub: x.publicKey, newSk: y.secretKey, newPub: y.publicKey });
    const svcNew = createClient({ tipId: "service", deviceSk: newK.secretKey, cert: null, service: true });
    await assert.rejects(svcNew.call(places[0], "POST", "/v1/vault/service-key", { rotation: forged }), /Rotation refused/);
    const lr = await fetch(`http://127.0.0.1:${D.port}/v1/dir/rotation`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ rotation: forged }) });
    assert.equal(lr.status, 400);
    // A replayed rotation is not appended twice.
    const again = await fetch(`http://127.0.0.1:${D.port}/v1/dir/rotation`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ rotation: r.rotation }) });
    assert.equal((await again.json()).duplicate, true);
    // The health check shows both keys and their windows.
    const h = await (await fetch(`${C.url}/v1/coord/health`)).json();
    assert.equal(h.sig_keys.length, 2); assert.equal(h.sig_keys[0].until, r.rotation.body.old_until);
  } finally { await coord.close(); await D.close(); await net.stop(); await rm(kdir, { recursive: true, force: true }); await rm(cdir, { recursive: true, force: true }); }
});

test("key log: witnesses and clients learn the new key from the log itself, refuse forged rotations, and refuse the old key after the overlap", async () => {
  const book = identityBook();
  const oldK = sig.keygen(), newK = sig.keygen(), wKey = sig.keygen();
  const witness = createWitness({ sk: wKey.secretKey, logPub: oldK.publicKey });
  const kdir = await mkdtemp(join(tmpdir(), "tip-vault-rot-kl-"));
  const D = await createDirectory({ dataDir: kdir, logSk: oldK.secretKey, logPub: oldK.publicKey, identity: book.resolver, witnesses: [witness], quiet: true });
  const url = `http://127.0.0.1:${D.port}`;
  try {
    const ana = await person(book, "tip://id/US-a930000000000001");
    const { vaultKeyEntry } = await import("../lib/keys.js");
    const publish = async (p, version) => { const e = await vaultKeyEntry({ tipId: p.tipId, identityPub: p.id.publicKey, identitySk: p.id.secretKey, kemPub: p.session.shareIdentity.pub, version, now: Date.now() }); return fetch(url + "/v1/dir/keys", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ entry: e }) }); };
    assert.equal((await publish(ana, 1)).status, 200);
    let saved = null;
    const client = createDirectoryClient({ url, logPub: oldK.publicKey, witnessPubs: [wKey.publicKey], onKeys: (k) => (saved = k) });
    await client.vaultKeyOf(ana.tipId, ana.id.publicKey);

    const r = await D.rotateKey({ newSk: newK.secretKey, newPub: newK.publicKey, overlapMs: 2000 });
    assert.ok(CKPT.verify(r.checkpoint, oldK.publicKey), "the checkpoint holding the rotation is signed by the old key");
    assert.equal((await publish(ana, 2)).status, 200);
    const now = (await (await fetch(url + "/v1/dir/checkpoint")).json());
    assert.ok(CKPT.verify(now.checkpoint, newK.publicKey), "later checkpoints are signed by the new key");
    assert.equal(now.cosigs.length, 1, "the witness learnt the new key and cosigned");
    assert.ok(witness.ring.at(Date.now()).some((p) => equal(p, newK.publicKey)));
    // The client learns it too, from the rotation inside the witnessed tree.
    const k = await client.vaultKeyOf(ana.tipId, ana.id.publicKey);
    assert.equal(k.version, 2); assert.ok(saved?.keys?.length === 2);
    // A fresh client that knows only the old key catches up the same way.
    const late = createDirectoryClient({ url, logPub: oldK.publicKey, witnessPubs: [wKey.publicKey] });
    assert.equal((await late.vaultKeyOf(ana.tipId, ana.id.publicKey)).version, 2);
    // A forged rotation outside the tree (wrong proof) teaches nothing.
    const evil = sig.keygen();
    const forgedRot = await makeRotation({ service: "keylog", oldSk: oldK.secretKey, oldPub: oldK.publicKey, newSk: evil.secretKey, newPub: evil.publicKey });
    const evilCk = CKPT.sign({ t: "tip-vault-checkpoint", v: 1, size: now.checkpoint.body.size, root: now.checkpoint.body.root, at: Date.now() }, evil.secretKey);
    const fresh = createDirectoryClient({ url, logPub: oldK.publicKey, witnessPubs: [wKey.publicKey] });
    await assert.rejects(fresh.acceptCheckpoint({ checkpoint: evilCk, cosigs: now.cosigs, rotations: [{ index: 0, entry: { kind: "rotation", rotation: forgedRot }, proof: [] }] }), /not signed by the key log/);
    await assert.rejects(witness.cosign({ checkpoint: evilCk, getProof: async () => [], rotations: [{ index: 0, entry: { kind: "rotation", rotation: forgedRot }, proof: [] }] }), /bad log signature/);
    // After the overlap, a checkpoint signed by the old key is refused.
    await sleep(2200);
    const stale = CKPT.sign({ t: "tip-vault-checkpoint", v: 1, size: now.checkpoint.body.size, root: now.checkpoint.body.root, at: Date.now() }, oldK.secretKey);
    const w = WIT.sign({ t: "tip-vault-witness", v: 1, size: stale.body.size, root: stale.body.root, at: Date.now() }, wKey.secretKey);
    await assert.rejects(client.acceptCheckpoint({ checkpoint: stale, cosigs: [w] }), /not signed by the key log/);
    await assert.rejects(witness.cosign({ checkpoint: stale, getProof: async () => [] }), /bad log signature/);
    // The log restarts with its saved ring and keeps signing with the new key it was given.
    await D.close();
    const D2 = await createDirectory({ dataDir: kdir, logSk: oldK.secretKey, logPub: oldK.publicKey, nextLog: { sk: newK.secretKey, pub: newK.publicKey }, identity: book.resolver, witnesses: [witness], quiet: true });
    assert.equal(D2.logRing.keys.length, 2);
    const e2 = await D2.append({ kind: "library", state: { body: { owner: "x" } } });
    assert.ok(CKPT.verify(e2.checkpoint, newK.publicKey)); assert.equal(e2.cosigs.length, 1);
    await D2.close();
  } finally { await rm(kdir, { recursive: true, force: true }); }
});
