import test from "node:test";
import assert from "node:assert/strict";
import * as F from "../lib/format.js";
import * as K from "../lib/keys.js";
import * as M from "../lib/merkle.js";
import * as S from "../lib/signed.js";
import * as R from "../lib/request.js";
import * as T from "../lib/translog.js";
import { kem, sig } from "../lib/pq.js";
import { randomBytes, concat, b64, unb64, te, canon, sha256, equal } from "../lib/util.js";

const ownerKey = randomBytes(32);
const owner = await F.ownerRecipient(ownerKey);
const kp = kem.keygen(); const friend = { type: "xwing", pub: kp.publicKey, sk: kp.secretKey, kid: await F.kemKid(kp.publicKey) };
const kp2 = kem.keygen(); const stranger = { type: "xwing", pub: kp2.publicKey, sk: kp2.secretKey, kid: await F.kemKid(kp2.publicKey) };
const friendR = await F.kemRecipient(kp.publicKey);

// ---------- format
for (const n of [0, 1, 15, F.SEG_SMALL - 24, F.SEG_SMALL - 8, F.SEG_SMALL, F.SEG_SMALL + 1, 3 * F.SEG_SMALL + 12345]) {
  test(`round trip ${n} bytes for owner and friend`, async () => {
    const pt = randomBytes(n);
    const o = await F.sealBytes(pt, [owner, friendR]);
    assert.ok(equal(await F.openBytes(o, owner), pt));
    assert.ok(equal(await F.openBytes(o, friend), pt));
  });
}

test("plan: Padme rounding, 4 MiB segments above 1 GiB, stored size", () => {
  const p = F.plan(1_000_000); assert.equal(p.seg, F.SEG_SMALL); assert.equal(p.bodyLen, F.padme(1_000_008));
  assert.equal(F.plan(2 ** 31).seg, F.SEG_LARGE);
  assert.ok(F.plan(25e9).bodyLen - 25e9 < 25e9 * 0.012);
  assert.throws(() => F.plan(-1)); assert.throws(() => F.plan(1.5));
});

test("the header never shows the exact size", async () => {
  const o = await F.sealBytes(randomBytes(1_000_003), [owner]);
  assert.ok(!JSON.stringify(o.header).includes("1000003"));
});

test("a stranger cannot open; a copied kid does not help", async () => {
  const o = await F.sealBytes(randomBytes(100), [owner]);
  await assert.rejects(F.openBytes(o, stranger), /not a recipient/);
  await assert.rejects(F.openBytes(o, { ...stranger, kid: friend.kid }));
});

const tamper = {
  "flip a ciphertext byte": (o) => { o.segments[1][7] ^= 1; },
  "flip a tag byte": (o) => { const s = o.segments[0]; s[s.length - 1] ^= 1; },
  "swap two segments": (o) => { [o.segments[0], o.segments[1]] = [o.segments[1], o.segments[0]]; },
  "drop the last segment": (o) => { o.segments.pop(); },
  "append a segment": (o) => { o.segments.push(o.segments[0].slice()); },
  "truncate the last segment": (o) => { o.segments[2] = o.segments[2].subarray(0, o.segments[2].length - 1); },
  "change the suite": (o) => { o.header.suite = "tipv1-xwing-aes256gcm-4m"; o.header.seg = F.SEG_LARGE; },
  "change the file id": (o) => { o.header.fid = b64(randomBytes(16)); },
  "change the salt": (o) => { o.header.salt = b64(randomBytes(32)); },
  "change the commitment": (o) => { o.header.kc = b64(randomBytes(32)); },
  "remove a stanza": (o) => { o.header.stanzas = o.header.stanzas.slice(0, 1); },
  "add a stranger's stanza": (o) => { o.header.stanzas.push({ ...o.header.stanzas[1], kid: stranger.kid }); },
};
for (const [name, mut] of Object.entries(tamper)) {
  test(`tamper refused: ${name}`, async () => {
    const o = await F.sealBytes(randomBytes(2 * F.SEG_SMALL + 77), [owner, friendR]);
    mut(o);
    await assert.rejects(F.openBytes(o, owner));
  });
}

test("segments of another file cannot be spliced in", async () => {
  const a = await F.sealBytes(randomBytes(2 * F.SEG_SMALL), [owner]); const b = await F.sealBytes(randomBytes(2 * F.SEG_SMALL), [owner]);
  a.segments[0] = b.segments[0];
  await assert.rejects(F.openBytes(a, owner));
});

test("key commitment: a valid-looking stanza around another file key is refused", async () => {
  const o = await F.sealBytes(randomBytes(5000), [owner, friendR]);
  const ctx = await F.openHeader(o.header, owner);
  // A malicious sharer keeps the fixed core (and its commitment) but locks a different
  // file key for the friend and re-seals the header with that key, so the header seal
  // passes. Only the key commitment can catch this, at header open, before any segment.
  const otherKey = randomBytes(32);
  const fakeCtx = { header: { ...structuredClone(o.header), stanzas: [] }, fk: otherKey, salt: unb64(o.header.salt) };
  const bad = await F.rewriteStanzas(fakeCtx, { add: [friendR] });
  assert.equal(F.coreCanon(bad), F.coreCanon(o.header));
  await assert.rejects(F.openHeader(bad, friend), /key commitment mismatch/);
  F.wipeContext(ctx);
});

test("add and remove people without touching a segment", async () => {
  const pt = randomBytes(3 * F.SEG_SMALL + 9);
  const o = await F.sealBytes(pt, [owner]);
  const before = await Promise.all(o.segments.map((s) => sha256(s)));
  const ctx = await F.openHeader(o.header, owner);
  o.header = await F.rewriteStanzas(ctx, { add: [friendR] });
  assert.ok(equal(await F.openBytes(o, friend), pt));
  o.header = await F.rewriteStanzas(ctx, { removeKids: [friend.kid] });
  await assert.rejects(F.openBytes(o, friend), /not a recipient/);
  const after = await Promise.all(o.segments.map((s) => sha256(s)));
  assert.ok(before.every((h, i) => equal(h, after[i])));
  F.wipeContext(ctx);
});

test("friend re-locks symmetrically on first open, and the X-Wing stanza is removed", async () => {
  const pt = randomBytes(9000);
  const o = await F.sealBytes(pt, [owner, friendR]);
  const fctx = await F.openHeader(o.header, friend);
  const friendOwnKey = await F.ownerRecipient(randomBytes(32));
  o.header = await F.rewriteStanzas(fctx, { add: [friendOwnKey], removeKids: [friend.kid] });
  assert.ok(!o.header.stanzas.some((s) => s.t === "xwing"));
  assert.ok(equal(await F.openBytes(o, friendOwnKey), pt));
});

test("file record and thumbnail are private and padded", async () => {
  const o = await F.sealBytes(randomBytes(10), [owner]);
  const ctx = await F.openHeader(o.header, owner);
  const meta = { name: "Board minutes Q4.pdf", mime: "application/pdf", size: 380221, ctid: null };
  const rec = await F.sealRecord(ctx, meta);
  assert.ok(!rec.ct.includes("Board")); assert.deepEqual(await F.openRecord(ctx, rec), meta);
  const th = await F.sealThumb(ctx, randomBytes(1234)); assert.equal(th.length, 12 + 16384 + 16);
  assert.equal((await F.openThumb(ctx, th)).length, 1234);
  const th2 = th.slice(); th2[40] ^= 1; await assert.rejects(F.openThumb(ctx, th2));
});

test("no convergent encryption: the same file encrypts differently each time", async () => {
  const pt = randomBytes(4096);
  const a = await F.sealBytes(pt, [owner]), b = await F.sealBytes(pt, [owner]);
  assert.ok(!equal(a.segments[0], b.segments[0]));
});

// ---------- place seals and audits
test("place seals differ per copy, any one copy restores with the file key alone", async () => {
  const pt = randomBytes(3 * F.SEG_SMALL + 5);
  const o = await F.sealBytes(pt, [owner]);
  const ctx = await F.openHeader(o.header, owner);
  const copies = [];
  for (const slot of [0, 1, 2]) { const seal = await F.placeSealer(await F.placeKeyRaw(ctx, slot)); copies.push(await Promise.all(o.segments.map((s, i) => seal(i, s)))); }
  assert.ok(!equal(copies[0][0], copies[1][0]));
  const ctx2 = await F.openHeader(o.header, owner);
  const unseal = await F.placeSealer(await F.placeKeyRaw(ctx2, 2));
  const segs = await Promise.all(copies[2].map((s, i) => unseal(i, s)));
  assert.ok(equal(await F.openBytes({ header: o.header, segments: segs }, owner), pt));
});

test("audits: honest copy passes, a copy kept as hashes or with 1 percent lost is caught, another copy cannot answer", async () => {
  const o = await F.sealBytes(randomBytes(20 * F.SEG_SMALL), [owner]);
  const ctx = await F.openHeader(o.header, owner);
  const sealA = await F.placeSealer(await F.placeKeyRaw(ctx, 0)), sealB = await F.placeSealer(await F.placeKeyRaw(ctx, 1));
  const A = await Promise.all(o.segments.map((s, i) => sealA(i, s))), B = await Promise.all(o.segments.map((s, i) => sealB(i, s)));
  const blocksOf = (segs) => { const all = concat(...segs); const out = []; for (let i = 0; i < all.length; i += M.AUDIT_BLOCK) out.push(all.subarray(i, i + M.AUDIT_BLOCK)); return out; };
  const bA = blocksOf(A), bB = blocksOf(B);
  const lvA = await M.levelsFromLeaves(await M.leavesOfSegments(A)), rootA = await M.rootOf(lvA);
  const lvB = await M.levelsFromLeaves(await M.leavesOfSegments(B)), rootB = await M.rootOf(lvB);
  assert.equal(lvA[0].length, bA.length);
  let caughtLossy = 0;
  for (let day = 0; day < 60; day++) {
    const idx = await M.challenge(bA.length, 32, "day" + day);
    for (const i of idx) assert.ok(await M.verify(rootA, bA.length, i, bA[i], M.prove(lvA, i)));
    for (const i of idx) assert.ok(!(await M.verify(rootB, bB.length, i, bA[i], M.prove(lvA, i))), "copy A must not answer for copy B");
    if (idx.some((i) => i % 100 === 7)) caughtLossy++;
  }
  assert.ok(caughtLossy > 10);
  // block count is bound: same top hash with a different count fails
  assert.ok(!(await M.verify(rootA, bA.length + 1, 0, bA[0], M.prove(lvA, 0))));
});

// ---------- keys
test("recovery code: round trip, typo caught, look-alike letters forgiven, wrong length refused", async () => {
  const rc = await K.newRecoveryCode();
  assert.match(rc.text, /^([0-9A-Z]{4}-){13}[0-9A-F]{4}$/);
  assert.ok(equal(await K.parseRecoveryCode(rc.text.toLowerCase()), rc.raw));
  const flip = rc.text.slice(0, 5) + (rc.text[5] === "A" ? "B" : "A") + rc.text.slice(6);
  await assert.rejects(K.parseRecoveryCode(flip), /typo|never used/);
  await assert.rejects(K.parseRecoveryCode(rc.text.slice(0, 20)), /14 groups/);
});

test("account: any passkey or the code opens it; lost phone flow; no way to remove the last way in", async () => {
  const tip = "tip://id/US-0000000000000001";
  const phone = { id: "phone", prf: randomBytes(32) }, laptop = { id: "laptop", prf: randomBytes(32) };
  const rc = await K.newRecoveryCode();
  const { record, amk } = await K.createAccount(tip, { passkeys: [phone, laptop], recoveryRaw: rc.raw });
  const s1 = await K.sessionKeys(record, amk);
  const pt = randomBytes(70000);
  const obj = await F.sealBytes(pt, [s1.owner]);
  for (const way of [{ passkey: phone }, { passkey: laptop }, { recoveryRaw: rc.raw }]) {
    const a = await K.unlockAccount(record, way); const s = await K.sessionKeys(record, a);
    assert.ok(equal(await F.openBytes(obj, s.owner), pt));
  }
  await assert.rejects(K.unlockAccount(record, { passkey: { id: "phone", prf: randomBytes(32) } }));
  // phone lost: recover, add new phone, drop old phone
  const a = await K.unlockAccount(record, { recoveryRaw: await K.parseRecoveryCode(rc.text) });
  const newPhone = { id: "phone2", prf: randomBytes(32) };
  await K.addPasskey(record, a, newPhone); await K.removePasskey(record, "phone", a);
  assert.ok(K.verifyAccountRecord(record), "every change is signed again with the account key");
  await assert.rejects(K.unlockAccount(record, { passkey: phone }));
  const s2 = await K.sessionKeys(record, await K.unlockAccount(record, { passkey: newPhone }));
  assert.ok(equal(await F.openBytes(obj, s2.owner), pt));
  // the account record holds no plaintext secrets
  assert.ok(!JSON.stringify(record).includes(b64(a)));
});

test("device certificate: verifies with the right key, never as a plain TIP signature, expires after 12 hours", async () => {
  const id = sig.keygen(), dev = sig.keygen(), other = sig.keygen();
  const now = 1_800_000_000_000;
  const cert = await K.certifyDevice({ tipId: "tip://id/US-1", devicePub: dev.publicKey, identityPub: id.publicKey, identitySk: id.secretKey, now });
  assert.ok((await K.verifyDeviceCert(cert, id.publicKey, now + 1000)).ok);
  assert.ok(!(await K.verifyDeviceCert(cert, other.publicKey, now)).ok);
  assert.ok(!(await K.verifyDeviceCert(cert, id.publicKey, now + 13 * 3600e3)).ok);
  assert.ok(!sig.verifyPlain(unb64(cert.sig), te.encode(canon(cert.body)), id.publicKey), "must never verify with the empty TIP context");
  await assert.rejects(K.certifyDevice({ tipId: "x", devicePub: dev.publicKey, identityPub: id.publicKey, identitySk: id.secretKey, now, ttlMs: 13 * 3600e3 }));
  const forged = structuredClone(cert); forged.body.scope.push("tip-records");
  assert.ok(!(await K.verifyDeviceCert(forged, id.publicKey, now)).ok);
});

test("vault key entry is bound to the full identity key", async () => {
  const id = sig.keygen(), other = sig.keygen(), k = kem.keygen();
  const e = await K.vaultKeyEntry({ tipId: "tip://id/US-1", identityPub: id.publicKey, identitySk: id.secretKey, kemPub: k.publicKey, version: 1, now: 1 });
  assert.ok(await K.verifyVaultKeyEntry(e, id.publicKey));
  assert.ok(!(await K.verifyVaultKeyEntry(e, other.publicKey)));
});

// ---------- signed statements, requests, library freshness
test("signed statements: each context is separate; a change cannot pass as a receipt or an order", async () => {
  const k = sig.keygen();
  const g = S.change.sign({ t: "tip-vault-change", v: 1, object_id: "o", seq: 1, prev: "p", by: "x", at: 1, ops: [] }, k.secretKey);
  assert.ok(S.change.verify(g, k.publicKey));
  assert.ok(!S.receipt.verify({ body: { ...g.body, t: "tip-vault-receipt" }, sig: g.sig }, k.publicKey));
  assert.ok(!S.seqSig.verify({ body: { ...g.body, t: "tip-vault-seq" }, sig: g.sig }, k.publicKey));
  assert.throws(() => S.receipt.sign({ t: "tip-vault-change" }, k.secretKey));
});

test("requests: signature, time window, body binding", async () => {
  const d = sig.keygen(); const now = Date.now(); const body = te.encode('{"a":1}');
  const h = await R.signRequest({ method: "post", path: "/v1/vault/objects", body, deviceSk: d.secretKey, cert: { x: 1 }, now });
  assert.ok((await R.verifyRequestSig({ method: "POST", path: "/v1/vault/objects", body, headers: h, devicePub: d.publicKey, now })).ok);
  assert.ok(!(await R.verifyRequestSig({ method: "POST", path: "/v1/vault/objects", body: te.encode('{"a":2}'), headers: h, devicePub: d.publicKey, now })).ok);
  assert.ok(!(await R.verifyRequestSig({ method: "POST", path: "/v1/vault/other", body, headers: h, devicePub: d.publicKey, now })).ok);
  assert.ok(!(await R.verifyRequestSig({ method: "POST", path: "/v1/vault/objects", body, headers: h, devicePub: d.publicKey, now: now + 6 * 60e3 })).ok);
});

test("library: an old state is refused even when validly signed", async () => {
  const k = sig.keygen();
  const s5 = S.library.sign({ t: "tip-vault-library", v: 1, owner: "o", counter: 5, root: "r5", at: 1 }, k.secretKey);
  const s7 = S.library.sign({ t: "tip-vault-library", v: 1, owner: "o", counter: 7, root: "r7", at: 2 }, k.secretKey);
  let pinned = S.acceptLibrary(0, s7, S.library.verify(s7, k.publicKey));
  assert.equal(pinned, 7);
  assert.throws(() => S.acceptLibrary(pinned, s5, S.library.verify(s5, k.publicKey)), /stale/);
  const r1 = await S.libraryRoot([{ object_id: "b", header_hash: "x" }, { object_id: "a", header_hash: "y" }]);
  const r2 = await S.libraryRoot([{ object_id: "a", header_hash: "y" }, { object_id: "b", header_hash: "x" }]);
  assert.equal(r1, r2);
});

// ---------- transparency log
test("transparency log: inclusion and consistency proofs for every size up to 40", async () => {
  const leaves = []; for (let i = 0; i < 40; i++) leaves.push(await T.leafHash("entry " + i));
  for (let n = 1; n <= 40; n++) {
    const root = await T.mth(leaves.slice(0, n));
    for (let i = 0; i < n; i++) assert.ok(await T.verifyInclusion(leaves[i], i, n, await T.inclusionProof(leaves.slice(0, n), i), root), `incl ${i}/${n}`);
    for (let m = 1; m <= n; m++) {
      const old = await T.mth(leaves.slice(0, m));
      assert.ok(await T.verifyConsistency(m, n, old, root, await T.consistencyProof(leaves.slice(0, n), m)), `cons ${m}/${n}`);
    }
  }
  // a rewritten history fails consistency
  const forked = leaves.slice(0, 20); forked[5] = await T.leafHash("evil");
  const oldR = await T.mth(leaves.slice(0, 10)); const newR = await T.mth(forked);
  assert.ok(!(await T.verifyConsistency(10, 20, oldR, newR, await T.consistencyProof(forked, 10))));
});

test("published vectors still match (format has not drifted)", async () => {
  const { readFileSync } = await import("node:fs");
  const v = JSON.parse(readFileSync(new URL("../vectors/tipv1.json", import.meta.url)));
  const { createHash } = await import("node:crypto");
  for (const x of v.vectors) {
    const me = await F.ownerRecipient(unb64(x.owner_key));
    const ctx = await F.openHeader(x.header, me);
    assert.equal(b64(ctx.fk), x.file_key);
    assert.equal(await F.objectId(x.header), x.object_id);
    assert.deepEqual(await F.openRecord(ctx, x.record_v2), x.record_v2_meta);
    assert.equal(unb64(x.record_v2.ct).length, 1024 + 16);
  }
  assert.equal(v.receipt, 2); assert.equal(v.record, 2);
  assert.ok(equal(await K.parseRecoveryCode(v.recovery_code.text), unb64(v.recovery_code.raw)));
});
