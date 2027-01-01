// Library fixes found while wiring the VP page: key log rate limits, shared files after a key
// rotation, and setup that can be resumed after the key log failed.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createDirectory, createWitness } from "../directory/directory.js";
import { createDirectoryClient, setupStatus, publishVaultKey } from "../lib/directory-client.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit, checkSharedFile } from "../lib/client.js";
import * as K from "../lib/keys.js";
import { sig, kem } from "../lib/pq.js";
import { randomBytes } from "../lib/util.js";

test("key log: reads and writes are counted apart, with more room for reads", async () => {
  const book = identityBook(); const logKey = sig.keygen();
  const dir = await mkdtemp(join(tmpdir(), "tip-vault-rl-"));
  const at = Date.now(); // the clock stands still, so no new minute starts in the middle of the count
  const D = await createDirectory({ dataDir: dir, logSk: logKey.secretKey, identity: book.resolver, quiet: true, postPerMinute: 3, now: () => at });
  const url = `http://127.0.0.1:${D.port}`;
  try {
    for (let i = 0; i < 3; i++) assert.notEqual((await fetch(url + "/v1/dir/keys", { method: "POST", body: "{}" })).status, 429);
    for (let i = 0; i < 60; i++) assert.equal((await fetch(url + "/v1/dir/checkpoint")).status, 200, "reads are not used up by writes");
    assert.equal((await fetch(url + "/v1/dir/keys", { method: "POST", body: "{}" })).status, 429, "writes have their own limit");
  } finally { await D.close(); await rm(dir, { recursive: true, force: true }); }
});

test("a file shared before its creator rotated their TIP-ID key still checks out", async () => {
  const book = identityBook(); const auditSig = sig.keygen(), auditKem = kem.keygen();
  const net = await startPlaces(2, book, { cfg: (i) => ({ auditPub: auditSig.publicKey, region: ["a", "b"][i], domain: ["a", "b"][i] }) });
  const cdir = await mkdtemp(join(tmpdir(), "tip-vault-lib-"));
  const coord = await createCoordinator({ dataDir: cdir, places: net.places.map((p, i) => ({ id: p.id, url: p.url, region: ["a", "b"][i], domain: ["a", "b"][i] })), sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true });
  const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
  try {
    const ana = await person(book, "tip://id/US-a960000000000001"), ben = await person(book, "tip://id/US-b960000000000002");
    const data = randomBytes(9_000);
    const up = await ana.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: (a, b) => data.subarray(a, b), recipients: [ana.session.owner] });
    const r = await ana.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, ana.tipId) });
    const places = r.copies.map((c) => net.places.find((p) => p.id === c.place_id));
    await ana.client.share({ coord: C, places, id: up.object_id, identity: ana.session.owner, recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });
    const mt = await ben.client.meta(places[0], up.object_id);
    assert.equal(await checkSharedFile(mt, book.resolver.at, ben.tipId, auditSig.publicKey), true);
    await new Promise((res) => setTimeout(res, 5));
    book.rotate(ana.tipId);
    assert.equal(await checkSharedFile(mt, book.resolver.at, ben.tipId, auditSig.publicKey), true, "checked with the key valid when it was stored and shared");
    // A current-key-only lookup (the old behaviour) would have refused it.
    assert.equal(await checkSharedFile(mt, (tip) => book.resolver(tip), ben.tipId, auditSig.publicKey), false);
  } finally { await coord.close(); await net.stop(); await rm(cdir, { recursive: true, force: true }); }
});

test("setup can be resumed: account saved, key log down, then the key-log step finishes on its own", async () => {
  const book = identityBook(); const logKey = sig.keygen(), wKey = sig.keygen();
  const dir = await mkdtemp(join(tmpdir(), "tip-vault-setup-"));
  const D = await createDirectory({ dataDir: dir, logSk: logKey.secretKey, identity: book.resolver, witnesses: [createWitness({ sk: wKey.secretKey, logPub: logKey.publicKey })], quiet: true });
  const url = `http://127.0.0.1:${D.port}`;
  try {
    const ana = await person(book, "tip://id/US-a970000000000001");
    const dirc = createDirectoryClient({ url, logPub: logKey.publicKey, witnessPubs: [wKey.publicKey] });
    const args = { dir: dirc, tipId: ana.tipId, identityPub: ana.id.publicKey, deviceSk: ana.dev.secretKey, cert: ana.cert, kemPub: ana.session.shareIdentity.pub, vaultKeyEntry: K.vaultKeyEntry, retries: 1, retryMs: 5 };
    // The account record is saved at places; the key log is unreachable.
    await assert.rejects(publishVaultKey({ ...args, url: "http://127.0.0.1:1" }));
    assert.equal((await setupStatus({ records: [], dir: dirc, tipId: ana.tipId, identityPub: ana.id.publicKey })).state, "none");
    const half = await setupStatus({ records: [ana.record], dir: dirc, tipId: ana.tipId, identityPub: ana.id.publicKey, pinnedAcctPub: ana.record.acct_pub });
    assert.equal(half.state, "half-done"); assert.equal(half.record.acct_pub, ana.record.acct_pub);
    // The page finishes the key-log step instead of offering setup again.
    const r = await publishVaultKey({ ...args, url });
    assert.deepEqual([r.published, r.version], [true, 1]);
    assert.equal((await setupStatus({ records: [ana.record], dir: dirc, tipId: ana.tipId, identityPub: ana.id.publicKey })).state, "done");
    assert.equal((await publishVaultKey({ ...args, url })).published, false, "running it again does nothing");
  } finally { await D.close(); await rm(dir, { recursive: true, force: true }); }
});
