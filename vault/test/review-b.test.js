// Regression tests for the outside protocol review "B" (findings CR-B-1 to CR-B-12), against
// the real services. Every server started here is closed in test.after.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit } from "../lib/client.js";
import * as S from "../lib/state.js";
import { kem, sig } from "../lib/pq.js";
import { change as CHANGE, headerHash } from "../lib/signed.js";
import { randomBytes, equal } from "../lib/util.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
const net = await startPlaces(2, book, { cfg: () => ({ auditPub: auditSig.publicKey }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, region: ["us-e", "us-w"][i], domain: ["a", "b"][i], org: ["a", "b"][i] }));
const coordDir = await mkdtemp(join(tmpdir(), "tip-vault-review-b-"));
const coord = await createCoordinator({ dataDir: coordDir, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, maxChangesPerDay: 20 });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
const cleanup = [async () => { await coord.close(); await net.stop(); await rm(coordDir, { recursive: true, force: true }); }];
test.after(async () => { for (const f of cleanup.reverse()) await f(); });

const rd = (b) => (x, y) => b.subarray(x, y);
const placeOf = (id) => net.places.find((p) => p.id === id);
const both = (p) => [p.session.owner, p.session.shareIdentity];
async function store(p, data, want = 1) {
  const up = await p.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [p.session.owner], meta: { name: "deed.pdf" } });
  const r = await p.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, want, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return { up, id: up.object_id, places: r.copies.map((c) => placeOf(c.place_id)) };
}
const add = (by, f, who) => by.client.addOwner({ coord: C, places: f.places, id: f.id, identity: both(by), ownerTipId: who.tipId, ownerKemPub: who.session.shareIdentity.pub });

const ana = await person(book, "tip://id/US-a910000000000001"); // creator
const ben = await person(book, "tip://id/US-b910000000000002"); // co-owner, taken over
const h1 = await person(book, "tip://id/US-c910000000000003");  // helper 1
const h2 = await person(book, "tip://id/US-d910000000000004");  // helper 2
const dan = await person(book, "tip://id/US-e910000000000005"); // reader
const eve = await person(book, "tip://id/US-f910000000000006"); // another co-owner Ana adds

test("CR-B-1: two helpers a taken-over co-owner added side by side cannot delete the creator's file", async () => {
  const f = await store(ana, randomBytes(5000), 2);
  await add(ana, f, ben);
  await add(ben, f, h1); await add(ben, f, h2);
  const rq = await h1.client.requestDelete({ coord: C, id: f.id });
  await assert.rejects(h2.client.approveDelete({ coord: C, id: f.id, requestSeq: rq.seq }), /brought/);
  assert.equal((await ana.client.status(C, f.id)).file.deleted, false);
  // Two owners the creator added herself are still independent.
  await add(ana, f, eve);
  await ben.client.cancelDelete({ coord: C, id: f.id });
  const rq2 = await ben.client.requestDelete({ coord: C, id: f.id });
  await eve.client.approveDelete({ coord: C, id: f.id, requestSeq: rq2.seq });
  assert.equal((await ana.client.status(C, f.id)).file.deleted, true);
});

test("CR-B-2: a header change that adds or removes no lock is refused and is never a removal", async () => {
  const f = await store(ana, randomBytes(5000), 1);
  await add(ana, f, ben);
  const mt = await ben.client.meta(f.places[0], f.id);
  await assert.rejects(ben.client.propose({ coord: C, id: f.id, ops: [{ op: "header", header_hash: await headerHash(mt.header) }], header: mt.header }), /add or remove a lock/);
  assert.equal(S.isRemovalOnly({ creator: ana.tipId }, { by: ben.tipId, ops: [{ op: "header", header_hash: "x" }] }), false);
  assert.equal(S.isRemovalOnly({ creator: ana.tipId }, { by: ben.tipId, ops: [{ op: "unshare", to: dan.tipId }, { op: "header", header_hash: "x" }] }), true);
});

test("CR-B-2: the end of the reserve is kept for the creator, so she can always remove an owner", async () => {
  const st0 = await S.initialState({ objectId: "objXXXXX", creator: ana.tipId, header: { stanzas: [] } });
  const owners = { ...st0.owners, [ben.tipId]: { added_by: ana.tipId, kind: "person", at: 1 }, [eve.tipId]: { added_by: ana.tipId, kind: "person", at: 1 } };
  const mk = (st, ops, by) => ({ change: CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: "objXXXXX", seq: st.seq + 1, prev: st.head, by: by.tipId, at: Date.now(), ops }, by.dev.secretKey) });
  const near = { ...st0, owners, seq: S.MAX_LOG + S.LOG_RESERVE - (S.CREATOR_RESERVE ?? 64) };
  await assert.rejects(S.apply(near, mk(near, [{ op: "remove-owner", to: eve.tipId }], ben), null, { headers: false }), /too many changes/);
  const r = await S.apply(near, mk(near, [{ op: "remove-owner", to: ben.tipId }], ana), null, { headers: false });
  assert.equal(r.state.seq, near.seq + 1);
});

test("CR-B-6: places and the audit service count history the same way; removals always reach a place; a lagging place is flagged", async () => {
  const data = randomBytes(4000);
  const f = await store(ana, data, 1); const P = f.places[0];
  await ana.client.share({ coord: C, places: [P], id: f.id, identity: ana.session.owner, recipientTipId: dan.tipId, recipientKemPub: dan.session.shareIdentity.pub });
  await add(ana, f, ben);
  // One count: the audit service's total is the place's own measure of what it holds.
  assert.equal((await coord.load(f.id)).log_bytes, S.logBytes ? S.logBytes((await P.gw.store.getMeta(f.id)).log) : JSON.stringify((await P.gw.store.getMeta(f.id)).log).length);
  // The place's history is over its cap (a place that miscounted, or a big history).
  const mt = await P.gw.store.getMeta(f.id); mt.log[0].pad = "x".repeat((S.MAX_LOG_BYTES + S.LOG_RESERVE_BYTES)); await P.gw.store.putMeta(f.id, mt);
  // A removal still reaches it, and the removed reader is refused there at once.
  await ana.client.unshare({ coord: C, places: [P], id: f.id, identity: ana.session.owner, recipientTipId: dan.tipId });
  await assert.rejects(dan.client.download({ place: P, id: f.id, identity: dan.session.shareIdentity }), /No such file/);
  // A change the place cannot take leaves it flagged as behind.
  await ana.client.share({ coord: C, places: [P], id: f.id, identity: ana.session.owner, recipientTipId: h1.tipId, recipientKemPub: h1.session.shareIdentity.pub });
  const copy = (await ana.client.status(C, f.id)).copies[0];
  assert.ok(copy.lagging, "the lagging place is flagged");
  assert.ok(copy.seq < (await ana.client.status(C, f.id)).seq);
});
