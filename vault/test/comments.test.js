// Comments on a file (SPEC section 23): sealed under a key from the file key, signed by the
// author's device, kept and checked by the audit service, which never sees the text.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit, createClient } from "../lib/client.js";
import { createMembershipResolver } from "../server/membership.js";
import { noticeHash } from "../coordinator/repo.js";
import { kem, sig } from "../lib/pq.js";
import { comment as COMMENT } from "../lib/signed.js";
import { randomBytes, b64 } from "../lib/util.js";
import { cleanCommentText, checkCommentText, newCommentId } from "../lib/comments.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
const T0 = Date.now() - 3600e3;
// An organization's roster, as the TIP read replica would serve it; tests change it in place.
const roster = {};
const membership = createMembershipResolver({ rows: roster });
// The audit service's view of the roster, which a test can slow down.
let slowRoster = 0;
const coordMembership = { isEditor: async (...a) => { if (slowRoster) await new Promise((r) => setTimeout(r, slowRoster)); return membership.isEditor(...a); } };
const net = await startPlaces(2, book, { cfg: () => ({ auditPub: auditSig.publicKey, membership }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, region: ["us-e", "us-w"][i], domain: ["a", "b"][i], org: "lab", account: "acct-" + i }));
const dirs = [];
async function startCoord(extra = {}, dir = null) {
  const d = dir ?? await mkdtemp(join(tmpdir(), "tip-vault-comments-")); if (!dir) dirs.push(d);
  const c = await createCoordinator({ dataDir: d, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, ipPerMinute: 100000, commentPerMinute: 100000, commentReadPerMinute: 100000, membership: coordMembership, allowComments: true, ...extra });
  return { c, d, C: { url: `http://127.0.0.1:${c.port}`, aud: "audit" } };
}
const main = await startCoord();
const coord = main.c, C = main.C;
const extra = [];
test.after(async () => { await coord.close(); for (const c of extra) await c.close().catch(() => {}); await net.stop(); for (const d of dirs) await rm(d, { recursive: true, force: true }); });

const ana = await person(book, "tip://id/US-1a00000000000001");
const ben = await person(book, "tip://id/US-1b00000000000002");
const cat = await person(book, "tip://id/US-1c00000000000003");
const dan = await person(book, "tip://id/US-1d00000000000004");
const P = () => net.places.map((p) => ({ id: p.id, url: p.url }));
const me = (p) => [p.session.owner, p.session.shareIdentity];
const rd = (b) => (x, y) => b.subarray(x, y);
async function stored(p, CC = C) {
  const data = randomBytes(40_000);
  const up = await p.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [p.session.owner], meta: { name: "notes.txt", mime: "text/plain", size: data.length } });
  await p.client.call(CC, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, want: 2, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return up.object_id;
}
const shareTo = (by, id, who, CC = C) => by.client.share({ coord: CC, places: P(), id, identity: me(by), recipientTipId: who.tipId, recipientKemPub: who.session.shareIdentity.pub });
const say = (p, id, text, parent = null, CC = C) => p.client.addComment({ coord: CC, places: P(), id, identity: me(p), text, parent });
const list = (p, id, CC = C) => p.client.comments({ coord: CC, places: P(), id, identity: me(p) });
const raw = (p, id, CC = C, q = "") => p.client.call(CC, "GET", `/v1/coord/comments/${id}${q}`);
const refused = async (fn, re, status) => { await assert.rejects(fn, (e) => { if (re) assert.match(e.message, re); if (status) assert.equal(e.status, status); return true; }); };
// A signed statement sent straight to the audit service, for what a page would never send.
const post = (p, body, CC = C) => p.client.call(CC, "POST", "/v1/coord/comments", { statement: COMMENT.sign({ t: "tip-vault-comment", v: 1, by: p.tipId, at: Date.now(), ...body }, p.dev.secretKey) });

let fileId;
test("text is cleaned and checked on the device", () => {
  assert.equal(cleanCommentText("  hi\r\nthere\u0007\t "), "hi\nthere");
  assert.throws(() => checkCommentText(" \n\u0001 "), /needs some text/);
  assert.throws(() => checkCommentText("x".repeat(4001)), /at most 4,000/);
  assert.equal(checkCommentText("é".repeat(4000)).length, 4000);
});

test("the owner and a reader add, list and read comments; the server keeps no text", async () => {
  fileId = await stored(ana);
  await shareTo(ana, fileId, ben);
  const a = await say(ana, fileId, "  First draft, please check page 2.  ");
  assert.equal(a.by, ana.tipId); assert.equal(a.parent, null); assert.equal(a.removed_at, null); assert.ok(a.statement && a.device_cert);
  const b = await say(ben, fileId, "Page 2 looks right to me.", a.comment_id);
  assert.equal(b.parent, a.comment_id);
  for (const p of [ana, ben]) {
    const cs = await list(p, fileId);
    assert.deepEqual(cs.map((c) => [c.by, c.text, c.parent, c.verified, c.removed]), [[ana.tipId, "First draft, please check page 2.", null, true, false], [ben.tipId, "Page 2 looks right to me.", a.comment_id, true, false]]);
  }
  const rows = JSON.stringify(coord.repo.db.prepare("SELECT json FROM comments").all());
  assert.ok(!rows.includes("page 2") && !rows.includes("Page 2"));
  const r = await raw(ana, fileId);
  assert.equal(r.limits.per_file, 500); assert.equal(r.limits.per_person_per_day, 200); assert.equal(r.limits.live, 2);
});

test("someone the file is not shared with can neither read nor comment", async () => {
  await refused(() => raw(cat, fileId), /Unknown file/, 404);
  await refused(() => post(cat, { op: "add", comment_id: newCommentId(), object_id: fileId, parent: null, ct: b64(randomBytes(60)) }), /Unknown file/, 404);
  // Signed by one TIP-ID's device but claiming another.
  const forged = COMMENT.sign({ t: "tip-vault-comment", v: 1, op: "add", comment_id: newCommentId(), object_id: fileId, by: ana.tipId, at: Date.now(), parent: null, ct: b64(randomBytes(60)) }, cat.dev.secretKey);
  await refused(() => cat.client.call(C, "POST", "/v1/coord/comments", { statement: forged }), /signed by the person/, 403);
  // Dated far from now, or too large.
  await refused(() => ana.client.call(C, "POST", "/v1/coord/comments", { statement: COMMENT.sign({ t: "tip-vault-comment", v: 1, op: "add", comment_id: newCommentId(), object_id: fileId, by: ana.tipId, at: Date.now() - 3600e3, parent: null, ct: b64(randomBytes(60)) }, ana.dev.secretKey) }), /dated now/, 400);
  await refused(() => post(ana, { op: "add", comment_id: newCommentId(), object_id: fileId, parent: null, ct: b64(randomBytes(24 * 1024 + 1)) }), /too long/, 413);
});

test("a reader taken off the file can no longer comment or read comments", async () => {
  await shareTo(ana, fileId, dan);
  await say(dan, fileId, "Thanks for sharing.");
  await ana.client.unshare({ coord: C, places: P(), id: fileId, identity: me(ana), recipientTipId: dan.tipId });
  await refused(() => raw(dan, fileId), /Unknown file/, 404);
  await refused(() => post(dan, { op: "add", comment_id: newCommentId(), object_id: fileId, parent: null, ct: b64(randomBytes(60)) }), /Unknown file/, 404);
});

test("replies go one level deep, to a live comment on the same file", async () => {
  const top = await say(ana, fileId, "Thread start");
  const reply = await say(ben, fileId, "A reply", top.comment_id);
  await refused(() => say(ana, fileId, "A reply to a reply", reply.comment_id), /not a reply/, 400);
  await refused(() => say(ana, fileId, "Answering nothing", newCommentId()), /not there any more/, 404);
  const other = await stored(ana);
  await refused(() => say(ana, other, "Across files", top.comment_id), /not there any more/, 404);
  // A comment id is used once.
  await refused(() => post(ana, { op: "add", comment_id: top.comment_id, object_id: fileId, parent: null, ct: b64(randomBytes(60)) }), /taken/, 409);
});

test("the author removes their own; an owner removes anyone's; a reader cannot remove another's", async () => {
  const mine = await say(ben, fileId, "Typo, ignore");
  const theirs = await say(ana, fileId, "Owner note");
  const bens = await say(ben, fileId, "Ben's note");
  await refused(() => ben.client.removeComment({ coord: C, objectId: fileId, commentId: theirs.comment_id }), /Only the person who wrote/, 403);
  await refused(() => cat.client.removeComment({ coord: C, objectId: fileId, commentId: theirs.comment_id }), /Only the person who wrote/, 403);
  const r1 = await ben.client.removeComment({ coord: C, objectId: fileId, commentId: mine.comment_id });
  assert.equal(r1.removed_by, ben.tipId); assert.ok(r1.removed_at); assert.equal(r1.statement, undefined); assert.equal(r1.device_cert, null);
  const r2 = await ana.client.removeComment({ coord: C, objectId: fileId, commentId: bens.comment_id });
  assert.equal(r2.removed_by, ana.tipId);
  // Again changes nothing; the wrong file is unknown.
  assert.equal((await ana.client.removeComment({ coord: C, objectId: fileId, commentId: bens.comment_id })).removed_by, ana.tipId);
  await refused(() => ana.client.removeComment({ coord: C, objectId: "nope", commentId: bens.comment_id }), /Unknown comment/, 404);
  // Live comments only, unless tombstones are asked for.
  assert.ok(!(await list(ana, fileId)).some((c) => c.comment_id === mine.comment_id));
  const cs = await ana.client.comments({ coord: C, places: P(), id: fileId, identity: me(ana), includeRemoved: true });
  const gone = cs.find((c) => c.comment_id === mine.comment_id);
  assert.deepEqual([gone.removed, gone.text, gone.verified], [true, null, false]);
  // Removing a thread's first comment takes its replies with it.
  const top = await say(ana, fileId, "Thread to close");
  const rep = await say(ben, fileId, "Reply in it", top.comment_id);
  await ana.client.removeComment({ coord: C, objectId: fileId, commentId: top.comment_id });
  const after = await raw(ben, fileId, C, "?removed=1");
  const rr = after.comments.find((c) => c.comment_id === rep.comment_id);
  assert.equal(rr.removed_by, ana.tipId); assert.equal(rr.statement, undefined);
  await refused(() => say(ben, fileId, "Late reply", top.comment_id), /not there any more/, 404);
});

test("a changed text, a forged author or a changed reply shows as not verified, never thrown", async () => {
  const id = await stored(ana);
  await shareTo(ana, id, ben);
  const a = await say(ana, id, "Original words");
  const b = await say(ben, id, "Ben's words");
  const c = await say(ben, id, "Other words");
  // A signed comment whose sealed text was not made with the file's key.
  const junk = await post(ben, { op: "add", comment_id: newCommentId(), object_id: id, parent: null, ct: b64(randomBytes(80)) });
  const edit = (cid, fn) => { const r = coord.repo.comments.get(cid); fn(r); coord.repo.comments.put(r); };
  // The service changes the sealed text: the signature no longer holds.
  edit(a.comment_id, (r) => { const ct = r.statement.body.ct; r.statement.body.ct = ct.slice(0, 20) + (ct[20] === "A" ? "B" : "A") + ct.slice(21); });
  // The service says ana wrote ben's comment.
  edit(b.comment_id, (r) => { r.by = ana.tipId; });
  // The service makes a comment look like a reply.
  edit(c.comment_id, (r) => { r.parent = a.comment_id; });
  const cs = await list(ana, id);
  const v = Object.fromEntries(cs.map((x) => [x.comment_id, x]));
  for (const k of [a.comment_id, b.comment_id, c.comment_id, junk.comment_id]) { assert.equal(v[k].verified, false); assert.equal(v[k].text, null); }
});

test("other people on the file get one notice per commenter, replaced by the newest; no notice to oneself", async () => {
  const id = await stored(ana);
  await shareTo(ana, id, ben); await shareTo(ana, id, dan);
  await say(ben, id, "one");
  const second = await say(ben, id, "two");
  const forAna = (await coord.notices(ana.tipId)).filter((n) => n.kind === "comment" && n.object_id === id);
  assert.equal(forAna.length, 1);
  assert.deepEqual(forAna[0], { id: `vault-comment:${id}:${ben.tipId}`, kind: "comment", object_id: id, by: ben.tipId, about: null, at: second.at, comment_id: second.comment_id });
  assert.equal((await coord.notices(dan.tipId)).filter((n) => n.kind === "comment" && n.object_id === id).length, 1);
  assert.equal((await coord.notices(ben.tipId)).filter((n) => n.kind === "comment" && n.object_id === id).length, 0);
  await say(ana, id, "three");
  const forBen = (await coord.notices(ben.tipId)).filter((n) => n.kind === "comment" && n.object_id === id);
  assert.deepEqual(forBen.map((n) => n.by), [ana.tipId]);
  assert.equal((await coord.notices(dan.tipId)).filter((n) => n.kind === "comment" && n.object_id === id).length, 2);
});

test("a file deleted for good takes its comments with it", async () => {
  const id = await stored(ana);
  await say(ana, id, "Soon gone");
  assert.equal(coord.repo.comments.allForObject(id), 1);
  const res = await ana.client.remove({ places: P(), id });
  await ana.client.call(C, "POST", `/v1/coord/objects/${id}/delete`, { tombstone: res.tombstone });
  assert.equal(coord.repo.comments.allForObject(id), 0);
  await refused(() => raw(ana, id), /Unknown file/, 404);
  await refused(() => say(ana, id, "Too late"), null);
});

test("a file in Trash takes no new comments", async () => {
  const id = await stored(ana);
  await ana.client.trash({ coord: C, id });
  await refused(() => post(ana, { op: "add", comment_id: newCommentId(), object_id: id, parent: null, ct: b64(randomBytes(60)) }), /Trash/, 409);
});

test("limits per file and per person a day; the switch stops adding but not removing", async () => {
  const s = await startCoord({ commentsPerFile: 3, commentsPerDay: 5 }); extra.push(s.c);
  const f1 = await stored(ana, s.C), f2 = await stored(ana, s.C);
  const made = [];
  for (let i = 0; i < 3; i++) made.push(await say(ana, f1, "c" + i, null, s.C));
  await refused(() => say(ana, f1, "c3", null, s.C), /as many comments as it can take/, 429);
  await ana.client.removeComment({ coord: s.C, objectId: f1, commentId: made[0].comment_id });
  await say(ana, f1, "c3", null, s.C);
  await say(ana, f2, "d0", null, s.C);
  await refused(() => say(ana, f2, "d1", null, s.C), /today/, 429);
  // Deleting the file does not give the day's comments back.
  const res = await ana.client.remove({ places: P(), id: f2 });
  await ana.client.call(s.C, "POST", `/v1/coord/objects/${f2}/delete`, { tombstone: res.tombstone });
  const f3 = await stored(ana, s.C);
  await refused(() => say(ana, f3, "e0", null, s.C), /today/, 429);
  await s.c.close(); extra.length = 0;
  // Switched off at start: no new comment, while the author can still remove one.
  const off = await startCoord({ allowComments: false }, s.d); extra.push(off.c);
  assert.equal((await (await fetch(off.C.url + "/v1/coord/health")).json()).features.comments, false);
  assert.equal((await (await fetch(C.url + "/v1/coord/health")).json()).features.comments, true);
  await refused(() => post(ana, { op: "add", comment_id: newCommentId(), object_id: f2, parent: null, ct: b64(randomBytes(60)) }, off.C), /switched off/, 403);
  const r = await ana.client.removeComment({ coord: off.C, objectId: f1, commentId: made[1].comment_id });
  assert.equal(r.removed_by, ana.tipId);
  assert.equal((await raw(ana, f1, off.C)).comments.length, 2);
  assert.equal((await raw(ana, f1, off.C, "?removed=1")).comments.length, 4);
});

test("removed comments never block new ones; the oldest tombstones go past the cap", async () => {
  const s = await startCoord({ commentsPerFile: 3, commentTombstonesPerFile: 2 }); extra.push(s.c);
  try {
    const f = await stored(ana, s.C);
    for (let round = 0; round < 3; round++) {
      const made = [];
      for (let i = 0; i < 3; i++) made.push(await say(ana, f, `r${round}c${i}`, null, s.C));
      for (const c of made) await ana.client.removeComment({ coord: s.C, objectId: f, commentId: c.comment_id });
      assert.equal(s.c.repo.comments.liveForObject(f), 0);
      assert.equal(s.c.repo.comments.removedForObject(f), 2);
    }
    assert.equal((await raw(ana, f, s.C)).comments.length, 0);
    const left = await raw(ana, f, s.C, "?removed=1");
    assert.equal(left.comments.length, 2);
    assert.ok(left.comments.every((c) => c.removed_at && c.statement === undefined && c.device_cert === null));
  } finally { await s.c.close(); extra.splice(extra.indexOf(s.c), 1); }
});

test("a comment is never stored for a file deleted at the same moment", async () => {
  const id = await stored(ana);
  await say(ana, id, "before");
  const res = await ana.client.remove({ places: P(), id });
  const sends = Array.from({ length: 6 }, () => post(ana, { op: "add", comment_id: newCommentId(), object_id: id, parent: null, ct: b64(randomBytes(60)) }).catch(() => null));
  await Promise.all([ana.client.call(C, "POST", `/v1/coord/objects/${id}/delete`, { tombstone: res.tombstone }), ...sends]);
  assert.equal(coord.repo.comments.allForObject(id), 0);
});

test("pages of comments, newest window first, oldest first within it, with a cursor", async () => {
  const id = await stored(ana);
  for (let i = 0; i < 5; i++) await say(ana, id, "p" + i);
  const a = await ana.client.comments({ coord: C, places: P(), id, identity: me(ana), limit: 2 });
  assert.deepEqual(a.map((c) => c.text), ["p3", "p4"]); assert.equal(a.more, true); assert.ok(a.before);
  const b = await ana.client.comments({ coord: C, places: P(), id, identity: me(ana), limit: 2, before: a.before });
  assert.deepEqual(b.map((c) => c.text), ["p1", "p2"]); assert.equal(b.more, true);
  const c = await ana.client.comments({ coord: C, places: P(), id, identity: me(ana), limit: 2, before: b.before });
  assert.deepEqual(c.map((x) => x.text), ["p0"]); assert.equal(c.more, false); assert.equal(c.before, null);
  const all = await list(ana, id);
  assert.equal(all.length, 5); assert.equal(all.more, false);
  await refused(() => ana.client.call(C, "GET", `/v1/coord/comments/${id}?before=nope`), /Bad cursor/, 400);
  // The status the page reads, and counts for many files, say how many there are.
  assert.equal((await ana.client.status(C, id)).comments, 5);
  const empty = await stored(ana);
  assert.deepEqual(await ana.client.commentCounts({ coord: C, ids: [id, empty, "unknown"] }), { [id]: 5, [empty]: 0 });
  assert.deepEqual(await cat.client.commentCounts({ coord: C, ids: [id] }), {});
});

test("a place that fails is skipped for the next; the key valid at each comment's time is looked up", async () => {
  const id = await stored(ana);
  const dead = { id: "dead", url: "http://127.0.0.1:1" };
  await ana.client.addComment({ coord: C, places: [dead, ...P()], id, identity: me(ana), text: "via the second place" });
  for (let i = 0; i < 29; i++) await say(ana, id, "n" + i);
  let lookups = 0;
  const counting = createClient({ tipId: ana.tipId, deviceSk: ana.dev.secretKey, cert: ana.cert, keyOf: (t, at) => { lookups++; return book.resolver.at(t, at); } });
  const cs = await counting.comments({ coord: C, places: [dead, ...P()], id, identity: me(ana) });
  assert.equal(cs.length, 30); assert.ok(cs.every((c) => c.verified)); assert.equal(cs[0].text, "via the second place");
  // One lookup for the file's receipt, then one per comment, as without a cache.
  assert.equal(lookups, 31);
});

test("editors take part only while on the team; an organization's TIP-ID and people who blocked the author get no notice", async () => {
  const org = await person(book, "tip://id/US-0e00000000000005");
  const ed = await person(book, "tip://id/US-ed00000000000006");
  roster[org.tipId] = [{ member_tip_id: ed.tipId, roles: ["editor"], accepted_at: T0, removed_at: null }];
  const id = await stored(ana);
  await ana.client.addOwner({ coord: C, places: P(), id, identity: me(ana), ownerTipId: org.tipId, kind: "org", ownerKemPub: org.session.shareIdentity.pub });
  await org.client.teamLock({ coord: C, places: P(), id, identity: me(org), org: org.tipId, editorTipId: ed.tipId, editorKemPub: ed.session.shareIdentity.pub });
  await shareTo(ana, id, ben);
  const ofFile = async (p) => (await coord.notices(p.tipId)).filter((n) => n.kind === "comment" && n.object_id === id);
  await say(ed, id, "Editor here");
  assert.equal((await list(ana, id))[0].by, ed.tipId);
  await say(ana, id, "Owner here");
  assert.equal((await ofFile(org)).length, 0);
  assert.deepEqual((await ofFile(ed)).map((n) => n.by), [ana.tipId]);
  // Ben blocks Ana: her next comment tells everyone else, not him.
  await ben.client.call(C, "POST", "/v1/coord/sharing", { block: ana.tipId });
  const before = (await ofFile(ben)).length;
  await say(ana, id, "Second note");
  assert.equal((await ofFile(ben)).length, before);
  // Ed leaves the team: no more posting, reading or notices, though his lock is still in the history.
  roster[org.tipId][0].removed_at = Date.now() - 1;
  try {
    await refused(() => post(ed, { op: "add", comment_id: newCommentId(), object_id: id, parent: null, ct: b64(randomBytes(60)) }), /Unknown file/, 404);
    await refused(() => raw(ed, id), /Unknown file/, 404);
    await refused(() => raw(ed, id, C, "?removed=1"), /Unknown file/, 404);
    const edBefore = (await ofFile(ed)).length;
    await say(ben, id, "Reader note");
    assert.equal((await ofFile(ed)).length, edBefore);
  } finally { roster[org.tipId][0].removed_at = null; }
});

test("a page holds live comments; removed ones newer than them never crowd it out", async () => {
  const id = await stored(ana);
  for (let i = 0; i < 3; i++) await say(ana, id, "live" + i);
  const later = [];
  for (let i = 0; i < 3; i++) later.push(await say(ana, id, "gone" + i));
  for (const c of later) await ana.client.removeComment({ coord: C, objectId: id, commentId: c.comment_id });
  const a = await ana.client.comments({ coord: C, places: P(), id, identity: me(ana), limit: 2 });
  assert.deepEqual(a.map((c) => c.text), ["live1", "live2"]); assert.equal(a.more, true);
  const b = await ana.client.comments({ coord: C, places: P(), id, identity: me(ana), limit: 2, before: a.before });
  assert.deepEqual(b.map((c) => c.text), ["live0"]); assert.equal(b.more, false);
  const t = await ana.client.comments({ coord: C, places: P(), id, identity: me(ana), limit: 2, includeRemoved: true });
  assert.ok(t.every((c) => c.removed)); assert.equal(t.more, true);
});

test("comment notices are dropped before any other notice, from one sender and from a full list", async () => {
  const rec = await person(book, "tip://id/US-5e00000000000010");
  const id = await stored(rec);
  await shareTo(rec, id, ben);
  const put = (list) => coord.repo.docs.put("notices-h", noticeHash(rec.tipId), list);
  const n = (i, kind, by, extra = {}) => ({ id: `t:${kind}:${by}:${i}`, kind, object_id: "f" + i, by, about: null, at: i, ...extra });
  // Ben's 20 notices to rec: his deletion request is the oldest.
  put([...Array.from({ length: 19 }, (_, i) => n(100 - i, "comment", ben.tipId)), n(1, "delete_requested", ben.tipId)]);
  await say(ben, id, "Twentieth from Ben");
  let list = await coord.notices(rec.tipId);
  assert.ok(list.some((x) => x.kind === "delete_requested"));
  assert.equal(list.filter((x) => x.by === ben.tipId).length, 20);
  assert.equal(list[0].kind, "comment"); assert.equal(list[0].object_id, id);
  // A full list of 200: the oldest is a restore request; comments from many people fill the rest.
  put([...Array.from({ length: 199 }, (_, i) => n(1000 - i, "comment", `tip://id/US-${String(i % 15).padStart(2, "0")}00000000000099`)), n(2, "restore_requested", "tip://id/US-7700000000000077")]);
  await say(ben, id, "One more");
  list = await coord.notices(rec.tipId);
  assert.equal(list.length, 200);
  assert.ok(list.some((x) => x.kind === "restore_requested"));
});

test("a TIP-ID key change inside a certificate's window is checked as without the cache", async () => {
  const rot = await person(book, "tip://id/US-7000000000000011");
  const id = await stored(ana);
  await shareTo(ana, id, rot);
  const first = await say(rot, id, "Before the key change");
  // Dated a minute ahead, so it falls after the key change below, inside the same device certificate.
  const real = Date.now;
  Date.now = () => real() + 60e3;
  let second; try { second = await say(rot, id, "After the key change"); } finally { Date.now = real; }
  book.rotate(rot.tipId);
  const cs = await list(ana, id);
  const v = Object.fromEntries(cs.map((c) => [c.comment_id, c]));
  assert.equal(v[first.comment_id].verified, true); assert.equal(v[first.comment_id].text, "Before the key change");
  // The device certificate was signed by the old key, which no longer holds at the second comment's time.
  assert.equal(v[second.comment_id].verified, false); assert.equal(v[second.comment_id].text, null);
});

test("a slow roster check never holds the file's lock against an owner's change", async () => {
  const org = await person(book, "tip://id/US-0e00000000000012");
  const ed = await person(book, "tip://id/US-ed00000000000013");
  roster[org.tipId] = [{ member_tip_id: ed.tipId, roles: ["editor"], accepted_at: T0, removed_at: null }];
  const id = await stored(ana);
  await ana.client.addOwner({ coord: C, places: P(), id, identity: me(ana), ownerTipId: org.tipId, kind: "org", ownerKemPub: org.session.shareIdentity.pub });
  await org.client.teamLock({ coord: C, places: P(), id, identity: me(org), org: org.tipId, editorTipId: ed.tipId, editorKemPub: ed.session.shareIdentity.pub });
  const ms = 1200;
  slowRoster = ms;
  try {
    const pending = say(ed, id, "Slow roster");
    await new Promise((r) => setTimeout(r, 150));
    const t0 = Date.now();
    await shareTo(ana, id, cat);
    const took = Date.now() - t0;
    await pending;
    // The share waits for its own roster check (its notices), never also for the comment's.
    assert.ok(took < 2 * ms - 200, `the share took ${took} ms`);
  } finally { slowRoster = 0; }
});

test("comments of files deleted while an earlier release ran are swept at start", async () => {
  const s = await startCoord(); extra.push(s.c);
  const live = await stored(ana, s.C), dead = await stored(ana, s.C);
  await say(ana, live, "stays", null, s.C);
  await say(ana, dead, "goes", null, s.C);
  // What an earlier release does: the file is deleted for good, its comments untouched.
  const o = s.c.repo.objects.get(dead); o.tombstoned = true; s.c.repo.objects.put(o);
  s.c.repo.comments.put({ id: newCommentId(), object_id: "no-such-file", by: ana.tipId, at: Date.now(), parent: null, statement: null, device_cert: null, removed_at: null, removed_by: null });
  assert.equal(s.c.repo.comments.allForObject(dead), 1);
  await s.c.close(); extra.splice(extra.indexOf(s.c), 1);
  const again = await startCoord({}, s.d); extra.push(again.c);
  assert.equal(again.c.repo.comments.allForObject(dead), 0);
  assert.equal(again.c.repo.comments.allForObject("no-such-file"), 0);
  assert.equal(again.c.repo.comments.allForObject(live), 1);
});
