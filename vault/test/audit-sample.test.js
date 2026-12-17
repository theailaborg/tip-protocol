// Sampled, parallel daily audits: every copy at least once per cycle, a small random sample,
// bounded concurrency and a request budget per place (SPEC section 14a).
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit } from "../lib/client.js";
import { kem, sig } from "../lib/pq.js";
import { randomBytes } from "../lib/util.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
const LAYOUT = [{ region: "us-e", domain: "a", org: "a" }, { region: "eu", domain: "b", org: "b" }, { region: "in", domain: "c", org: "c" }];
const net = await startPlaces(3, book, { cfg: (i) => ({ auditPub: auditSig.publicKey, region: LAYOUT[i].region, domain: LAYOUT[i].domain }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, ...LAYOUT[i] }));
const coordDir = await mkdtemp(join(tmpdir(), "tip-vault-sample-"));
const DAY = 86400e3;
let offset = 0;
const settings = { auditCycleDays: 5, auditSampleRate: 0, auditConcurrency: 3, placeAuditRequestsPerDay: 1000 };
const coord = await createCoordinator({ dataDir: coordDir, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, now: () => Date.now() + offset, ...settings });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
test.after(async () => { await coord.close(); await net.stop(); await rm(coordDir, { recursive: true, force: true }); });
const ana = await person(book, "tip://id/US-a910000000000001");
const rd = (buf) => (a, b) => buf.subarray(a, b);

const ids = [];
for (let i = 0; i < 10; i++) {
  const data = randomBytes(3_000 + i);
  const up = await ana.client.upload({ place: net.places[i % 2], slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner] });
  await ana.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: `place-${i % 2}`, slot: 0 }, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, ana.tipId) });
  ids.push(up.object_id);
}
const copies = async () => (await Promise.all(ids.map((id) => coord.load(id)))).flatMap((o) => o.copies.map((c) => ({ id: o.object_id, ...c })));

test("each copy is audited once per cycle, spread over the days, and the daily count follows the sample", async () => {
  assert.equal((await copies()).length, 20);
  const seen = new Map(), perDay = [];
  for (let d = 1; d <= 5; d++) {
    offset = d * DAY;
    const rep = await coord.auditSample();
    perDay.push(coord.lastPass.audits);
    assert.ok(rep.every((r) => r.state === "healthy"));
    for (const r of rep) { const k = r.object_id + "|" + r.place_id; seen.set(k, (seen.get(k) ?? 0) + 1); }
  }
  assert.equal(seen.size, 20, "every copy was checked inside one cycle");
  assert.ok([...seen.values()].every((n) => n === 1), "and only once");
  assert.equal(perDay.reduce((a, b) => a + b, 0), 20);
  assert.ok(Math.max(...perDay) < 20, `spread over the cycle, not all on one day (${perDay})`);
  // A copy missed for a whole cycle is overdue and checked on the next pass whatever its day.
  const o = await coord.load(ids[0]); o.copies[0].last_audit = Date.now() + offset - 6 * DAY; await coord.save(o);
  assert.equal(coord.dueToday(o, o.copies[0]), "overdue");
});

test("the random sample adds copies on top of the rotation", async () => {
  const o = await coord.load(ids[1]); const c = o.copies[0];
  c.last_audit = Date.now() + offset;
  assert.equal(coord.dueToday(o, c), null, "audited today, not its day, no sample");
  const c2 = await createCoordinator({ dataDir: await mkdtemp(join(tmpdir(), "tip-vault-sample2-")), places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, now: () => Date.now() + offset, ...settings, auditSampleRate: 1 });
  try { assert.equal(c2.dueToday(o, c), "random"); } finally { await c2.close(); }
});

test("a place's daily request budget defers audits without counting them as misses", async () => {
  offset = 20 * DAY; // every copy is overdue
  const tight = await createCoordinator({ dataDir: coordDir, places: placesCfg.map((p) => ({ ...p, audit_requests_per_day: 2 })), sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, now: () => Date.now() + offset, ...settings });
  try {
    await tight.auditSample();
    const s = tight.lastPass;
    assert.ok(Object.values(s.requests).every((n) => n <= 2), JSON.stringify(s.requests));
    assert.ok(s.deferred > 0);
    assert.ok((await copies()).every((c) => c.state === "healthy" && !c.misses), "deferred copies are not late");
  } finally { await tight.close(); }
});

test("a bad copy is found on its day, then followed up daily until it is rebuilt", async () => {
  offset = 30 * DAY;
  for (const id of ids) { const o = await coord.load(id); for (const c of o.copies) c.last_audit = Date.now() + offset; await coord.save(o); }
  const o = await coord.load(ids[2]); const victim = o.copies.find((c) => c.place_id !== "place-0") ?? o.copies[1];
  const P = net.places.find((p) => p.id === victim.place_id);
  const n = (await P.gw.store.getMeta(ids[2])).n;
  for (let i = 0; i < n; i++) { const s = await P.gw.store.getSegment(ids[2], i); s[10] ^= 1; s[s.length - 20] ^= 1; await P.gw.store.putSegment(ids[2], i, s); }
  const states = [];
  for (let d = 1; d <= 8; d++) {
    offset = (30 + d) * DAY; await coord.auditSample();
    const c = (await coord.load(ids[2])).copies.find((x) => x.place_id === victim.place_id && x.slot === victim.slot);
    if (c.state !== (states[states.length - 1] ?? "healthy")) states.push(c.state);
    if (c.state === "lost") break;
  }
  assert.deepEqual(states, ["late", "suspect", "lost"]);
  const after = await coord.load(ids[2]);
  assert.equal(after.copies.filter((c) => c.state === "healthy").length, 2, "rebuilt elsewhere");
});
