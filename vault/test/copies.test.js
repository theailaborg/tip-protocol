// Two copies by default, the owner's choice of one (founder, 2026-12-15), and the operations
// switch for the second copy (founder, 2026-12-14).
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit } from "../lib/client.js";
import { kem, sig } from "../lib/pq.js";
import { copiesWanted, copyStatus, DEFAULT_COPIES } from "../lib/places.js";
import { randomBytes } from "../lib/util.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
const today = new Date().toISOString();
const LAYOUT = [
  { region: "us-e", domain: "lab-a", org: "lab", account: "acct-a", backup: { region: "us-w2", account: "acct-bk", lock_days: 30, restore_tested: today } },
  { region: "us-w", domain: "lab-b", org: "lab", account: "acct-b" },
  { region: "eu", domain: "p-eu", org: "p-eu", account: "acct-eu" },
];
const net = await startPlaces(3, book, { cfg: (i) => ({ auditPub: auditSig.publicKey, region: LAYOUT[i].region, domain: LAYOUT[i].domain }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, ...LAYOUT[i] }));
const coordDir = await mkdtemp(join(tmpdir(), "tip-vault-copies-"));
const OPS = "ops-token-for-tests";
const coord = await createCoordinator({ dataDir: coordDir, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, opsTokenSha256: createHash("sha256").update(OPS).digest("hex"), repairCopiesPerPass: 1 });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
test.after(async () => { await coord.close(); await net.stop(); await rm(coordDir, { recursive: true, force: true }); });
const rd = (buf) => (a, b) => buf.subarray(a, b);
const ana = await person(book, "tip://id/US-a900000000000001");
let oneCopy = [];

async function store(primary = 0, want) {
  const data = randomBytes(5_000);
  const up = await ana.client.upload({ place: net.places[primary], slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner] });
  return ana.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: `place-${primary}`, slot: 0 }, ...(want ? { want } : {}), seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, ana.tipId) });
}
const ops = (body) => fetch(`${C.url}/v1/coord/ops`, { method: body ? "POST" : "GET", headers: { "x-tip-vault-ops": OPS, "content-type": "application/json" }, body: body ? JSON.stringify(body) : undefined }).then(async (r) => ({ status: r.status, body: await r.json() }));

test("two copies is the default target, and owners cannot ask for more", async () => {
  assert.equal(DEFAULT_COPIES, 2);
  assert.equal(copiesWanted(undefined, placesCfg[1]), 2);
  assert.equal(copiesWanted(3, placesCfg[1]), 2, "capped at the service's target");
  const r = await store(0, 3);
  assert.equal(r.want, 2); assert.equal(r.copies.length, 2);
  assert.equal(r.copy_state.state, "kept"); assert.equal(r.copy_state.text, "Kept in 2 places"); assert.equal(r.copy_state.second_copy, "on");
  assert.equal(r.protected, "kept-2-places", "two places of one organization are kept, not protected");
  const h = await (await fetch(`${C.url}/v1/coord/health`)).json();
  assert.deepEqual(h.copies, { target: 2, second_copy: true, second_copy_off_for: [] });
});

test("the operations switch needs its token", async () => {
  const r = await fetch(`${C.url}/v1/coord/ops`, { method: "POST", headers: { "x-tip-vault-ops": "wrong" }, body: "{}" });
  assert.equal(r.status, 401);
  assert.equal((await ops({ standby: ["nowhere"] })).status, 400);
});

test("copy 2 off: files are kept in one place only where that place's backup qualifies, and the status says so", async () => {
  assert.equal((await ops({ second_copy: false })).body.second_copy, false);
  const one = await store(0);
  assert.equal(one.want, 1); assert.equal(one.copies.length, 1);
  assert.equal(one.copy_state.state, "kept-one-backed-up"); assert.equal(one.copy_state.text, "Kept in 1 place with a locked backup");
  assert.equal(one.copy_state.second_copy, "off"); assert.equal(one.copy_state.backup_locked, true);
  // A place without a qualifying backup still gets a second copy, whatever the switch says.
  const two = await store(1);
  assert.equal(two.want, 2); assert.equal(two.copies.length, 2); assert.equal(two.copy_state.text, "Kept in 2 places");
  // Switched off for one place only.
  assert.equal(copiesWanted(2, placesCfg[0], 2, Date.now(), { secondCopy: false }), 1);
  await ops({ second_copy: true, second_copy_off_for: ["place-0"] });
  const again = await store(0);
  assert.equal(again.want, 1);
  oneCopy = [one.object_id, again.object_id];
});

test("copy 2 back on: the audit service re-copies missing files, a limited number per pass", async () => {
  await ops({ second_copy: true, second_copy_off_for: [] });
  const ids = oneCopy;
  await coord.auditAll();
  const after1 = await Promise.all(ids.map((id) => coord.load(id)));
  assert.deepEqual(after1.map((o) => o.want), [2, 2]);
  assert.equal(after1.filter((o) => o.copies.length === 2).length, 1, "one copy per pass (repairCopiesPerPass: 1)");
  const waiting = after1.find((o) => o.copies.length === 1);
  assert.ok(waiting.repair_waiting); assert.equal(coord.summary(waiting).copy_state.state, "repairing");
  assert.equal(coord.summary(waiting).copy_state.text, "Kept in 1 place, making a second copy");
  await coord.auditAll();
  const after2 = await Promise.all(ids.map((id) => coord.load(id)));
  assert.ok(after2.every((o) => o.copies.length === 2 && !o.repair_waiting));
});

test("the owner may choose one place, with or without a backup, and the second-copy switch never adds a copy to it (founder, 2026-12-15)", async () => {
  assert.equal(copiesWanted(1, placesCfg[1]), 1, "a place without a backup");
  assert.equal(copiesWanted(1, placesCfg[0]), 1, "a place with a backup");
  const one = await store(1, 1);
  assert.equal(one.want, 1); assert.equal(one.copies.length, 1); assert.equal(one.copies[0].place_id, "place-1");
  assert.equal(one.copy_state.state, "kept"); assert.equal(one.copy_state.text, "Kept in 1 place");
  assert.equal(one.protected, "one-place");
  await ops({ second_copy: true, second_copy_off_for: [] });
  await coord.auditAll();
  const after = await coord.load(one.object_id);
  assert.equal(after.want, 1); assert.equal(after.copies.length, 1, "no second copy the owner did not ask for");
});

test("places on standby take no new copies", async () => {
  await ops({ standby: ["place-1"] });
  try {
    const r = await store(0);
    assert.deepEqual(r.copies.map((c) => c.place_id).sort(), ["place-0", "place-2"]);
    const h = await (await fetch(`${C.url}/v1/coord/health`)).json();
    assert.equal(h.places.find((p) => p.id === "place-1").standby, true);
  } finally { await ops({ standby: [] }); }
});

test("copy status is honest in every state", () => {
  const P = placesCfg;
  assert.equal(copyStatus({ copies: [], target: 2 }).state, "at-risk");
  assert.equal(copyStatus({ copies: [{ state: "late", place: P[1] }], target: 2 }).state, "checking");
  assert.deepEqual([copyStatus({ copies: [{ state: "healthy", place: P[1] }], target: 1 }).state, copyStatus({ copies: [{ state: "healthy", place: P[1] }], target: 1 }).text], ["kept", "Kept in 1 place"], "one place the owner chose");
  assert.equal(copyStatus({ copies: [{ state: "lost", place: P[1] }], target: 1 }).state, "at-risk");
  assert.equal(copyStatus({ copies: [{ state: "healthy", place: P[0] }, { state: "lost", place: P[1] }], target: 2 }).text, "Kept in 1 place, making a second copy");
  assert.equal(copyStatus({ copies: [{ state: "healthy", place: P[0] }], target: 1, secondCopy: false }).text, "Kept in 1 place with a locked backup");
});
