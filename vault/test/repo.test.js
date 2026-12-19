// The audit service's indexed store (coordinator/repo.js): the old JSON files import once, the
// records survive a restart, and the questions requests ask stay fast with many files.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, mkdir, writeFile, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { openRepo, exportLegacy } from "../coordinator/repo.js";

const tmp = () => mkdtemp(join(tmpdir(), "tip-vault-repo-"));
const obj = (i, owner, extra = {}) => ({ object_id: "obj" + String(i).padStart(8, "0"), owner, tombstoned: false, copies: [], state: { seq: 0 }, ...extra });

test("the JSON files of earlier versions import once, and nothing is lost on restart", async () => {
  const dir = await tmp();
  try {
    await mkdir(join(dir, "objects")); await mkdir(join(dir, "notices"));
    await writeFile(join(dir, "objects", "objA.json"), JSON.stringify(obj(1, "tip://id/US-a000000000000001", { object_id: "objA" })));
    await writeFile(join(dir, "objects", "objB.json"), JSON.stringify(obj(2, "tip://id/US-b000000000000002", { object_id: "objB", tombstoned: true })));
    const h = createHash("sha256").update("tip://id/US-a000000000000001").digest("hex");
    await writeFile(join(dir, "notices", h + ".json"), JSON.stringify([{ id: "n1", kind: "owner_added" }]));
    await writeFile(join(dir, "tickets.json"), JSON.stringify({ objC: { owner: "tip://id/US-a000000000000001", place_id: "p0", expires_at: 10, kept_until: 99 } }));
    await writeFile(join(dir, "sharing-prefs.json"), JSON.stringify({ "tip://id/US-a000000000000001": { nobody: true } }));
    await writeFile(join(dir, "shares.json"), JSON.stringify({ sent: { "tip://id/US-a000000000000001": [5] }, received: {} }));
    await writeFile(join(dir, "ops.json"), JSON.stringify({ second_copy: false }));
    let r = openRepo(dir);
    assert.equal(r.objects.count(), 2);
    assert.equal(r.objects.get("objA").owner, "tip://id/US-a000000000000001");
    assert.deepEqual(r.docs.get("notices-h", h, []), [{ id: "n1", kind: "owner_added" }]);
    assert.equal(r.tickets.get("objC").place_id, "p0");
    assert.equal(r.docs.get("prefs", "tip://id/US-a000000000000001", null).nobody, true);
    assert.deepEqual(r.docs.get("shares-sent", "tip://id/US-a000000000000001", []), [5]);
    assert.equal(r.kv.get("ops", null).second_copy, false);
    // Imported once: a later change is not overwritten by the old files on the next start.
    r.objects.put({ ...r.objects.get("objA"), tombstoned: true }); r.close();
    r = openRepo(dir);
    assert.equal(r.objects.get("objA").tombstoned, true);
    assert.equal(r.objects.count(), 2);
    r.close();
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("indexed questions stay fast with 100,000 files", async () => {
  const dir = await tmp();
  try {
    const r = openRepo(dir);
    const owners = Array.from({ length: 1000 }, (_, i) => `tip://id/US-${String(i).padStart(16, "0")}`);
    r.tx(() => { for (let i = 0; i < 100_000; i++) r.objects.put(obj(i, owners[i % owners.length], i % 997 === 0 ? { state: { seq: 1, trash: { until: 1000 + i } } } : {})); });
    let t = performance.now();
    const mine = [...r.objects.byOwner(owners[7])].flat();
    assert.equal(mine.length, 100);
    assert.ok(performance.now() - t < 50, "one person's files in under 50 ms");
    t = performance.now();
    const due = r.objects.trashDue(1000 + 50_000);
    assert.ok(due.length > 0 && due.length <= 500);
    assert.ok(performance.now() - t < 50, "files due to leave Trash in under 50 ms");
    t = performance.now();
    let n = 0; for (const ids of r.objects.pages(1000)) n += ids.length;
    assert.equal(n, 100_000);
    r.tickets.set("x", { owner: owners[1], place_id: "p", expires_at: 10, kept_until: 20 });
    assert.deepEqual(r.tickets.counts(owners[1], 5), { open: 1, kept: 1 });
    assert.deepEqual(r.tickets.counts(owners[1], 15), { open: 0, kept: 1 });
    r.tickets.prune(25); assert.equal(r.tickets.get("x"), null);
    r.close();
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("a failed transaction leaves nothing half written", async () => {
  const dir = await tmp();
  try {
    const r = openRepo(dir);
    assert.throws(() => r.tx(() => { r.objects.put(obj(1, "tip://id/US-a000000000000001")); throw new Error("boom"); }), /boom/);
    assert.equal(r.objects.count(), 0);
    r.close();
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("rollback: the export writes what the earlier version reads, and its changes come back on the next start", async () => {
  const dir = await tmp();
  try {
    const A = "tip://id/US-a000000000000001";
    let r = openRepo(dir);
    r.objects.put(obj(1, A, { object_id: "objA" }));
    r.docs.put("prefs", A, { nobody: true }); r.docs.put("shares-sent", A, [1]);
    r.tickets.set("objT", { owner: A, place_id: "p0", expires_at: 5, kept_until: 50 });
    r.kv.put("ops", { second_copy: true });
    r.docs.put("notices-h", createHash("sha256").update(A).digest("hex"), [{ id: "n" }]);
    exportLegacy(dir, r); r.close();
    // What the earlier version reads.
    const read = async (f) => JSON.parse(await readFile(join(dir, f), "utf8"));
    assert.equal((await read("objects/objA.json")).owner, A);
    assert.equal((await read("sharing-prefs.json"))[A].nobody, true);
    assert.equal((await read("tickets.json")).objT.place_id, "p0");
    assert.deepEqual((await read("shares.json")).sent[A], [1]);
    // The earlier version runs and changes things in its files.
    await writeFile(join(dir, "sharing-prefs.json"), JSON.stringify({ [A]: { nobody: false, blocked: ["x"] } }));
    await writeFile(join(dir, "objects", "objN.json"), JSON.stringify(obj(3, A, { object_id: "objN" })));
    await writeFile(join(dir, "tickets.json"), JSON.stringify({}));
    r = openRepo(dir);
    assert.equal(r.objects.count(), 2);
    assert.deepEqual(r.docs.get("prefs", A, null), { nobody: false, blocked: ["x"] });
    assert.equal(r.tickets.get("objT"), null);
    assert.equal(r.kv.get("exported", null), null, "imported once more, then back to normal");
    r.objects.put({ ...r.objects.get("objN"), tombstoned: true }); r.close();
    r = openRepo(dir); assert.equal(r.objects.get("objN").tombstoned, true); r.close();
  } finally { await rm(dir, { recursive: true, force: true }); }
});
