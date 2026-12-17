// A place's own limits: the memory brake follows the container's memory limit, and a total
// storage budget for the place sits beside each account's allowance.
import test from "node:test";
import assert from "node:assert/strict";
import { identityBook, startPlaces, person } from "./helpers.js";
import { cgroupMemoryLimit, defaultMaxRss } from "../server/brake.js";
import { tombstone as TOMB } from "../lib/signed.js";
import { randomBytes } from "../lib/util.js";

const files = (map) => (f) => { if (f in map) return map[f]; throw Object.assign(new Error("no such file"), { code: "ENOENT" }); };

test("the memory brake trips at about 80% of the container's memory limit, or at the override", () => {
  const MiB = 2 ** 20;
  assert.equal(cgroupMemoryLimit(files({ "/sys/fs/cgroup/memory.max": "536870912\n" })), 512 * MiB);
  assert.equal(cgroupMemoryLimit(files({ "/sys/fs/cgroup/memory.max": "max\n" })), null);
  assert.equal(cgroupMemoryLimit(files({ "/sys/fs/cgroup/memory/memory.limit_in_bytes": "268435456" })), 256 * MiB, "cgroup v1");
  assert.equal(cgroupMemoryLimit(files({ "/sys/fs/cgroup/memory/memory.limit_in_bytes": "9223372036854771712" })), null, "v1 'unlimited'");
  assert.equal(cgroupMemoryLimit(files({})), null);
  assert.equal(defaultMaxRss({ env: {}, read: files({ "/sys/fs/cgroup/memory.max": "536870912" }) }), Math.floor(512 * MiB * 0.8));
  assert.equal(defaultMaxRss({ env: {}, read: files({}) }), 1.5 * 2 ** 30, "no limit: the old fixed brake");
  assert.equal(defaultMaxRss({ env: { VAULT_BRAKE_RSS_BYTES: "300000000" }, read: files({ "/sys/fs/cgroup/memory.max": "536870912" }) }), 300_000_000, "the override wins");
});

test("a place's storage budget: new uploads past it are refused, usage is in the health check, deletes always work", async () => {
  const book = identityBook();
  const net = await startPlaces(1, book, { cfg: () => ({ placeBudgetBytes: 450_000, purgeDelayMs: 0 }) });
  const P = net.places[0];
  try {
    const ana = await person(book, "tip://id/US-a950000000000001");
    const put = async (n) => { const d = randomBytes(n); return ana.client.upload({ place: P, slot: 0, length: d.length, readData: (a, b) => d.subarray(a, b), recipients: [ana.session.owner] }); };
    const one = await put(150_000);
    let h = await (await fetch(`${P.url}/v1/vault/health`)).json();
    assert.equal(h.storage.budget_bytes, 450_000); assert.ok(h.storage.used_bytes > 150_000); assert.equal(h.storage.full, false);
    await assert.rejects(put(300_000), /This place is full/);
    // Deleting is always allowed, and the space comes back once the file is purged.
    const t = TOMB.sign({ t: "tip-vault-tombstone", v: 1, object_id: one.object_id, owner: ana.tipId, at: Date.now() }, ana.dev.secretKey);
    await ana.client.call(P, "DELETE", `/v1/vault/objects/${one.object_id}`, { tombstone: t });
    await P.gw.sweep();
    h = await (await fetch(`${P.url}/v1/vault/health`)).json();
    assert.equal(h.storage.used_bytes, 0);
    await put(300_000);
  } finally { await net.stop(); }
});
