// The deploy kit's copy 2 switch (deploy/switch-copy2.sh runs scripts/copy2-switch.js) flips
// the audit service's operations switch for one machine, and leaves every other place alone.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { identityBook, startPlaces } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { kem, sig } from "../lib/pq.js";
import { copy2Switch, nextOps, copy2State } from "../scripts/copy2-switch.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
const net = await startPlaces(3, book, { cfg: () => ({ auditPub: auditSig.publicKey }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, region: ["us-e", "us-w", "eu"][i], domain: `d-${i}`, org: `o-${i}`, account: `a-${i}` }));
const coordDir = await mkdtemp(join(tmpdir(), "tip-vault-copy2-"));
const OPS = "ops-token-for-the-copy2-switch";
const coord = await createCoordinator({ dataDir: coordDir, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, opsTokenSha256: createHash("sha256").update(OPS).digest("hex") });
const url = `http://127.0.0.1:${coord.port}`;
test.after(async () => { await coord.close(); await net.stop(); await rm(coordDir, { recursive: true, force: true }); });
const ids = { copy1: "place-0", copy2: "place-1" };

test("off puts copy 2 on standby and turns the second copy off for copy 1's files; on undoes only that", async () => {
  // Another machine's place is already on standby and must stay so.
  await coord.setOps({ standby: ["place-2"] });
  let r = await copy2Switch({ url, token: OPS, ...ids, action: "off" });
  assert.equal(r.copy2, "off");
  assert.deepEqual(new Set(r.ops.standby), new Set(["place-2", "place-1"]));
  assert.deepEqual(r.ops.second_copy_off_for, ["place-0"]);
  assert.equal(r.ops.second_copy, true, "the switch for every place is not touched");
  // Off twice changes nothing.
  r = await copy2Switch({ url, token: OPS, ...ids, action: "off" });
  assert.equal(r.ops.standby.filter((x) => x === "place-1").length, 1);
  assert.equal((await copy2Switch({ url, token: OPS, ...ids, action: "status" })).copy2, "off");
  r = await copy2Switch({ url, token: OPS, ...ids, action: "on" });
  assert.equal(r.copy2, "on");
  assert.deepEqual(r.ops.standby, ["place-2"]);
  assert.deepEqual(r.ops.second_copy_off_for, []);
  assert.deepEqual(coord.ops.standby, ["place-2"], "the audit service keeps the new switch");
  await coord.setOps({ standby: [] });
});

test("the switch refuses a wrong token, unknown places and bad arguments", async () => {
  await assert.rejects(copy2Switch({ url, token: "wrong", ...ids, action: "off" }), /401/);
  await assert.rejects(copy2Switch({ url, token: OPS, copy1: "place-0", copy2: "nowhere", action: "off" }), /400/);
  await assert.rejects(copy2Switch({ url, token: OPS, copy1: "place-0", copy2: "place-0", action: "off" }), /two different/);
  await assert.rejects(copy2Switch({ url: "ftp://x", token: OPS, ...ids, action: "off" }), /http/);
  await assert.rejects(copy2Switch({ url, token: OPS, ...ids, action: "sideways" }), /on, off or status/);
  assert.deepEqual(coord.ops.standby, [], "nothing changed");
});

test("the command line reads the token from stdin and prints the switch", async () => {
  const script = join(dirname(fileURLToPath(import.meta.url)), "..", "scripts", "copy2-switch.js");
  const run = (args, input) => new Promise((resolve) => {
    const p = spawn(process.execPath, [script, ...args], { stdio: ["pipe", "pipe", "pipe"] });
    let out = "", err = ""; p.stdout.on("data", (d) => (out += d)); p.stderr.on("data", (d) => (err += d));
    p.on("exit", (code) => resolve({ code, out, err })); p.stdin.end(input);
  });
  let r = await run(["off", url, "place-0", "place-1"], OPS + "\n");
  assert.equal(r.code, 0, r.err);
  assert.equal(JSON.parse(r.out).copy2, "off");
  r = await run(["on", url, "place-0", "place-1"], "not-the-token");
  assert.equal(r.code, 1); assert.match(r.err, /401/);
  r = await run(["on", url, "place-0", "place-1"], OPS);
  assert.equal(r.code, 0, r.err); assert.equal(JSON.parse(r.out).copy2, "on");
});

test("nextOps and copy2State work on the switch alone", () => {
  assert.deepEqual(nextOps({ standby: ["x"], second_copy_off_for: ["y"] }, { copy1: "a", copy2: "b", on: false }), { standby: ["x", "b"], second_copy_off_for: ["y", "a"] });
  assert.deepEqual(nextOps({ standby: ["x", "b"], second_copy_off_for: ["a"] }, { copy1: "a", copy2: "b", on: true }), { standby: ["x"], second_copy_off_for: [] });
  assert.equal(copy2State({ second_copy: false, standby: [], second_copy_off_for: [] }, { copy1: "a", copy2: "b" }), "off");
  assert.equal(copy2State({ second_copy: true, standby: ["x"], second_copy_off_for: [] }, { copy1: "a", copy2: "b" }), "on");
});
