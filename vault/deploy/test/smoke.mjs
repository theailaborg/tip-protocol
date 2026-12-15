// Smoke test for a running vault place, using the vault's own client library. Local tests
// only: it makes a throwaway test TIP-ID, so it never needs a real identity or key.
//
//   node deploy/test/smoke.mjs prepare <dir>            writes <dir>/ids.json (public) and <dir>/identity.json (test secret)
//   node deploy/test/smoke.mjs run <dir> <place url> <place id>
//
// "run" stores a file, reads it back, compares every byte and lists the library. Run it
// inside the vault image on the vault network, with this folder mounted at /app/deploy-test.
import { writeFileSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { sig } from "../lib/pq.js";
import * as K from "../lib/keys.js";
import { createClient } from "../lib/client.js";
import { randomBytes, equal, b64, unb64, hex } from "../lib/util.js";

const [cmd, dir, url, placeId] = process.argv.slice(2);
const TIP_ID = "tip://id/US-5e5e00000000c0de";

if (cmd === "prepare") {
  const k = sig.keygen();
  writeFileSync(join(dir, "ids.json"), JSON.stringify({ [TIP_ID]: hex(k.publicKey) }));
  writeFileSync(join(dir, "identity.json"), JSON.stringify({ tip_id: TIP_ID, pk: b64(k.publicKey), sk: b64(k.secretKey) }), { mode: 0o600 });
  console.log(`prepared test identity ${TIP_ID}`);
} else if (cmd === "run") {
  const id = JSON.parse(readFileSync(join(dir, "identity.json"), "utf8"));
  const pk = unb64(id.pk), sk = unb64(id.sk);
  const keyOf = async () => pk; keyOf.at = async () => pk;
  const place = { id: placeId, url };
  const t0 = Date.now();
  const health = await (await fetch(url + "/v1/vault/health")).json();
  if (!health.ok || health.place_id !== placeId) throw new Error("health says " + JSON.stringify(health));
  const rc = await K.newRecoveryCode();
  const { record, amk } = await K.createAccount(TIP_ID, { passkeys: [{ id: "pk-smoke", prf: randomBytes(32) }], recoveryRaw: rc.raw });
  const s = await K.sessionKeys(record, amk);
  const dev = sig.keygen();
  const cert = await K.certifyDevice({ tipId: TIP_ID, devicePub: dev.publicKey, identityPub: pk, identitySk: sk, now: Date.now() });
  const client = createClient({ tipId: TIP_ID, deviceSk: dev.secretKey, cert, keyOf });
  // The owner may store (or replace) their own account record, so a rerun is fine.
  await client.putAccount(place, record);
  const owner = s.owner;
  const data = randomBytes(1_500_000);
  const up = await client.upload({ place, slot: 0, length: data.length, readData: (a, b) => data.subarray(a, b), recipients: [owner], meta: { name: "smoke.bin", mime: "application/octet-stream", size: data.length } });
  const got = await client.download({ place, id: up.object_id, identity: owner });
  if (!equal(got.data, data)) throw new Error("bytes read back differ");
  if (got.record.name !== "smoke.bin") throw new Error("record name differs");
  const lib = await client.library(place);
  if (!lib.objects.some((o) => o.object_id === up.object_id)) throw new Error("file missing from library");
  console.log(`SMOKE OK place=${placeId} stored and read ${data.length} bytes, object ${up.object_id.slice(0, 16)}..., library ${lib.objects.length} file(s), ${Date.now() - t0} ms`);
} else {
  console.error("usage: smoke.mjs prepare <dir> | run <dir> <place url> <place id>"); process.exit(2);
}
