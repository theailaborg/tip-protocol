import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createGateway } from "../server/gateway.js";
import { createClient } from "../lib/client.js";
import * as K from "../lib/keys.js";
import { sig, kem } from "../lib/pq.js";
import { randomBytes } from "../lib/util.js";

// A tiny stand-in for the TIP read replica: TIP-ID -> current ML-DSA public key.
export function identityBook() {
  const keys = new Map(), hist = new Map();
  const resolver = async (tipId) => { const k = keys.get(tipId); if (!k) throw new Error("unknown"); return k.publicKey; };
  resolver.at = async (tipId, ts) => { const h = hist.get(tipId) ?? []; const k = h.filter((x) => x.from <= ts && (x.to == null || ts < x.to)).pop() ?? h[h.length - 1]; if (!k) throw new Error("unknown"); return k.key.publicKey; };
  return {
    keys,
    add(tipId) { const k = sig.keygen(); keys.set(tipId, k); hist.set(tipId, [{ key: k, from: 0, to: null }]); return k; },
    rotate(tipId) { const k = sig.keygen(); const now = Date.now(); const h = hist.get(tipId) ?? []; if (h.length) h[h.length - 1].to = now; h.push({ key: k, from: now, to: null }); hist.set(tipId, h); keys.set(tipId, k); return k; },
    resolver,
  };
}

export async function startPlaces(n, book, extra = {}) {
  const dirs = [], gws = [];
  for (let i = 0; i < n; i++) {
    const dir = await mkdtemp(join(tmpdir(), "tip-vault-test-"));
    dirs.push(dir);
    const brakeState = { engaged: false };
    const brake = extra.brake ?? { state: () => ({ engaged: brakeState.engaged }), allowRepair: () => true, get engaged() { return brakeState.engaged; }, stop() {}, _s: brakeState };
    gws.push(await createGateway({ dataDir: dir, placeId: `place-${i}`, region: ["us-e", "us-w", "in", "eu"][i % 4], domain: i === 1 ? "cloud-b" : "cloud-a", identity: book.resolver, quiet: true, sweepMs: 3600e3, brake, ...extra.cfg?.(i) }));
  }
  const places = gws.map((g, i) => ({ id: `place-${i}`, url: `http://127.0.0.1:${g.port}`, slot: i, gw: g, dir: dirs[i] }));
  return { places, async stop() { for (const g of gws) await g.close(); for (const d of dirs) await rm(d, { recursive: true, force: true }); } };
}

// A person with a TIP-ID, a vault account and a signed-in device.
export async function person(book, tipId, { now = Date.now() } = {}) {
  const id = book.keys.get(tipId) ?? book.add(tipId);
  const passkey = { id: "pk-main", prf: randomBytes(32) };
  const rc = await K.newRecoveryCode();
  const { record, amk } = await K.createAccount(tipId, { passkeys: [passkey], recoveryRaw: rc.raw });
  const s = await K.sessionKeys(record, amk);
  const dev = sig.keygen();
  const cert = await K.certifyDevice({ tipId, devicePub: dev.publicKey, identityPub: id.publicKey, identitySk: id.secretKey, now });
  const client = createClient({ tipId, deviceSk: dev.secretKey, cert, keyOf: book.resolver.at });
  return { tipId, id, passkey, rc, record, session: s, dev, cert, client };
}

export async function signInAgain(book, p, { identity = book.keys.get(p.tipId), now = Date.now(), ttlMs } = {}) {
  const dev = sig.keygen();
  const cert = await K.certifyDevice({ tipId: p.tipId, devicePub: dev.publicKey, identityPub: identity.publicKey, identitySk: identity.secretKey, now, ttlMs });
  return { dev, cert, client: createClient({ tipId: p.tipId, deviceSk: dev.secretKey, cert, keyOf: book.resolver.at }) };
}
