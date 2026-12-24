// Vault key directory: an append-only log of vault key entries and library states, with
// signed checkpoints that outside witnesses cosign only when the log grew append-only.
// Kept off-chain in v1; nothing here touches TIP consensus.
import http from "node:http";
import { mkdir, readFile, open, rename } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { leafHash, mth, inclusionProof, consistencyProof, verifyConsistency } from "../lib/translog.js";
import { checkpoint as CKPT, witnessSig as WIT, library as LIB } from "../lib/signed.js";
import { verifyVaultKeyEntry, verifyDeviceCert } from "../lib/keys.js";
import { parseCertHeader, verifyRequestSig, MAX_SKEW_MS } from "../lib/request.js";
import { b64, unb64, canon, te, parseStrict, equal } from "../lib/util.js";
import { keyRing, asRing, makeRotation, learnKeys } from "../lib/rotation.js";
import { createLogBackups } from "./backup.js";

const HTTPError = (s, m) => Object.assign(new Error(m), { status: s });

export async function createDirectory(cfg) {
  await mkdir(cfg.dataDir, { recursive: true });
  const f = join(cfg.dataDir, "log.json");
  let st; try { st = JSON.parse(await readFile(f, "utf8")); } catch (e) {
    // Only a new log may start empty. In place of one that was lost, it would split its history.
    if (e.code !== "ENOENT") throw new Error("The key log's file log.json cannot be read, so it does not start. Restore it from a backup.");
    if (cfg.backup?.pub && existsSync(join(cfg.backup.dir, "made.json"))) throw new Error("The key log made backups before, but its file log.json is missing, so it does not start. Restore it from a backup.");
    st = { entries: [], checkpoints: [] };
  }
  let leaves = await Promise.all(st.entries.map((e) => leafHash(canon(e))));
  // Entries indexed by TIP-ID, and proofs cached, so reads stay cheap as the log grows
  // (security review round 2, M9).
  const byTip = new Map();
  const tipOf = (e) => (e.kind === "vault-key" ? e.entry.body.tip_id : e.kind === "rotation" ? e.rotation.body.service : e.state?.body?.owner);
  const indexEntry = (e, i) => { const k = e.kind + "|" + tipOf(e); if (!byTip.has(k)) byTip.set(k, []); byTip.get(k).push(i); };
  st.entries.forEach(indexEntry);
  const inclCache = new Map();
  async function inclusion(i) { const k = i + ":" + leaves.length; let p = inclCache.get(k); if (!p) { p = (await inclusionProof(leaves, i)).map(b64); inclCache.set(k, p); if (inclCache.size > 20000) inclCache.delete(inclCache.keys().next().value); } return p; }
  const TIP_ID_RE = /^tip:\/\/id\/[A-Z]{2}-[0-9a-f]{16}$/;
  const log = cfg.log ?? (() => {});
  const save = async () => { const h = await open(f + ".tmp", "w", 0o600); try { await h.writeFile(JSON.stringify(st)); await h.sync(); } finally { await h.close(); } await rename(f + ".tmp", f); };
  // One change at a time, from the checks against the log to its checkpoint. Lookups of identities
  // stay outside, so a slow one holds up nobody else.
  let queue = Promise.resolve(); const serial = (fn) => { const r = queue.then(() => fn()); queue = r.catch(() => {}); return r; };
  const now = cfg.now ?? (() => Date.now());
  // Signing keys (SPEC section 8a). The log's own key ring, and the audit service's, whose
  // rotations the log records. Both kept in log.json.
  let logSk = cfg.logSk;
  let logRing = keyRing("keylog", st.log_keys ?? cfg.logKeys ?? cfg.logPub ?? []); await logRing.ready;
  let logPub = st.log_keys ? logRing.current : (cfg.logPub ?? null);
  if (cfg.nextLog && logRing.keys.some((k) => equal(k.pub, cfg.nextLog.pub))) { logSk = cfg.nextLog.sk; logPub = cfg.nextLog.pub; }
  let auditRing = st.audit_keys ? keyRing("audit", st.audit_keys) : (cfg.auditKeys || cfg.auditPub) ? asRing("audit", cfg.auditKeys ?? cfg.auditPub) : null;
  if (auditRing) await auditRing.ready;
  const keepKeys = () => { if (logRing.keys.length) st.log_keys = logRing.toJSON(); if (auditRing) st.audit_keys = auditRing.toJSON(); };
  // Rotations of the log's key, with inclusion proofs against `size` leaves, for witnesses and
  // clients that must learn a new log key from a checkpoint the old key signed.
  async function rotationItems(service, size = leaves.length) {
    const idx = (byTip.get("rotation|" + service) ?? []).filter((i) => i < size);
    const snap = leaves.slice(0, size);
    return Promise.all(idx.map(async (i) => ({ index: i, entry: st.entries[i], proof: (await inclusionProof(snap, i)).map(b64) })));
  }
  // Encrypted backups (SPEC section 25a), off unless a restore key is set.
  const backups = cfg.backup?.pub ? createLogBackups({ state: () => st, root: (n) => mth(leaves.slice(0, n)), outDir: cfg.backup.dir, keyFiles: cfg.backup.keyFiles, signer: () => ({ sk: logSk }), backupPub: cfg.backup.pub, everyMs: cfg.backup.everyMs, now, log, ...(cfg.backup.timers ?? {}) }) : null;
  async function view() { const l = await fresh(); return l ? { ...l, rotations: await rotationItems("keylog", l.checkpoint.body.size) } : l; }

  async function latest() { return st.checkpoints[st.checkpoints.length - 1] ?? null; }
  // rings: the key rings as they are once this entry is in, for an entry that rotates a key.
  async function append(entry, rings = {}) {
    if (restoring()) throw HTTPError(503, RESTORING);
    const leaf = await leafHash(canon(entry)), size = leaves.length + 1;
    const lr = rings.log ?? logRing, ar = rings.audit ?? auditRing;
    if (backups) await backups.entry({ index: size - 1, entry, root: b64(await mth([...leaves, leaf])), log_keys: lr.keys.length ? lr.toJSON() : undefined, audit_keys: ar?.toJSON() });
    st.entries.push(entry); leaves.push(leaf); indexEntry(entry, size - 1); logRing = lr; auditRing = ar;
    // On this disk before a witness sees it: a witness never forgets a size it cosigned.
    keepKeys(); await save();
    return { index: size - 1, ...(await publish()) };
  }
  // Signs the tree as it is now and asks every witness. need: publish only if all of them cosign.
  async function publish({ need = false } = {}) {
    const snapshot = leaves.slice(), size = snapshot.length, root = b64(await mth(snapshot));
    const ck = CKPT.sign({ t: "tip-vault-checkpoint", v: 1, size, root, at: now() }, logSk);
    const getProof = async (m) => (await consistencyProof(snapshot, m, size)).map(b64);
    const rotations = await rotationItems("keylog", size);
    const cosigs = [];
    for (const w of cfg.witnesses ?? []) { try { const c = await w.cosign({ checkpoint: ck, getProof, rotations }); if (c) cosigs.push(c); } catch (e) { if (need) throw e; } }
    st.checkpoints.push({ checkpoint: ck, cosigs }); if (need) delete st.restored;
    await save();
    return { checkpoint: ck, cosigs };
  }
  // After a restore this log answers nobody until every witness cosigned it, which they do only
  // when it continues the last tree they saw. If one saw more, an entry is missing here, and a new
  // entry in its place would split the log in two.
  const RESTORING = "The key log was restored and is checking with its witnesses. Try again soon.";
  const restoring = () => !!st.restored; let rejoinTimer = null;
  async function rejoin() {
    try { await publish({ need: true }); log("restored key log cosigned by every witness", leaves.length); }
    catch (e) { log("restored key log not cosigned, so it stays closed:", e?.message); }
    return !restoring();
  }
  // Re-sign the same tree now and then, so clients can tell a live log from one that stopped
  // publishing (they refuse checkpoints older than a week).
  let reissuing = null;
  async function fresh() {
    const l = await latest(); const refreshMs = cfg.refreshMs ?? 6 * 3600 * 1000;
    if (!l || now() - l.checkpoint.body.at < refreshMs || !leaves.length) return l;
    if (!reissuing) reissuing = (async () => {
      const snapshot = leaves.slice(), size = snapshot.length, root = b64(await mth(snapshot));
      const ck = CKPT.sign({ t: "tip-vault-checkpoint", v: 1, size, root, at: now() }, logSk);
      const getProof = async (m) => (await consistencyProof(snapshot, m, size)).map(b64);
      const rotations = await rotationItems("keylog", size);
      const cosigs = []; for (const w of cfg.witnesses ?? []) { try { const c = await w.cosign({ checkpoint: ck, getProof, rotations }); if (c) cosigs.push(c); } catch {} }
      // An unwitnessed re-sign would replace a good witnessed checkpoint; keep the old one.
      if ((cfg.witnesses ?? []).length && !cosigs.length) return;
      st.checkpoints.push({ checkpoint: ck, cosigs }); if (st.checkpoints.length > 1000) st.checkpoints.splice(0, st.checkpoints.length - 1000);
      await save();
    })().finally(() => { reissuing = null; });
    await reissuing; return latest();
  }
  async function proveIndex(i) { return { index: i, entry: st.entries[i], proof: await inclusion(i) }; }

  async function ownerAuth(req, path, body) {
    const cert = parseCertHeader(req.headers["x-tip-vault-cert"] ?? "");
    const v = await verifyDeviceCert(cert, await cfg.identity(cert.body.tip_id), now()); if (!v.ok) throw HTTPError(401, v.why);
    const r = await verifyRequestSig({ method: req.method, path, body, headers: req.headers, devicePub: v.devicePub, aud: "keylog", now: now() }); if (!r.ok) throw HTTPError(401, r.why);
    // The nonce list starts empty, so a request signed before this log started is refused (review B, CR-B-11).
    if (r.ts < startedAt) throw HTTPError(401, "Request refused: it was signed before the key log started. Try again.");
    useNonce(r.nonce);
    return { ...v, cert };
  }
  const readBody = (req) => new Promise((res, rej) => { const ch = []; let n = 0; req.on("data", (c) => { n += c.length; if (n > 65536) { rej(HTTPError(413, "Too large.")); req.destroy(); } else ch.push(c); }); req.on("end", () => res(new Uint8Array(Buffer.concat(ch)))); req.on("error", rej); });
  const hits = new Map();
  const rateLimit = (key, max) => { const k = key + "|" + Math.floor(now() / 60000); const v = (hits.get(k) ?? 0) + 1; hits.set(k, v); if (hits.size > 50000) hits.clear(); if (v > max) throw HTTPError(429, "Too many requests. Try again in a minute."); };
  const nonces = new Map(); const startedAt = now();
  const useNonce = (n) => { const t = now(); if (nonces.size > 100000) for (const [k, e] of nonces) if (e < t) nonces.delete(k); if (nonces.has(n)) throw HTTPError(401, "This request was already used."); nonces.set(n, t + 2 * MAX_SKEW_MS); };
  // Consistency proofs are cached per (from, to): the log only grows, so they never change.
  const proofCache = new Map();
  async function consistency(m, n) { const k = m + ":" + n; let p = proofCache.get(k); if (!p) { p = (await consistencyProof(leaves.slice(0, n), m)).map(b64); proofCache.set(k, p); if (proofCache.size > 4096) proofCache.delete(proofCache.keys().next().value); } return p; }

  const server = http.createServer(async (req, res) => {
    const send = (s, o) => { res.writeHead(s, { "content-type": "application/json", "access-control-allow-origin": cfg.corsOrigin ?? "*" }); res.end(JSON.stringify(o)); };
    if (req.method === "OPTIONS") { res.writeHead(204, { "access-control-allow-origin": cfg.corsOrigin ?? "*", "access-control-allow-headers": "content-type, x-tip-vault-cert, x-tip-vault-ts, x-tip-vault-nonce, x-tip-vault-sig, x-tip-vault-aud, x-tip-vault-body", "access-control-allow-methods": "GET, POST, OPTIONS" }); return res.end(); }
    try {
      const url = new URL(req.url, "http://x"); const seg = url.pathname.split("/").filter(Boolean);
      // Reads and writes are counted apart, so a page that reads checkpoints and keys while it sets
      // up never runs out of writes (and the other way round).
      const isRead = req.method === "GET";
      rateLimit((req.socket.remoteAddress ?? "") + (isRead ? "|read" : "|write"), isRead ? (cfg.getPerMinute ?? 1200) : (cfg.postPerMinute ?? 60));
      if (req.method === "GET" && url.pathname === "/v1/dir/health") return send(200, { ok: !restoring(), restoring: restoring(), backup: backups?.status() ?? "off" });
      // A witness still gets its proof while the log is closed after a restore.
      if (restoring() && url.pathname !== "/v1/dir/consistency") throw HTTPError(503, RESTORING);
      if (req.method === "GET" && url.pathname === "/v1/dir/checkpoint") return send(200, (await view()) ?? { checkpoint: null, cosigs: [], rotations: [] });
      // Key rotations of the audit service or the log, each with an inclusion proof.
      if (req.method === "GET" && url.pathname === "/v1/dir/rotations") {
        const service = url.searchParams.get("service");
        if (!["audit", "keylog"].includes(service)) throw HTTPError(400, "Bad service.");
        const ck = await view();
        return send(200, { service, items: await rotationItems(service, ck?.checkpoint?.body?.size ?? 0), checkpoint: ck });
      }
      if (req.method === "GET" && url.pathname === "/v1/dir/consistency") {
        const m = Number(url.searchParams.get("from")), n = Number(url.searchParams.get("to"));
        if (!(m >= 1 && n >= m && n <= leaves.length)) throw HTTPError(400, "Bad range.");
        // From any earlier size (a client may have pinned a checkpoint that has since been
        // trimmed, review B, CR-B-5) to a published checkpoint or the size being cosigned now.
        const sizes = new Set(st.checkpoints.map((c) => c.checkpoint.body.size));
        sizes.add(leaves.length); // the size a witness is being asked to cosign right now
        if (!Number.isSafeInteger(m) || !Number.isSafeInteger(n) || !sizes.has(n)) throw HTTPError(400, "Proofs are served only up to a published checkpoint.");
        return send(200, { from: m, to: n, proof: await consistency(m, n) });
      }
      if (req.method === "GET" && seg[2] === "keys" && seg[3]) {
        let tip; try { tip = decodeURIComponent(seg[3]); } catch { throw HTTPError(400, "Bad TIP-ID."); }
        const idx = byTip.get("vault-key|" + tip) ?? [];
        return send(200, { tip_id: tip, items: await Promise.all(idx.map(proveIndex)), checkpoint: await view() });
      }
      if (req.method === "GET" && seg[2] === "library" && seg[3]) {
        let tip; try { tip = decodeURIComponent(seg[3]); } catch { throw HTTPError(400, "Bad TIP-ID."); }
        const idx = byTip.get("library|" + tip) ?? [];
        const last = idx[idx.length - 1];
        return send(200, { tip_id: tip, item: last == null ? null : await proveIndex(last), checkpoint: await view() });
      }
      const body = await readBody(req);
      if (req.method === "POST" && url.pathname === "/v1/dir/keys") {
        let entry; try { ({ entry } = parseStrict(body)); } catch { throw HTTPError(400, "Bad JSON."); }
        if (!TIP_ID_RE.test(entry?.body?.tip_id ?? "")) throw HTTPError(400, "Bad TIP-ID.");
        const ver = entry.body.version;
        if (!Number.isSafeInteger(ver) || ver < 1 || ver > 2 ** 31) throw HTTPError(400, "Bad version.");
        // A new entry must be made now, by a key valid now: a stolen, expired device key
        // cannot backdate an entry (security review H6).
        if (!Number.isSafeInteger(entry?.body?.created_at) || Math.abs(now() - entry.body.created_at) > MAX_SKEW_MS) throw HTTPError(400, "A vault key entry must be made now. Check this device's clock.");
        const pub = await cfg.identity(entry?.body?.tip_id);
        if (!(await verifyVaultKeyEntry(entry, pub))) throw HTTPError(400, "Vault key entry signature does not verify against this TIP-ID's key.");
        if (entry.cert && !(await verifyDeviceCert(entry.cert, pub, now())).ok) throw HTTPError(400, "The device certificate is not valid now.");
        // Only entries made with the TIP-ID's current key count, so an entry made with a key
        // that was later rotated out cannot block the owner (round 2, low).
        // An entry signed by the identity key itself is always taken (never blocked by the cap),
        // so the owner can always replace entries a stolen device session made (review B, CR-B-4).
        return send(200, await serial(async () => {
        const mine = (byTip.get("vault-key|" + entry.body.tip_id) ?? []).map((i) => st.entries[i]);
        if (entry.cert && mine.length >= (cfg.maxKeysPerTip ?? 64)) throw HTTPError(429, "This TIP-ID has published too many vault keys.");
        if (!entry.cert && mine.length >= (cfg.maxKeysPerTip ?? 64) * 4) throw HTTPError(429, "This TIP-ID has published too many vault keys.");
        const current = []; for (const e of mine) if (await verifyVaultKeyEntry(e.entry, pub)) current.push(e);
        // Versions go up one at a time, so nobody can jump to a version the owner can never pass.
        const top = current.reduce((m, e) => Math.max(m, e.entry.body.version), 0);
        if (ver !== top + 1) throw HTTPError(409, `The next vault key version for this TIP-ID is ${top + 1}.`);
        return append({ kind: "vault-key", entry });
        }));
      }
      // The audit service records a rotation of its signing key. Checked on its own signatures
      // against the audit keys this log knows (configured, then every rotation it recorded).
      if (req.method === "POST" && url.pathname === "/v1/dir/rotation") {
        if (!auditRing) throw HTTPError(503, "This key log does not know the audit service's key.");
        let rotation; try { ({ rotation } = parseStrict(body)); } catch { throw HTTPError(400, "Bad JSON."); }
        return send(200, await serial(async () => {
        const ring = auditRing.clone(); let added; try { added = await ring.apply(rotation, now()); } catch (e) { throw HTTPError(400, "Rotation refused: " + e.message + "."); }
        if (!added) { const i = (byTip.get("rotation|audit") ?? []).find((j) => st.entries[j].rotation.body.new_pub === rotation?.body?.new_pub); return { duplicate: true, ...(i != null ? await proveIndex(i) : {}) }; }
        return append({ kind: "rotation", rotation }, { audit: ring });
        }));
      }
      if (req.method === "POST" && url.pathname === "/v1/dir/library") {
        const a = await ownerAuth(req, url.pathname, body);
        let state; try { ({ state } = parseStrict(body)); } catch { throw HTTPError(400, "Bad JSON."); }
        if (!LIB.verify(state, a.devicePub) || state.body.owner !== a.tipId) throw HTTPError(400, "Library state refused.");
        return send(200, await serial(async () => {
        const libIdx = byTip.get("library|" + a.tipId) ?? [];
        if (libIdx.length >= (cfg.maxLibraryPerTip ?? 5000)) throw HTTPError(429, "Too many library states for this TIP-ID.");
        const prev = libIdx.length ? st.entries[libIdx[libIdx.length - 1]] : null;
        if (prev && state.body.counter <= prev.state.body.counter) throw HTTPError(409, "Library counter must go up.");
        return append({ kind: "library", state, cert: a.cert });
        }));
      }
      throw HTTPError(404, "Not found.");
    } catch (e) { send(e.status ?? 500, { error: e.status ? e.message : "Directory error." }); if (!e.status && !cfg.quiet) console.error(e); }
  });
  server.headersTimeout = cfg.headersTimeoutMs ?? 15000; server.requestTimeout = cfg.requestTimeoutMs ?? 30000;
  await new Promise((r) => server.listen(cfg.port ?? 0, cfg.host ?? "127.0.0.1", r));
  // Rotate the log's own key: the rotation is appended (and witnessed) under the old key, then
  // the new key signs every checkpoint after it.
  // With backups on, storage must hold the new key before it signs anything.
  const rotateKey = (o) => serial(async () => {
    const { newSk, newPub, overlapMs = cfg.rotationOverlapMs ?? 7 * 86400e3 } = o;
    if (!logPub) throw new Error("The key log needs its public key (logPub) to rotate.");
    if (backups) await backups.fullStored();
    const rotation = await makeRotation({ service: "keylog", oldSk: logSk, oldPub: logPub, newSk, newPub, at: now(), overlapMs });
    const ring = logRing.clone(); await ring.apply(rotation, now());
    const r = await append({ kind: "rotation", rotation }, { log: ring });
    logSk = newSk; logPub = newPub; keepKeys(); await save();
    return { rotation, ...r };
  });
  // A rotation that only lacks its backup waits for the next start; the old key goes on signing.
  const rotateIfDue = async () => { if (cfg.nextLog && !equal(logPub ?? new Uint8Array(0), cfg.nextLog.pub)) await rotateKey({ newSk: cfg.nextLog.sk, newPub: cfg.nextLog.pub }).catch((e) => { if (e.status !== 503) throw e; log("key rotation put off", e.message); }); };
  // Stopped between saving an entry and its checkpoint: publish it now.
  if (!restoring() && leaves.length > ((await latest())?.checkpoint.body.size ?? 0)) await serial(publish);
  if (restoring() && !(await serial(rejoin))) { rejoinTimer = setInterval(() => serial(rejoin).then((ok) => { if (ok) { clearInterval(rejoinTimer); return rotateIfDue(); } }).catch((e) => log("after a restore", e?.message)), cfg.rejoinMs ?? 60e3); rejoinTimer.unref?.(); }
  if (!restoring()) await rotateIfDue();
  return { server, port: server.address().port, append, latest, fresh, view, rotateKey, backups, get restoring() { return restoring(); }, get logRing() { return logRing; }, get auditRing() { return auditRing; }, get size() { return leaves.length; }, async close() { clearInterval(rejoinTimer); await backups?.close(); await new Promise((r) => server.close(r)); } };
}

// An outside witness: cosigns a checkpoint only if it extends the last one it cosigned.
export function createWitness({ sk, logPub, now = () => Date.now() }) {
  let last = null, queue = Promise.resolve();
  // The log's key ring. A new log key is learnt only from a rotation that the old key signed,
  // that sits inside the checkpoint being cosigned (inclusion proof), and that the new key also
  // signed (SPEC section 8a).
  let ring = asRing("keylog", logPub);
  // One checkpoint at a time, so two answers can never both pass while a proof is awaited.
  const serial = (fn) => { const r = queue.then(fn, fn); queue = r.catch(() => {}); return r; };
  const w = {
    get last() { return last; },
    get ring() { return ring; },
    state() { return last ? { ...last, log_keys: ring.toJSON() } : null; },
    restore(saved) { if (saved && Number.isSafeInteger(saved.size) && typeof saved.root === "string") last = { size: saved.size, root: saved.root }; if (saved?.log_keys?.keys?.length) ring = keyRing("keylog", saved.log_keys); },
    // getProof(m) returns the consistency proof from size m to this checkpoint. A remote
    // witness fetches it from the log's /v1/dir/consistency endpoint instead.
    cosign(args) { return serial(() => cosignOne(args)); },
  };
  async function cosignOne({ checkpoint, getProof, rotations = [] }) {
      const b = checkpoint?.body ?? {};
      const next = await learnKeys(ring, checkpoint, rotations, now());
      if (!next) throw new Error("bad log signature");
      if (last) {
        if (b.size < last.size) throw new Error("log went backwards");
        if (b.size === last.size && b.root !== last.root) throw new Error("fork at the same size");
        if (b.size > last.size) {
          const from = last;
          const proof = await getProof(from.size);
          if (!(await verifyConsistency(from.size, b.size, unb64(from.root), unb64(b.root), proof.map(unb64)))) throw new Error("not append-only");
          if (last !== from) throw new Error("state changed meanwhile");
        }
      }
      last = { size: b.size, root: b.root }; ring = next;
      return WIT.sign({ t: "tip-vault-witness", v: 1, size: b.size, root: b.root, at: Date.now() }, sk);
  }
  return w;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { readFileSync } = await import("node:fs");
  const { createIdentityResolver } = await import("../server/identity.js");
  const { remoteWitness } = await import("./remote-witness.js");
  const env = process.env; const k = JSON.parse(readFileSync(env.VAULT_LOG_KEY_FILE, "utf8"));
  const d = await createDirectory({ dataDir: env.VAULT_DATA_DIR ?? "./keylog", logSk: unb64(k.sig_sk), logPub: k.sig_pub ? unb64(k.sig_pub) : undefined, auditPub: env.VAULT_AUDIT_PUB ? unb64(env.VAULT_AUDIT_PUB) : undefined, nextLog: env.VAULT_LOG_NEXT_KEY_FILE ? (() => { const n = JSON.parse(readFileSync(env.VAULT_LOG_NEXT_KEY_FILE, "utf8")); return { sk: unb64(n.sig_sk), pub: unb64(n.sig_pub) }; })() : undefined, identity: createIdentityResolver({ baseUrl: env.VAULT_IDENTITY_URL }), witnesses: (env.VAULT_WITNESS_URLS ?? "").split(",").filter(Boolean).map((u) => remoteWitness(u)), port: Number(env.VAULT_PORT ?? 7680), host: env.VAULT_HOST ?? "0.0.0.0", corsOrigin: env.VAULT_CORS_ORIGIN, log: (...a) => console.log("[vault key log]", ...a),
    backup: env.VAULT_BACKUP_PUB ? { pub: unb64(env.VAULT_BACKUP_PUB), dir: env.VAULT_BACKUP_DIR ?? "/backup", everyMs: Number(env.VAULT_BACKUP_EVERY_HOURS || 24) * 3600e3, keyFiles: { "vault-log-key.json": env.VAULT_LOG_KEY_FILE, "vault-log-next-key.json": env.VAULT_LOG_NEXT_KEY_FILE } } : undefined });
  console.log(`[vault key log] listening on ${d.port}`);
}
