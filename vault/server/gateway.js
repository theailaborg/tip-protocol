// TIP Vault gateway: the service one storage place runs. It stores sealed bytes only and
// never sees a file key. It runs in its own container; on a TIP node machine only with the
// deploy kit's limits (deploy/RUNBOOK.md).
import http from "node:http";
import { createHash, timingSafeEqual } from "node:crypto";
import { OBJECT_OVERHEAD } from "./store-fs.js";
import { createStore } from "./store.js";
import { createBrake } from "./brake.js";
import { createIdentityResolver } from "./identity.js";
import { b64, unb64, concat, canon, sha256, parseStrict } from "../lib/util.js";
import { objectId, coreHash, coreCanon, checkHeaderShape, TAG, SEG_SMALL, SEG_LARGE } from "../lib/format.js";
import { verifyDeviceCert, verifyAccountRecord } from "../lib/keys.js";
import { parseCertHeader, verifyRequestSig, precheck, MAX_SKEW_MS } from "../lib/request.js";
import { receipt as RECEIPT, library as LIB, tombstone as TOMB, selfLock as SELF, uploadTicket as TICKET, headerHash } from "../lib/signed.js";
import { initialState, apply as applyChange, replay, canOpen, servesTo, trashDue, eraseScope, ERASE_CHECK_FROM, TRASH_GRACE_MS, isOwner as ownerIn, isReader, teamLock, summary as stateSummary, StateError, isRemovalOnly, historyRoom, logBytes, entryBytes } from "../lib/state.js";
import { createMembershipResolver } from "./membership.js";
import { readFile as readFileFs, writeFile as writeFileFs, rename as renameFs } from "node:fs/promises";
import { join as joinPath } from "node:path";
import { makeEntryVerifier } from "../lib/history.js";
import { asRing } from "../lib/rotation.js";
import { chargeOf } from "./store-fs.js";
import { allowance as ALLOW, serviceDelete as SDEL, linkPass as LINKPASS, dropPass as DROPPASS, payerDelete as PAYDEL, vaultErase as VERASE, accountErase as ACCERASE } from "../lib/signed.js";
import { ERASE_WAIT_MS } from "../lib/erase.js";
import { headerCore } from "../lib/format.js";
import { verifyStd, sha256hex, keyBytes } from "../lib/vpsig.js";
import { CTX } from "../lib/pq.js";
import { AUDIT_BLOCK, createLeafBuilder, levelsFromLeaves, rootOf, prove, segmentTableHash } from "../lib/merkle.js";

// What this place's history rules accept, so the audit service never sends a change an older
// place would refuse and stall on (review 2026-12-17, finding 4).
export const PLACE_FEATURES = ["self-leave", "trash", "upload-ticket", "link-pass", "drop-pass", "payer-ticket", "upload-abort", "account-erase", "trash-over-request"];

export const VERSION = "0.11.0";
const HTTPError = (status, message) => Object.assign(new Error(message), { status });
const isStr = (x, max = 4096) => typeof x === "string" && x.length <= max;
export const TIP_ID_RE = /^tip:\/\/id\/[A-Z]{2}-[0-9a-f]{16}$/;

export async function createGateway(cfg) {
  // Local disk unless VAULT_STORE picks S3 or Azure (server/store.js).
  const store = cfg.store ?? await createStore({ env: cfg.storeEnv ?? process.env, dataDir: cfg.dataDir, placeId: cfg.placeId, quiet: cfg.quiet });
  await store.init();
  const brake = cfg.brake ?? createBrake({ dataDir: cfg.dataDir });
  const identity = cfg.identity ?? createIdentityResolver({ baseUrl: cfg.identityUrl });
  const identityAt = identity.at ?? ((t) => identity(t));
  // The audit service's signing keys (lib/rotation.js): the configured key, then every rotation
  // the audit service sent, kept on disk. During an overlap both keys are taken.
  const auditKeysFile = joinPath(cfg.dataDir ?? ".", "audit-keys.json");
  let auditPub = null;
  { let saved = null; try { saved = JSON.parse(await readFileFs(auditKeysFile, "utf8")); } catch {}
    const start = saved?.keys?.length ? saved : (cfg.auditKeys ?? cfg.auditPub ?? null);
    if (start) { auditPub = asRing("audit", start); await auditPub.ready; } }
  // Per-account allowance (SPEC section 16), replacing a fixed quota. The audit service signs an
  // allowance statement per account (closed test, paid up to a safety cap, or read-only during a
  // billing hold), pushes it here, and the owner's page attaches its own to an upload. Without
  // one, the closed-test default applies (VAULT_DEFAULT_ALLOWANCE_BYTES, formerly
  // VAULT_QUOTA_BYTES), unless this place requires a statement (VAULT_REQUIRE_ALLOWANCE=1).
  const defaultAllowance = cfg.defaultAllowanceBytes ?? cfg.quotaBytes ?? 10 * 2 ** 30;
  const allowFile = joinPath(cfg.dataDir ?? ".", "allowances.json");
  let allowances = {}; try { allowances = JSON.parse(await readFileFs(allowFile, "utf8")); } catch {}
  async function saveAllowances() { await writeFileFs(allowFile + ".tmp", JSON.stringify(allowances)); await renameFs(allowFile + ".tmp", allowFile); }
  const allowanceOk = (s, tip) => { const b = s?.body; return !!b && b.t === "tip-vault-allowance" && b.v === 1 && b.tip_id === tip && Number.isSafeInteger(b.issued_at) && Number.isSafeInteger(b.expires_at) && Number.isSafeInteger(b.max_bytes) && b.max_bytes >= 0 && typeof b.read_only === "boolean" && b.issued_at <= now() + MAX_SKEW_MS && !!auditPub && auditPub.verifyAt([b.issued_at], (pub) => ALLOW.verify(s, pub)); };
  // The newest valid statement wins. A hold stays in force until a newer statement lifts it; a
  // grant ends at its expiry.
  async function allowanceFor(tip, attached) {
    let best = allowances[tip] && allowanceOk(allowances[tip], tip) ? allowances[tip] : null;
    if (attached != null) {
      if (!allowanceOk(attached, tip)) throw HTTPError(400, "The allowance statement does not verify.");
      if (!best || attached.body.issued_at > best.body.issued_at) { best = attached; allowances[tip] = attached; await saveAllowances(); }
    }
    if (!best) return null;
    return best.body.read_only || best.body.expires_at > now() ? best.body : null;
  }
  // Per-place storage budget (VAULT_PLACE_BUDGET_BYTES): the most this place stores in total.
  // New uploads and new copies past it are refused; changes, removals and deletes always work.
  const placeBudget = cfg.placeBudgetBytes ?? null;
  // A place can start small and grow with use (VAULT_PLACE_BUDGET_START_BYTES): when the files here
  // would fill 80% of the current budget it doubles, up to placeBudget, before the upload is
  // refused. Every step is logged and kept across restarts.
  const budgetFile = joinPath(cfg.dataDir ?? ".", "storage-budget.json");
  const startBudget = cfg.placeBudgetStartBytes ?? null;
  let budgetNow = placeBudget, budgetSaving = Promise.resolve();
  if (startBudget != null) {
    if (!Number.isSafeInteger(startBudget) || startBudget <= 0 || (placeBudget != null && startBudget > placeBudget)) throw new Error("VAULT_PLACE_BUDGET_START_BYTES must be above zero and not above VAULT_PLACE_BUDGET_BYTES.");
    let saved = 0; try { const n = JSON.parse(await readFileFs(budgetFile, "utf8")).budget_bytes; if (Number.isSafeInteger(n)) saved = n; } catch {}
    budgetNow = Math.min(placeBudget ?? Infinity, Math.max(startBudget, saved));
  }
  const sizes = new Map(); let placeUsed = 0;
  const track = (id, m) => { const nb = m && m.state !== "purged" ? chargeOf(m) : 0; placeUsed += nb - (sizes.get(id) ?? 0); if (nb) sizes.set(id, nb); else sizes.delete(id); };
  for (const id of await store.listObjects()) { try { track(id, await store.getMeta(id)); } catch {} }
  { const put = store.putMeta.bind(store), del = store.deleteObjectData.bind(store);
    store.putMeta = async (id, mt) => { await put(id, mt); track(id, mt); };
    store.deleteObjectData = async (id) => { await del(id); track(id, null); }; }
  const storageState = () => ({ used_bytes: placeUsed, budget_bytes: placeBudget, full: placeBudget != null && placeUsed >= placeBudget, ...(startBudget != null ? { budget_now_bytes: budgetNow } : {}) });
  // Whether this many more bytes fit, growing the budget first when it may grow.
  function roomForBytes(adding) {
    const need = placeUsed + adding;
    if (placeBudget != null && need > placeBudget) return false;
    if (startBudget == null) return true;
    const max = placeBudget ?? Number.MAX_SAFE_INTEGER, from = budgetNow;
    while (need > budgetNow * 0.8 && budgetNow < max) budgetNow = Math.min(max, budgetNow * 2);
    if (budgetNow !== from) {
      const line = JSON.stringify({ budget_bytes: budgetNow, from_bytes: from, used_bytes: placeUsed, at: now() });
      if (!cfg.quiet) console.log("[vault] storage budget grew " + line);
      budgetSaving = budgetSaving.then(async () => { await writeFileFs(budgetFile + ".tmp", line); await renameFs(budgetFile + ".tmp", budgetFile); }).catch((e) => console.error("[vault] storage budget not saved:", e.message));
    }
    return need <= budgetNow;
  }
  async function saveAuditKeys() { await writeFileFs(auditKeysFile + ".tmp", JSON.stringify(auditPub.toJSON())); await renameFs(auditKeysFile + ".tmp", auditKeysFile); }
  const placeId = cfg.placeId;
  const purgeDelayMs = cfg.purgeDelayMs ?? 7 * 24 * 3600 * 1000;
  const uploadTtlMs = cfg.uploadTtlMs ?? 24 * 3600 * 1000;
  // With tickets on, a file its owner's device stored is kept only once the audit service has
  // taken it in (registered it), so nobody keeps files here that no bill counts (SPEC 16a).
  const unregisteredTtlMs = cfg.unregisteredTtlMs ?? 7 * 86400e3;
  // A payer upload (SPEC section 19) waits at most as long as the audit service reserves its
  // bytes against the payer, so the two never disagree about what the payer is charged.
  const PAYER_UNREGISTERED_MS = 25 * 3600e3;
  // One writer at a time per file for the record's history and state: the changes route and the
  // Trash sweep both read, change and write it (review 2026-12-19 round 2, finding 4).
  const fileLocks = new Map();
  async function withFile(id, fn) {
    const prev = fileLocks.get(id) ?? Promise.resolve(); let release;
    const mine = new Promise((r) => { release = r; }); const chained = prev.then(() => mine);
    fileLocks.set(id, chained); await prev;
    try { return await fn(); } finally { release(); if (fileLocks.get(id) === chained) fileLocks.delete(id); }
  }
  async function markRegistered(id, mt) { if (mt?.needs_registration && !mt.registered) { mt.registered = true; await store.putMeta(id, mt); } }
  const maxConcurrent = cfg.maxConcurrentUploads ?? 3;
  const maxObjects = cfg.maxObjectsPerOwner ?? 100000;
  const maxInflightPerIp = cfg.maxInflightPerIp ?? 16, maxInflight = cfg.maxInflight ?? 256;
  const now = cfg.now ?? (() => Date.now());
  const nonces = new Map();
  const ipHits = new Map(), inflight = new Map(); let inflightAll = 0;
  const levelCache = new Map();
  const verifyEntry = makeEntryVerifier({ identityAt, auditPub });
  const eraseFrom = cfg.eraseFrom !== undefined ? cfg.eraseFrom : ERASE_CHECK_FROM;
  // Team rosters from the TIP read replica: editors act for an organization owner, and a place
  // approved for an organization keeps files for its members.
  const membership = cfg.membership ?? (cfg.identityUrl ? createMembershipResolver({ baseUrl: cfg.identityUrl }) : null);
  const isEditor = membership ? (org, tip, at) => membership.isEditor(org, tip, at) : null;
  // Who this place keeps files for. "open": any TIP-ID. "approved": only TIP-IDs its operator
  // approved, or members of an organization it approved. Set by config and the admin route.
  const accessFile = joinPath(cfg.dataDir ?? ".", "access.json");
  let access = { mode: cfg.accessMode === "approved" ? "approved" : "open", allow: [...(cfg.allow ?? [])] };
  try { const f = JSON.parse(await readFileFs(accessFile, "utf8")); if (f && Array.isArray(f.allow)) access = { mode: f.mode === "approved" ? "approved" : access.mode, allow: f.allow }; } catch {}
  async function saveAccess() { await writeFileFs(accessFile + ".tmp", JSON.stringify(access)); await renameFs(accessFile + ".tmp", accessFile); }
  // The place on an organization's own TIP node (VAULT_NODE_ORG). It keeps files only for accounts
  // that store on that organization's storage: the organization, its team and the guests it let in.
  // VP decides who that is and signs it into the account's standing; the audit service repeats it
  // in the allowance statement this place already checks, so there is no list to keep here. Such a
  // statement ends by itself unless the audit service renews it, and every upload needs a ticket.
  const nodeOrg = cfg.nodeOrg ?? null;
  if (nodeOrg != null) {
    if (!TIP_ID_RE.test(nodeOrg)) throw new Error("VAULT_NODE_ORG must be the organization's TIP-ID.");
    if (!auditPub) throw new Error("VAULT_NODE_ORG needs VAULT_AUDIT_PUB, the key that signs who may store here.");
    access.mode = "approved";
  }
  const onNodeStorage = (tip) => nodeOrg != null && allowanceOk(allowances[tip], tip) && allowances[tip].body.expires_at > now() && allowances[tip].body.node_org === nodeOrg;
  async function approvedFor(tip) {
    if (access.mode !== "approved") return true;
    if (onNodeStorage(tip)) return true;
    if (access.allow.some((e) => e.tip_id === tip)) return true;
    for (const e of access.allow) if (e.kind === "org") {
      if (!membership) continue;
      try { if (await membership.isMember(e.tip_id, tip)) return true; } catch { throw HTTPError(503, "This place could not check its approvals right now. Try again in a minute."); }
    }
    return false;
  }
  async function mustBeApproved(tip) { if (!(await approvedFor(tip))) throw HTTPError(403, nodeOrg != null ? "This storage is for one organization, its team and the guests it lets in." : "This place keeps files only for TIP-IDs its operator approved."); }
  const ownerLocks = new Map();
  async function lockOwner(owner) {
    const prev = ownerLocks.get(owner) ?? Promise.resolve(); let release;
    const mine = new Promise((r) => { release = r; }); const chained = prev.then(() => mine);
    ownerLocks.set(owner, chained); await prev;
    return () => { release(); if (ownerLocks.get(owner) === chained) ownerLocks.delete(owner); };
  }

  // The fields of an account record (lib/keys.js createAccount); a place keeps and serves no others.
  const ACCOUNT_FIELDS = ["v", "tip_id", "salt", "wraps", "kem_pub", "kem_sk", "epoch", "acct_pub", "sig"];
  // ---------- helpers
  const readBody = (req, limit) => new Promise((resolve, reject) => {
    const chunks = []; let n = 0;
    req.on("data", (c) => { n += c.length; if (n > limit) { reject(HTTPError(413, "That request is too large.")); req.destroy(); } else chunks.push(c); });
    req.on("end", () => resolve(new Uint8Array(Buffer.concat(chunks)))); req.on("error", reject);
  });
  const json = (res, status, obj) => { res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff" }); res.end(JSON.stringify(obj)); };
  const bytes = (res, buf) => { res.writeHead(200, { "content-type": "application/octet-stream", "content-length": buf.length, "cache-control": "private, no-store", "x-content-type-options": "nosniff" }); res.end(buf); };
  // Strict JSON (spec section 8): no duplicate keys, integers only.
  const parseJson = (b) => { try { return parseStrict(b); } catch (e) { throw HTTPError(400, "That request is not valid JSON (" + e.message.replace(/^strict JSON: /, "") + ")."); } };
  const rateLimit = (key, max) => { const t = Math.floor(now() / 60000); const k = key + "|" + t; const v = (ipHits.get(k) ?? 0) + 1; ipHits.set(k, v); if (ipHits.size > 50000) ipHits.clear(); if (v > max) throw HTTPError(429, "Too many requests. Try again in a minute."); };

  // A certificate checked against the TIP-ID key valid at time `at` (the statement's own time
  // for statements the audit service relays, so a later key change does not break repair).
  async function certAt(cert, at) {
    const tipId = cert?.body?.tip_id; if (!TIP_ID_RE.test(tipId ?? "")) throw HTTPError(401, "Missing certificate.");
    let pub; try { pub = await identityAt(tipId, at); } catch { throw HTTPError(401, "This TIP-ID could not be checked right now."); }
    const v = await verifyDeviceCert(cert, pub, at);
    if (!v.ok) throw HTTPError(401, "Device certificate refused: " + v.why + ".");
    return v;
  }
  async function certNow(cert) {
    const tipId = cert?.body?.tip_id; if (!TIP_ID_RE.test(tipId ?? "")) throw HTTPError(401, "Missing certificate.");
    let pub; try { pub = await identity(tipId); } catch { throw HTTPError(401, "This TIP-ID could not be checked right now."); }
    const v = await verifyDeviceCert(cert, pub, now());
    if (!v.ok) throw HTTPError(401, "Device certificate refused: " + v.why + ".");
    return v;
  }

  // The signature is checked over the headers, with the body hash the request names, before any
  // body is read; the body read afterwards must have that hash (review B, CR-B-9). A request
  // signed before this place started is refused, since the nonce list starts empty (CR-B-11).
  const startedAt = now();
  async function authenticate(req, path, bodyHash) {
    const h = req.headers;
    const fresh = (r) => { if (r.ts < startedAt) throw HTTPError(401, "Request refused: it was signed before this place started. Try again."); };
    if (h["x-tip-vault-service"] === "audit") {
      if (!auditPub) throw HTTPError(401, "Service access is not configured.");
      // Any audit-service key valid now (both, during a rotation's overlap).
      let r = { ok: false, why: "no audit key is valid now" };
      for (const pub of auditPub.at(now())) { r = await verifyRequestSig({ method: req.method, path, bodyHash, headers: h, devicePub: pub, aud: placeId, now: now() }); if (r.ok) break; }
      if (!r.ok) throw HTTPError(401, "Service signature refused: " + r.why + ".");
      fresh(r); useNonce(r.nonce, r.ts);
      return { service: true };
    }
    if (!h["x-tip-vault-cert"]) throw HTTPError(401, "Sign in to your vault first.");
    let cert; try { cert = parseCertHeader(h["x-tip-vault-cert"]); } catch { throw HTTPError(401, "Unreadable certificate."); }
    const v = await certNow(cert);
    const r = await verifyRequestSig({ method: req.method, path, bodyHash, headers: h, devicePub: v.devicePub, aud: placeId, now: now() });
    if (!r.ok) throw HTTPError(401, "Request refused: " + r.why + ".");
    fresh(r); useNonce(r.nonce, r.ts);
    return { tipId: v.tipId, devicePub: v.devicePub, cert };
  }
  function useNonce(n, ts) {
    const t = now(); if (nonces.size > 200000) for (const [k, e] of nonces) if (e < t) nonces.delete(k);
    if (nonces.has(n)) throw HTTPError(401, "This request was already used.");
    nonces.set(n, ts + 10 * 60 * 1000);
  }

  // m.owner is the creator, who is charged for the space. Who may open or manage the file
  // comes from its history (m.file_state): owners and the people it is shared with.
  const isCreator = (a, m) => !!a.tipId && m.owner === a.tipId;
  const isOwner = (a, m) => !!a.tipId && !!m.file_state && ownerIn(m.file_state, a.tipId);
  // Owners and readers from the file's history; an editor's team lock counts only while the
  // roster says they are still an editor of that organization.
  async function opens(st, tip) {
    if (!st || !tip || !servesTo(st, tip, now())) return false;
    if (ownerIn(st, tip) || isReader(st, tip)) return true;
    const t = teamLock(st, tip); if (!t || !membership) return false;
    try { return await membership.isEditor(t.org, tip, now()); } catch { throw HTTPError(503, "The organization's team could not be checked right now."); }
  }
  async function mustRead(a, m) { if (!(a.service || (await opens(m.file_state, a.tipId)) || (m.state === "deleted" && isOwner(a, m)))) throw HTTPError(404, "No such file."); }
  const asState = (e) => { if (e instanceof StateError) throw HTTPError(400, "Change refused: " + e.message + "."); throw e; };
  async function loadMeta(id) { const m = await store.getMeta(id); if (!m || m.state === "purged") throw HTTPError(404, "No such file."); return m; }
  const segSize = (m) => m.header.seg;
  const expectedLen = (m, i) => (i < m.n - 1 ? segSize(m) + TAG : m.stored_len - (segSize(m) + TAG) * (m.n - 1));

  // A signed statement plus the device certificate that signed it, checked at a given time.
  const KINDS = { receipt: RECEIPT, library: LIB, tombstone: TOMB, self: SELF };
  async function checkSigned(kind, s, cert, at) {
    if (!s?.body) throw HTTPError(400, `Missing ${kind}.`);
    const v = await certAt(cert, at);
    if (!KINDS[kind].verify(s, v.devicePub)) throw HTTPError(400, `The ${kind} signature does not verify.`);
    return v;
  }
  // A statement about a file relayed by the audit service must be dated after the file was
  // stored (the owner's receipt) and not in the future. An old device key, or a TIP-ID key
  // rotated out before the file existed, cannot sign for it (security review round 2, H2).
  function inWindow(mt, at) {
    const from = mt?.receipt?.body?.created_at ?? mt?.created_at ?? 0;
    if (!Number.isSafeInteger(at) || at < from || at > now() + MAX_SKEW_MS) throw HTTPError(400, "That statement is dated outside this file's life.");
    return at;
  }
  function checkStanzaShape(h) { try { checkHeaderShape(h); } catch (e) { throw HTTPError(400, "Bad header: " + e.message + "."); } }
  // ---------- routes
  async function route(req, res) {
    const url = new URL(req.url, "http://x"); const path = url.pathname; const m = req.method;
    const seg = path.split("/").filter(Boolean);
    if (seg[0] !== "v1" || seg[1] !== "vault") throw HTTPError(404, "Not found.");
    const ip = clientIp(req);
    // Every request counts against its address before any lookup or signature check.
    rateLimit("ip|" + ip, cfg.ipPerMinute ?? 2400);

    if (m === "GET" && seg[2] === "health" && seg.length === 3) return json(res, 200, { ok: true, version: VERSION, features: PLACE_FEATURES, place_id: placeId, region: cfg.region, domain: cfg.domain, access: access.mode, brake: brake.state(), storage: storageState(), audit_keys: auditPub ? auditPub.toJSON().keys.map((k) => ({ id: k.id, from: k.from, until: k.until })) : [] });

    // Encrypted account record: readable without sign-in, so recovery needs only the code
    // and a signed-in TIP-ID. It contains only wrapped keys; library state is not shown.
    if (m === "GET" && seg[2] === "account" && seg.length === 4) {
      rateLimit("acct|" + ip, 30);
      let tip; try { tip = decodeURIComponent(seg[3]); } catch { throw HTTPError(400, "Bad TIP-ID."); }
      if (!TIP_ID_RE.test(tip)) throw HTTPError(400, "Bad TIP-ID.");
      const rec = await store.getAccount(tip);
      if (!rec) return json(res, 404, { error: "No vault for this TIP-ID here." });
      // Only the fields recovery needs (review B, CR-B-12); nothing the place added.
      const pub = {}; for (const k of ACCOUNT_FIELDS) if (rec[k] !== undefined) pub[k] = rec[k];
      return json(res, 200, { record: pub });
    }

    // A share link (SPEC section 20): reads of one file with the audit service's short pass for
    // this file at this place, no TIP-ID. Only while the file is stored and not in Trash or
    // being deleted; only what decrypting it needs.
    if (m === "GET" && req.headers["x-tip-vault-link-pass"] != null && seg[2] === "objects" && (seg.length === 4 || (seg.length === 5 && seg[4] === "table") || (seg.length === 6 && seg[4] === "segments"))) {
      rateLimit("lp|" + ip, cfg.linkReadsPerMinute ?? 3000);
      let pass; try { pass = JSON.parse(new TextDecoder().decode(unb64(String(req.headers["x-tip-vault-link-pass"])))); } catch { throw HTTPError(401, "Bad link pass."); }
      const pb = pass?.body, id = seg[3], t = now();
      if (!pb || pb.t !== "tip-vault-link-pass" || pb.v !== 1 || pb.object_id !== id || pb.place_id !== placeId || !Number.isSafeInteger(pb.issued_at) || !Number.isSafeInteger(pb.expires_at) || pb.expires_at <= t || pb.issued_at > t + MAX_SKEW_MS || pb.expires_at - pb.issued_at > 15 * 60e3 + MAX_SKEW_MS || !auditPub || !auditPub.verifyAt([pb.issued_at], (pub) => LINKPASS.verify(pass, pub))) throw HTTPError(403, "This link pass is not valid. Open the link again.");
      const mt = await loadMeta(id);
      const fs = mt.file_state;
      if (mt.state !== "stored" || fs?.trash || fs?.deletion || fs?.deleted) throw HTTPError(410, "This file is no longer shared by this link.");
      if (seg.length === 4) return json(res, 200, { object_id: id, owner: mt.owner, header: headerCore(mt.header), receipt: mt.receipt, owner_cert: mt.owner_cert, record: mt.record, slot: mt.slot, n: mt.n, stored_len: mt.stored_len });
      if (seg[4] === "table") { const tb = await store.getTable(id); if (!tb) throw HTTPError(404, "No segment table."); return bytes(res, tb); }
      const sg = await store.getSegment(id, Number(seg[5])); if (!sg) throw HTTPError(404, "No such segment."); return bytes(res, sg);
    }
    // An upload through a request link (SPEC section 22): someone without a TIP-ID sends one file,
    // encrypted on their device to the owner's sharing key, with the audit service's short pass
    // for that file at this place. It waits in quarantine, readable by its owner only, until the
    // owner accepts or declines it, or 14 days pass.
    if (req.headers["x-tip-vault-drop-pass"] != null && seg[2] === "drops") {
      rateLimit("dp|" + ip, cfg.dropWritesPerMinute ?? 3000);
      let pass; try { pass = JSON.parse(new TextDecoder().decode(unb64(String(req.headers["x-tip-vault-drop-pass"])))); } catch { throw HTTPError(401, "Bad upload pass."); }
      const pb = pass?.body, t = now();
      if (!pb || pb.t !== "tip-vault-drop-pass" || pb.v !== 1 || pb.place_id !== placeId || !TIP_ID_RE.test(pb.owner ?? "") || !Number.isSafeInteger(pb.max_len) || !Number.isSafeInteger(pb.issued_at) || !Number.isSafeInteger(pb.expires_at) || pb.expires_at <= t || pb.issued_at > t + MAX_SKEW_MS || pb.expires_at - pb.issued_at > 3 * 3600e3 + MAX_SKEW_MS || !auditPub || !auditPub.verifyAt([pb.issued_at], (pub) => DROPPASS.verify(pass, pub))) throw HTTPError(403, "This upload pass is not valid. Start the upload again.");
      if (brake.engaged) { res.setHeader("retry-after", "60"); throw HTTPError(503, "This place is busy. Try again in a minute."); }
      if (m === "POST" && seg.length === 3) {
        const b = parseJson(await readBody(req, 2 * 2 ** 20));
        const { object_id: id, header, record, n, stored_len } = b;
        if (id !== pb.object_id) throw HTTPError(403, "This pass is for another file.");
        if (!header || await objectId(header) !== id) throw HTTPError(400, "The object id does not match the header.");
        checkStanzaShape(header);
        if (header.owner !== pb.owner || header.stanzas.length !== 1) throw HTTPError(400, "An upload for this request is locked to its owner only.");
        const stride = header.seg + TAG;
        if (![SEG_SMALL, SEG_LARGE].includes(header.seg) || !Number.isSafeInteger(n) || n < 1 || !Number.isSafeInteger(stored_len) || stored_len - stride * (n - 1) < TAG + 1 || stored_len > stride * n) throw HTTPError(400, "Bad sizes.");
        if (stored_len > pb.max_len) throw HTTPError(413, "This file is larger than the request allows.");
        if (!record || !isStr(record.iv, 64) || !isStr(record.ct, 65536)) throw HTTPError(400, "Bad file record.");
        if (await store.getMeta(id) || await store.getTombstone(id)) throw HTTPError(409, "This object id is taken.");
        await mustBeApproved(pb.owner);
        if (!roomForBytes(stored_len)) throw HTTPError(507, "This place is full. Try again later.");
        await store.putMeta(id, { object_id: id, owner: pb.owner, header, record, slot: 0, n, stored_len, state: "uploading", drop: { request_id: pb.request_id }, created_at: t, expires_at: t + 3 * 3600e3 });
        return json(res, 200, { ok: true });
      }
      const id = seg[3]; const mt = id ? await store.getMeta(id) : null;
      if (!mt || !mt.drop || id !== pb.object_id || mt.owner !== pb.owner) throw HTTPError(404, "No such upload.");
      if (mt.state !== "uploading") throw HTTPError(409, "This upload is finished.");
      if (m === "PUT" && seg.length === 6 && seg[4] === "segments") {
        const i = Number(seg[5]); const body = await readBody(req, SEG_LARGE + TAG);
        if (!Number.isSafeInteger(i) || i < 0 || i >= mt.n) throw HTTPError(400, "Bad segment number.");
        if (body.length !== expectedLen(mt, i)) throw HTTPError(400, "Segment has the wrong length.");
        await store.putSegment(id, i, body); return json(res, 200, { ok: true });
      }
      if (m === "PUT" && seg.length === 5 && seg[4] === "table") {
        const body = await readBody(req, 32 * mt.n + 1);
        if (body.length !== 32 * mt.n) throw HTTPError(400, "The segment table has the wrong length.");
        await store.putTable(id, body); return json(res, 200, { ok: true });
      }
      if (m === "POST" && seg.length === 5 && seg[4] === "complete") {
        const b = parseJson(await readBody(req, 4096));
        if (!isStr(b.place_root, 64) || unb64(b.place_root).length !== 32) throw HTTPError(400, "Bad root.");
        const table = await store.getTable(id); if (!table || table.length !== 32 * mt.n) throw HTTPError(409, "The segment table is missing.");
        const lb = createLeafBuilder();
        for (let i = 0; i < mt.n; i++) { const s = await store.getSegment(id, i); if (!s) throw HTTPError(409, `Segment ${i} is missing.`); await lb.push(s); }
        const leaves = await lb.finish();
        if (b64(await rootOf(await levelsFromLeaves(leaves))) !== b.place_root) throw HTTPError(422, "The stored bytes do not match the expected root.");
        await store.putLeaves(id, concat(...leaves));
        Object.assign(mt, { state: "quarantined", place_root: b.place_root, quarantined_at: now(), expires_at: now() + (cfg.quarantineMs ?? 14 * 86400e3) });
        await store.putMeta(id, mt);
        return json(res, 200, { ok: true, state: "quarantined" });
      }
      throw HTTPError(404, "Not found.");
    }
    // Cheap checks before reading any body (security review M12).
    if (m !== "GET") { const why = precheck(req.headers, now()); if (why) throw HTTPError(401, "Request refused: " + why + "."); }
    const isSegPut = m === "PUT" && seg[2] === "objects" && seg[4] === "segments";
    const limit = isSegPut ? SEG_LARGE + TAG : seg[4] === "thumb" ? 65536 + 64 : 2 * 2 ** 20;
    const EMPTY = "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"; // b64(SHA-256(""))
    const bodyHash = m === "GET" ? EMPTY : String(req.headers["x-tip-vault-body"] ?? "");
    if (!/^[A-Za-z0-9_-]{43}$/.test(bodyHash)) throw HTTPError(401, "Request refused: missing body hash.");
    const a = await authenticate(req, path + url.search, bodyHash);
    rateLimit((a.tipId ?? "svc") + "|" + ip, a.service ? 100000 : 600);
    const body = m === "GET" ? new Uint8Array(0) : await readBody(req, limit);
    if (m !== "GET" && b64(await sha256(body)) !== bodyHash) throw HTTPError(400, "The body does not match its signed hash.");

    if (m === "PUT" && seg[2] === "account" && seg.length === 3) {
      const { record } = parseJson(body);
      if (!record || !isStr(record.tip_id, 128) || !Array.isArray(record.wraps) || record.wraps.length > 32) throw HTTPError(400, "Bad account record.");
      if (Object.keys(record).some((k) => !ACCOUNT_FIELDS.includes(k) && k !== "library_state")) throw HTTPError(400, "The account record has an unknown field.");
      if (a.service || record.tip_id !== a.tipId) throw HTTPError(403, "You can only store your own account record.");
      await mustBeApproved(a.tipId);
      if (!verifyAccountRecord(record)) throw HTTPError(400, "The account record is not signed by its own account key.");
      const prev = await store.getAccount(record.tip_id);
      if (prev) {
        // Only the holder of the same master key may replace a record, and only forward.
        if (record.acct_pub !== prev.acct_pub) throw HTTPError(409, "A vault already exists for this TIP-ID. Recover it with your code instead of setting up again.");
        if (!(record.epoch > prev.epoch)) return json(res, 200, { ok: true, state: "already newer" });
      }
      const { library_state: _drop, ...clean } = record;
      await store.putAccount(record.tip_id, { ...clean, library_state: prev?.library_state ?? null });
      return json(res, 200, { ok: true });
    }

    // The account record of a vault its owner deleted (SPEC section 24). It takes the owner's own
    // signed request, made after a fresh fingerprint or face check and at least 30 days old, and
    // the audit service's order for it. Never while this place keeps a file the account pays for.
    if (m === "DELETE" && seg[2] === "account" && seg.length === 3) {
      if (!a.service) throw HTTPError(403, "Audit service only.");
      const { request: rq, cert, order } = parseJson(body);
      const rb = rq?.body, ob = order?.body;
      if (rb?.t !== "tip-vault-erase" || rb.v !== 1 || rb.op !== "erase" || !Number.isSafeInteger(rb.at) || rb.at > now() - ERASE_WAIT_MS) throw HTTPError(403, "This request cannot delete a vault.");
      const v = await certAt(cert, rb.at);
      if (v.tipId !== rb.by || !eraseScope(v) || !VERASE.verify(rq, v.devicePub)) throw HTTPError(403, "The owner did not sign this.");
      if (ob?.t !== "tip-vault-account-erase" || ob.v !== 1 || ob.tip_id !== rb.by || ob.request_id !== rb.request_id || ob.request_sha256 !== sha256hex(canon(rb)) || !Number.isSafeInteger(ob.at) || Math.abs(now() - ob.at) > MAX_SKEW_MS || !auditPub?.verifyAt([ob.at, now()], (pub) => ACCERASE.verify(order, pub))) throw HTTPError(403, "The audit service did not sign this.");
      if (store.billedObjects(rb.by).some((x) => !["deleted", "purged"].includes(x.state))) throw HTTPError(409, "This place still keeps files of this vault.");
      // The request names the vault it was made for, so it never deletes one set up later.
      const rec = await store.getAccount(rb.by);
      if (typeof rb.acct_pub !== "string") throw HTTPError(400, "The request must name the vault it is for.");
      // Another vault is here, so the one it names is already gone. This one stays as it is.
      if (rec && rec.acct_pub !== rb.acct_pub) return json(res, 200, { ok: true, other_vault: true });
      await store.deleteAccount(rb.by);
      if (allowances[rb.by]) { delete allowances[rb.by]; await saveAllowances(); }
      return json(res, 200, { ok: true });
    }

    // Uploads waiting in quarantine (SPEC section 22): their owner and the audit service read
    // them; the owner accepts by storing the file anew, then it is deleted, or declines.
    if (seg[2] === "drops" && seg.length >= 4) {
      const id = seg[3]; const mt = await store.getMeta(id);
      if (!mt || !mt.drop || !(a.service || mt.owner === a.tipId)) throw HTTPError(404, "No such upload.");
      if (m === "GET" && seg.length === 4) return json(res, 200, { object_id: id, owner: mt.owner, header: mt.header, record: mt.record, slot: mt.slot, n: mt.n, stored_len: mt.stored_len, state: mt.state, request_id: mt.drop.request_id, quarantined_at: mt.quarantined_at ?? null, expires_at: mt.expires_at });
      // A tombstone stays, so the same upload pass cannot send this file again (review: a used pass).
      if (m === "DELETE" && seg.length === 4) { await store.deleteObjectData(id); await store.putTombstone(id, { drop: true, at: now() }); return json(res, 200, { ok: true }); }
      if (mt.state !== "quarantined") throw HTTPError(409, "This upload is not finished.");
      if (m === "GET" && seg.length === 5 && seg[4] === "table") { const tb = await store.getTable(id); if (!tb) throw HTTPError(404, "No segment table."); return bytes(res, tb); }
      if (m === "GET" && seg.length === 6 && seg[4] === "segments") { const sg = await store.getSegment(id, Number(seg[5])); if (!sg) throw HTTPError(404, "No such segment."); return bytes(res, sg); }
      throw HTTPError(404, "Not found.");
    }
    if (m === "POST" && seg[2] === "objects" && seg.length === 3) {
      const b = parseJson(body);
      const { object_id: id, header, record, slot, n, stored_len, places } = b;
      if (!a.service && brake.engaged) { res.setHeader("retry-after", "60"); throw HTTPError(503, "This place is busy. Your upload will retry by itself."); }
      if (!isStr(id, 64)) throw HTTPError(400, "Missing object id.");
      if (await store.getTombstone(id)) throw HTTPError(410, "This file was deleted.");
      if (!header || await objectId(header) !== id) throw HTTPError(400, "The object id does not match the header.");
      checkStanzaShape(header);
      if (!a.service && header.owner !== a.tipId) throw HTTPError(403, "You can only store files you own.");
      if (!Number.isSafeInteger(slot) || slot < 0 || slot > 7) throw HTTPError(400, "Bad place slot.");
      const stride = header.seg + TAG;
      if (![SEG_SMALL, SEG_LARGE].includes(header.seg) || !Number.isSafeInteger(n) || n < 1 || !Number.isSafeInteger(stored_len) || stored_len - stride * (n - 1) < TAG + 1 || stored_len > stride * n) throw HTTPError(400, "Bad size.");
      if (!record || !isStr(record.iv, 64) || !isStr(record.ct, 1 << 20)) throw HTTPError(400, "Bad file record.");
      let owner = a.tipId, receipt = null, ownerCert = null, fileState = null, log = [], firstHeader = header, selfLocks = {};
      if (a.service) {
        // A copy relayed by the audit service carries the owner's receipt, the first header and
        // the file's whole history. The place checks every signature and replays every change,
        // so a bad source place cannot pass on a forged header, owner or share.
        receipt = b.receipt; ownerCert = b.owner_cert;
        const rv = await checkSigned("receipt", receipt, ownerCert, receipt?.body?.created_at);
        const rb = receipt.body; owner = rb.owner;
        if (header.owner !== owner) throw HTTPError(400, "The header names another owner.");
        if (rb.v !== 2 || rv.tipId !== owner || rb.object_id !== id || rb.core_hash !== b64(await coreHash(header)) || rb.stored_len !== stored_len || rb.n !== n || rb.record_hash !== b64(await sha256(canon(record)))) throw HTTPError(400, "The receipt does not match this file.");
        firstHeader = b.first_header ?? header;
        try { checkHeaderShape(firstHeader); } catch { throw HTTPError(400, "Bad first header."); }
        if (coreCanon(firstHeader) !== coreCanon(header) || rb.header_hash !== await headerHash(firstHeader)) throw HTTPError(400, "The first header is not the one the owner stored.");
        log = Array.isArray(b.log) ? b.log : [];
        const r = await replay({ objectId: id, creator: owner, firstHeader, log, verifyEntry, notBefore: rb.created_at, isEditor, eraseFrom }).catch(asState);
        if (r.state.deleted || trashDue(r.state, now())) throw HTTPError(410, "This file was deleted.");
        if (r.state.payer && r.state.payer !== (b.payer ?? null)) throw HTTPError(400, "The file's history names another payer.");
        if (await headerHash(r.header) !== await headerHash(header)) throw HTTPError(400, "The header does not match the file's history.");
        fileState = r.state;
        for (const [tip, sl] of Object.entries(b.self_locks && typeof b.self_locks === "object" ? b.self_locks : {}).slice(0, 256)) {
          const at = sl?.lock?.body?.at;
          if (!canOpen(fileState, tip) || !Number.isSafeInteger(at) || at < rb.created_at || at > now() + MAX_SKEW_MS) continue;
          try { const sv = await checkSigned("self", sl.lock, sl.cert, at); if (sv.tipId === tip && sl.lock.body.to_tip_id === tip && sl.lock.body.object_id === id) selfLocks[tip] = { lock: sl.lock, cert: sl.cert }; } catch {}
        }
      } else {
        fileState = await initialState({ objectId: id, creator: a.tipId, header, at: now() }).catch(asState);
      }
      if (!isStr(owner, 128)) throw HTTPError(400, "Missing owner.");
      // An approved-only place keeps files only for the creators it approved, whoever sends them.
      // On an organization's node the account that pays for the file counts instead (below).
      if (nodeOrg == null) await mustBeApproved(owner);
      // The first copy of a file comes from its owner's device only with the audit service's
      // ticket for this file at this place, one ticket per file. Every other copy is made by the
      // audit service, which keeps a file in at most the places its account allows (SPEC 16a).
      // A ticket that names a payer (an editor adding to someone's shared folder, SPEC section
      // 19) is checked whatever the switch: the file then counts toward the payer's allowance here.
      let payer = null;
      if (!a.service && ((cfg.requireTicket ?? false) || nodeOrg != null || b.ticket?.body?.payer != null)) {
        const tk = b.ticket, tb = tk?.body;
        if (!tb || tb.t !== "tip-vault-upload-ticket" || tb.v !== 1 || tb.object_id !== id || tb.place_id !== placeId || tb.owner !== owner || !Number.isSafeInteger(tb.expires_at) || tb.expires_at < now() || !Number.isSafeInteger(tb.issued_at) || tb.issued_at > now() + MAX_SKEW_MS || !auditPub || !auditPub.verifyAt([tb.issued_at], (pub) => TICKET.verify(tk, pub))) throw HTTPError(403, "Ask your vault for an upload ticket for this file, then upload again.");
        if (tb.payer != null) {
          if (!TIP_ID_RE.test(tb.payer) || tb.payer === owner) throw HTTPError(403, "Ask your vault for an upload ticket for this file, then upload again.");
          // A payer ticket carries the most it lets the payer be charged for this file.
          if (!Number.isSafeInteger(tb.max_stored) || stored_len > tb.max_stored) throw HTTPError(403, "This file is larger than its upload ticket allows.");
          payer = tb.payer;
        }
      }
      // A copy the audit service makes carries the payer it keeps for the file.
      if (a.service && b.payer != null) { if (!TIP_ID_RE.test(b.payer) || b.payer === owner) throw HTTPError(400, "Bad payer."); payer = b.payer; }
      const billed = payer ?? owner;
      if (nodeOrg != null) {
        if (!a.service && b.allowance != null) await allowanceFor(billed, b.allowance);   // the newest statement first
        await mustBeApproved(billed);
      }
      const existing = await store.getMeta(id);
      if (existing && (existing.owner !== owner || existing.drop)) throw HTTPError(409, "This object id is taken.");
      if (existing && existing.state === "stored") return json(res, 200, { ok: true, state: "stored" });
      // Copies the audit service makes count toward the owner's allowance too (review M13).
      // One upload start at a time per owner, so the checks below cannot be raced.
      // The uploader's and the billed account's checks run one at a time, locks in one order.
      const releases = []; for (const t of [...new Set([owner, billed])].sort()) releases.push(await lockOwner(t));
      const release = () => { for (const r of releases.reverse()) r(); };
      try {
        const mine = store.ownerObjects(owner);
        if (mine.length >= maxObjects) throw HTTPError(413, "You have reached the number of files this place keeps for one person.");
        // Bytes count toward whoever pays for them here: their own files and files billed to them.
        const used = await store.usedBytes(billed), adding = stored_len + (record.ct?.length ?? 0) + OBJECT_OVERHEAD;
        // The account's allowance from the audit service (SPEC section 16). A held account is
        // read-only: no new files, while open, download and delete keep working. Copies the
        // audit service makes of existing files are not new files. With a payer, the payer's.
        const al = await allowanceFor(billed, a.service ? null : (b.allowance ?? null));
        if (!al && cfg.requireAllowance && !a.service) throw HTTPError(403, "Ask your vault for a fresh storage allowance, then upload again.");
        if (al?.read_only && !a.service) throw HTTPError(403, "This vault is read-only while its storage bill is unpaid. Files still open, download and delete.");
        if (used + adding > (al ? al.max_bytes : defaultAllowance)) throw HTTPError(413, "This would go over your storage allowance.");
        if (!roomForBytes(adding)) throw HTTPError(507, "This place is full. Your vault will keep the file in another place.");
        if (!a.service) {
          const open = mine.filter((x) => x.state === "uploading" && x.expires_at > now()).length;
          if (open >= maxConcurrent) throw HTTPError(429, `You can upload ${maxConcurrent} files at a time. Wait for one to finish.`);
        }
        const madeAt = now(); // one reading, so the waits below are exactly as long as they say
        await store.putMeta(id, { id, owner, ...(payer ? { payer } : {}), header, header_hash: await headerHash(header), first_header: firstHeader, file_state: fileState, log, self_locks: selfLocks, receipt, owner_cert: ownerCert, record, slot, n, stored_len, places: Array.isArray(places) ? places.filter((x) => isStr(x, 64)).slice(0, 16) : [], state: "uploading", created_at: madeAt, expires_at: madeAt + uploadTtlMs , ...(!a.service && ((cfg.requireTicket ?? false) || payer) ? { needs_registration: true, unregistered_until: madeAt + (payer ? Math.min(unregisteredTtlMs, PAYER_UNREGISTERED_MS) : unregisteredTtlMs) } : {})});
      } finally { release(); }
      return json(res, 201, { ok: true, state: "uploading" });
    }

    if (seg[2] === "objects" && isStr(seg[3], 64)) {
      const id = seg[3];
      // Its creator gives up an upload that never finished: nothing was ever stored for anyone,
      // so it goes at once, with its upload slot and its bytes, and no tombstone.
      if (m === "POST" && seg[4] === "abort" && seg.length === 5) {
        return await withFile(id, async () => {
          const mt = await store.getMeta(id);
          if (!mt || mt.drop || !isCreator(a, mt)) throw HTTPError(404, "No such upload.");
          if (mt.state !== "uploading" || mt.registered || mt.receipt || mt.completed_at) throw HTTPError(409, "This upload is finished; it can only be deleted.");
          await store.deleteObjectData(id); levelCache.delete(id);
          return json(res, 200, { ok: true });
        });
      }
      if (m === "PUT" && seg[4] === "segments" && seg.length === 6) {
        return await withFile(id, async () => {
          const mt = await loadMeta(id); const i = Number(seg[5]);
          if (!(a.service || isCreator(a, mt)) || mt.state !== "uploading") throw HTTPError(403, "You cannot add to this file.");
          if (a.service ? !brake.allowRepair(body.length) : brake.engaged) { res.setHeader("retry-after", "30"); throw HTTPError(503, "This place is busy. Retrying shortly."); }
          if (!Number.isSafeInteger(i) || i < 0 || i >= mt.n) throw HTTPError(400, "Bad segment number.");
          if (body.length !== expectedLen(mt, i)) throw HTTPError(400, "Segment has the wrong length.");
          await store.putSegment(id, i, body);
          return json(res, 200, { ok: true });
        });
      }
      // The segment table: one hash per unsealed segment, checked against the receipt at complete.
      if (m === "PUT" && seg[4] === "table" && seg.length === 5) {
        const mt = await loadMeta(id);
        if (!(a.service || isCreator(a, mt)) || mt.state !== "uploading") throw HTTPError(403, "You cannot add to this file.");
        if (body.length !== 32 * mt.n) throw HTTPError(400, "The segment table has the wrong length.");
        await store.putTable(id, body); return json(res, 200, { ok: true });
      }
      if (m === "PUT" && seg[4] === "thumb") {
        const mt = await loadMeta(id); if (!(a.service || isCreator(a, mt))) throw HTTPError(403, "Not yours.");
        // The thumbnail is part of the creator's receipt (thumb_hash), so it is set only while uploading.
        if (mt.state !== "uploading") throw HTTPError(409, "The thumbnail can only be sent with the file.");
        if (![12 + 16384 + 16, 12 + 65536 + 16].includes(body.length)) throw HTTPError(400, "Bad thumbnail size.");
        await store.putThumb(id, body); return json(res, 200, { ok: true });
      }
      if (m === "POST" && seg[4] === "complete") {
        return await withFile(id, async () => {
          const mt = await loadMeta(id); const b = parseJson(body);
          if (!(a.service || isCreator(a, mt))) throw HTTPError(403, "Not yours.");
          if (mt.state === "stored") return json(res, 200, { ok: true, state: "stored" });
          let rcpt = mt.receipt, ownerCert = mt.owner_cert;
          if (!a.service) {
            rcpt = b.receipt; ownerCert = a.cert;
            const rv = await checkSigned("receipt", rcpt, ownerCert, now());
            const rb = rcpt.body;
            if (!Number.isSafeInteger(rb.created_at) || Math.abs(now() - rb.created_at) > MAX_SKEW_MS) throw HTTPError(400, "The receipt must be dated now.");
            if (rb.v !== 2 || rb.object_id !== id || rb.owner !== mt.owner || rv.tipId !== mt.owner || rb.core_hash !== b64(await coreHash(mt.header)) || rb.stored_len !== mt.stored_len || rb.n !== mt.n || rb.record_hash !== b64(await sha256(canon(mt.record))) || rb.header_hash !== mt.header_hash) throw HTTPError(400, "The receipt does not match this file.");
          }
          if (!isStr(b.place_root, 64) || unb64(b.place_root).length !== 32) throw HTTPError(400, "Bad root.");
          // The segment table and the thumbnail must be the ones the creator signed for.
          const table = await store.getTable(id);
          if (!table || table.length !== 32 * mt.n || (await segmentTableHash(mt.n, table)) !== rcpt?.body?.seg_table) throw HTTPError(422, "The segment table does not match the creator's receipt.");
          const th = await store.getThumb(id);
          if ((th ? b64(await sha256(th)) : null) !== (rcpt?.body?.thumb_hash ?? null)) throw HTTPError(422, "The thumbnail does not match the creator's receipt.");
          const lb = createLeafBuilder();
          for (let i = 0; i < mt.n; i++) { const s = await store.getSegment(id, i); if (!s) throw HTTPError(409, `Segment ${i} is missing.`); await lb.push(s); }
          const leaves = await lb.finish();
          if (b64(await rootOf(await levelsFromLeaves(leaves))) !== b.place_root) throw HTTPError(422, "The stored bytes do not match the expected root.");
          await store.putLeaves(id, concat(...leaves));
          Object.assign(mt, { receipt: rcpt, owner_cert: ownerCert, place_root: b.place_root, state: "stored", stored_at: now() }); delete mt.expires_at;
          await store.putMeta(id, mt);
          return json(res, 200, { ok: true, state: "stored" });
        });
      }
      if (m === "GET" && seg.length === 4) {
        const mt = await loadMeta(id); await mustRead(a, mt);
        if (mt.state === "deleted" && !a.service) throw HTTPError(410, "This file was deleted.");
        // Owners, the people a file is shared with and the audit service see the whole history,
        // so each of them can check every change themselves. Headers inside it are left out here
        // (GET .../history returns them) to keep this answer small.
        const log = (mt.log ?? []).map(({ header: _h, ...e }) => e);
        const mySelfLock = a.service ? null : mt.self_locks?.[a.tipId] ?? null;
        return json(res, 200, { object_id: id, owner: mt.owner, header: mt.header, header_hash: mt.header_hash, receipt: mt.receipt, owner_cert: mt.owner_cert, record: mt.record, slot: mt.slot, n: mt.n, stored_len: mt.stored_len, place_root: mt.place_root, places: mt.places, file: stateSummary(mt.file_state), seq: mt.file_state.seq, head: mt.file_state.head, log, self_lock: mySelfLock, ...(a.service ? { self_locks: mt.self_locks ?? {} } : {}), ...(mt.payer ? { payer: mt.payer } : {}), state: mt.state, created_at: mt.created_at, stored_at: mt.stored_at ?? null, has_thumb: !!(await store.getThumb(id)), legal_hold: !!mt.legal_hold, purge_after: mt.purge_after ?? null });
      }
      if (m === "GET" && seg[4] === "segments" && seg.length === 6) {
        const mt = await loadMeta(id); await mustRead(a, mt);
        if (mt.state === "deleted" && !a.service) throw HTTPError(410, "This file was deleted.");
        if (mt.state !== "stored" && !a.service) throw HTTPError(409, "This file is not ready yet.");
        const s = await store.getSegment(id, Number(seg[5])); if (!s) throw HTTPError(404, "No such segment.");
        return bytes(res, s);
      }
      if (m === "GET" && seg[4] === "table" && seg.length === 5) {
        const mt = await loadMeta(id); await mustRead(a, mt);
        if (mt.state === "deleted" && !a.service) throw HTTPError(410, "This file was deleted.");
        if (mt.state !== "stored" && !a.service) throw HTTPError(409, "This file is not ready yet.");
        const t = await store.getTable(id); if (!t) throw HTTPError(404, "No segment table."); return bytes(res, t);
      }
      if (m === "GET" && seg[4] === "thumb") {
        const mt = await loadMeta(id); await mustRead(a, mt);
        if (mt.state === "deleted" && !a.service) throw HTTPError(410, "This file was deleted.");
        const t = await store.getThumb(id); if (!t) throw HTTPError(404, "No thumbnail."); return bytes(res, t);
      }
      if (m === "GET" && seg[4] === "history" && seg.length === 5) {
        // The full history with headers, for the audit service when it makes a copy.
        if (!a.service) throw HTTPError(403, "Audit service only.");
        const mt = await loadMeta(id);
        return json(res, 200, { first_header: mt.first_header, log: mt.log ?? [], self_locks: mt.self_locks ?? {} });
      }
      if (m === "POST" && seg[4] === "registered" && seg.length === 5) {
        // The audit service took the file in, after every check (SPEC section 16a).
        if (!a.service) throw HTTPError(403, "Audit service only.");
        const mt = await loadMeta(id); await markRegistered(id, mt);
        return json(res, 200, { ok: true });
      }
      if (m === "POST" && seg[4] === "changes" && seg.length === 5) {
        // Changes reach a place only from the audit service, which put them in order. Each one is
        // checked again here: the owner's signature at the change's own time, the audit
        // service's countersignature, and every rule in lib/state.js.
        if (!a.service) throw HTTPError(403, "Changes go through the audit service, which puts them in order.");
        return await withFile(id, async () => {
        const mt = await loadMeta(id); const b = parseJson(body);
        // A new copy may still be uploading while the rest of its history arrives in pages.
        const entries = Array.isArray(b.entries) ? b.entries.slice(0, 64) : [];
        let st = mt.file_state, header = mt.header, changed = false, bytes = logBytes(mt.log);
        for (const e of entries) {
          const sq = e?.change?.body?.seq;
          if (Number.isSafeInteger(sq) && sq <= st.seq) {
            if (JSON.stringify(mt.log[sq - 1]?.change) !== JSON.stringify(e.change)) throw HTTPError(409, "This place holds a different change at that position.");
            continue;
          }
          // The payer a file's history names is the one this place bills it to (SPEC section 19).
          if (e?.change?.body?.ops?.some?.((x) => x?.op === "payer" && x.to !== mt.payer)) throw HTTPError(403, "That is not who this file is billed to here.");
          const ev = await verifyEntry(e, st, { notBefore: mt.receipt?.body?.created_at ?? mt.created_at }).catch(asState);
          // Counted exactly as the audit service counts (review B, CR-B-6). A change that only
          // removes someone is always taken, so a removal can never be held back by size.
          const kept = e.header ? { change: e.change, cert: e.cert, seq: e.seq, header: e.header } : { change: e.change, cert: e.cert, seq: e.seq };
          if (!isRemovalOnly(st, e.change.body) && !historyRoom(st, e.change.body, bytes + entryBytes(kept))) { if (changed) break; throw HTTPError(413, "This file's history is full."); }
          ({ state: st, header } = await applyChange(st, e, header, { isEditor, erase: eraseScope(ev), eraseFrom }).catch(asState));
          mt.log.push(kept); bytes += entryBytes(kept); changed = true;
        }
        if (changed) {
          mt.file_state = st; mt.header = header; mt.header_hash = await headerHash(header);
          // Drop own locks of people who can no longer open the file.
          for (const tip of Object.keys(mt.self_locks ?? {})) if (!canOpen(st, tip)) delete mt.self_locks[tip];
          // A restore made before the cutoff that reached this place after its sweep: the file
          // comes back, as long as its bytes are still here (they stay TRASH_GRACE_MS past the date).
          if (!st.deleted && !st.trash && mt.state === "deleted" && (await store.getTombstone(id))?.trash) {
            await store.deleteTombstone(id); mt.state = "stored"; delete mt.purge_after;
          }
          if (st.deleted && mt.state !== "deleted") {
            await store.putTombstone(id, { history_seq: st.deletion.approved_seq ?? st.deletion.seq, at: now(), owner: mt.owner });
            // The purge clock starts when this place hears of the deletion (review round 2, H2).
            mt.state = "deleted"; mt.purge_after = now() + purgeDelayMs;
          }
          await store.putMeta(id, mt);
        }
        return json(res, 200, { ok: true, seq: st.seq, head: st.head });
        });
      }
      if (m === "POST" && seg[4] === "self-lock") {
        const mt = await loadMeta(id); const b = parseJson(body);
        const cert = a.service ? b.cert : a.cert;
        if (a.service) inWindow(mt, b.lock?.body?.at);
        const v = await checkSigned("self", b.lock, cert, a.service ? b.lock?.body?.at : now());
        const L = b.lock.body;
        if (!(await opens(mt.file_state, v.tipId)) || L.object_id !== id || L.to_tip_id !== v.tipId || v.tipId === mt.owner) throw HTTPError(403, "You do not have access to this file.");
        if (L.stanza?.t !== "sym" || !isStr(L.stanza.kid, 64) || !L.stanza.kid.startsWith("sym:") || !isStr(L.stanza.iv, 32) || !isStr(L.stanza.wk, 128)) throw HTTPError(400, "Bad lock.");
        mt.self_locks = mt.self_locks ?? {}; mt.self_locks[v.tipId] = { lock: b.lock, cert };
        await store.putMeta(id, mt);
        return json(res, 200, { ok: true });
      }
      if (m === "DELETE" && seg.length === 4) {
        // A deletion needs a file that exists here and its owner's signature (review H5).
        const mt = await loadMeta(id); const b = parseJson(body);
        // A billing deletion after a 90-day hold needs two signatures: VP's deletion order
        // (billing key) and the audit service's countersignature for this file (SPEC section 16).
        if (b.billing_order != null || b.service_delete != null) {
          if (!a.service) throw HTTPError(403, "Audit service only.");
          const billingPubs = cfg.billingPubs ?? (cfg.billingPub ? [cfg.billingPub] : []);
          if (!billingPubs.length) throw HTTPError(503, "This place does not know VP's billing key.");
          const ob = b.billing_order?.body, sd = b.service_delete, sb = sd?.body;
          if (!verifyStd(b.billing_order, billingPubs, CTX.billingDelete) || ob.t !== "tip-vault-billing-delete") throw HTTPError(403, "The deletion order is not signed by VP's billing key.");
          // A place deletes only for an order VP signed as live (dry_run: false; missing is dry).
          if (ob.dry_run !== false) throw HTTPError(403, "The deletion order is a dry run.");
          // The account billed for the file here: its payer, else its creator.
          const billedTo = mt.payer ?? mt.owner;
          if (ob.tip_id !== billedTo || !Number.isSafeInteger(ob.hold_start) || !Number.isSafeInteger(ob.hold_end) || ob.hold_end - ob.hold_start < 90 * 86400e3 || ob.hold_end > now() + MAX_SKEW_MS) throw HTTPError(403, "The deletion order does not cover this file.");
          if (sb?.t !== "tip-vault-service-delete" || sb.object_id !== id || sb.order_id !== ob.order_id || sb.tip_id !== billedTo || sb.order_sha256 !== sha256hex(canon(ob)) || !Number.isSafeInteger(sb.at) || Math.abs(now() - sb.at) > MAX_SKEW_MS || !auditPub?.verifyAt([sb.at, now()], (pub) => SDEL.verify(sd, pub))) throw HTTPError(403, "The audit service did not countersign this deletion.");
          await store.putTombstone(id, { billing: { order: b.billing_order, service_delete: sd }, at: now(), owner: mt.owner });
          if (mt.state !== "deleted") { mt.state = "deleted"; mt.purge_after = now() + purgeDelayMs; await store.putMeta(id, mt); }
          return json(res, 200, { ok: true, purge_after: mt.purge_after });
        }
        // A file uploaded for a shared folder's owner and never put into the folder (SPEC section
        // 19), removed by the audit service, which signs for this file and this payer. Only while
        // nobody but its creator ever had it: a file the folder's people have goes through Trash.
        if (b.payer_delete != null) {
          if (!a.service) throw HTTPError(403, "Audit service only.");
          const pd = b.payer_delete, pb = pd?.body, fs = mt.file_state;
          if (pb?.t !== "tip-vault-payer-delete" || pb.v !== 1 || pb.object_id !== id || !mt.payer || pb.payer !== mt.payer || !Number.isSafeInteger(pb.at) || Math.abs(now() - pb.at) > MAX_SKEW_MS || !auditPub?.verifyAt([pb.at, now()], (pub) => PAYDEL.verify(pd, pub))) throw HTTPError(403, "The audit service did not sign this deletion for the file's payer.");
          // grace: shared all the same (an altered store only): its bytes stay 30 days, served to nobody.
          const shared = !fs || fs.shared_ever || Object.keys(fs.owners ?? {}).length !== 1 || Object.keys(fs.readers ?? {}).length || Object.keys(fs.editors ?? {}).length;
          if (shared && pb.grace !== true) throw HTTPError(403, "This file has been shared; it goes through Trash.");
          await store.putTombstone(id, { payer_delete: pd, at: now(), owner: mt.owner });
          if (mt.state !== "deleted") { mt.state = "deleted"; mt.purge_after = now() + (shared ? Math.max(purgeDelayMs, 30 * 86400e3) : purgeDelayMs); await store.putMeta(id, mt); }
          return json(res, 200, { ok: true, purge_after: mt.purge_after });
        }
        const cert = a.service ? b.cert : a.cert;
        if (a.service) inWindow(mt, b.tombstone?.body?.at);
        const v = await checkSigned("tombstone", b.tombstone, cert, a.service ? b.tombstone?.body?.at : now());
        const t = b.tombstone.body;
        // The creator alone may delete at a place, and only while still an owner. Deletions that
        // need two owners go through the file's history instead.
        if (t.object_id !== id || t.owner !== mt.owner || v.tipId !== mt.owner || !ownerIn(mt.file_state, mt.owner)) throw HTTPError(403, "Only the creator can delete this file here. Co-owners ask through the vault.");
        // A device's own deletion is dated now: a backdated one could slip under the switch-on date.
        if (!a.service && (!Number.isSafeInteger(t.at) || Math.abs(t.at - now()) > MAX_SKEW_MS)) throw HTTPError(400, "A deletion must be dated now.");
        // Deleting for good needs a fresh fingerprint or face check, here as in the history.
        if (eraseFrom != null && (a.service ? t.at >= eraseFrom : now() >= eraseFrom) && !eraseScope(v)) throw HTTPError(403, "Deleting for good needs a fresh fingerprint or face check.");
        await store.putTombstone(id, { tombstone: b.tombstone, cert, at: now(), owner: mt.owner });
        // The purge clock starts when this place receives the deletion, never at a date the
        // signer chose (security review round 2, H2).
        if (mt.state !== "deleted") { mt.state = "deleted"; mt.purge_after = now() + purgeDelayMs; await store.putMeta(id, mt); }
        return json(res, 200, { ok: true, purge_after: mt.purge_after });
      }
    }

    // Allowance statements the audit service pushes (after VP's standing for an account changed).
    if (m === "POST" && seg[2] === "allowance" && seg.length === 3) {
      if (!a.service) throw HTTPError(403, "Audit service only.");
      const list = parseJson(body).allowances; if (!Array.isArray(list) || list.length > 1000) throw HTTPError(400, "Bad allowance list.");
      let kept = 0;
      for (const s of list) { const tip = s?.body?.tip_id; if (!TIP_ID_RE.test(tip ?? "") || !allowanceOk(s, tip)) continue; if (!allowances[tip] || allowances[tip].body.issued_at < s.body.issued_at) { allowances[tip] = s; kept++; } }
      if (kept) await saveAllowances();
      return json(res, 200, { ok: true, kept });
    }
    // A rotation of the audit service's signing key, sent by the audit service while the old key
    // is still valid. Checked here on its own signatures (old key and new key).
    if (m === "POST" && seg[2] === "service-key" && seg.length === 3) {
      if (!a.service) throw HTTPError(403, "Audit service only.");
      const { rotation } = parseJson(body);
      let added; try { added = await auditPub.apply(rotation, now()); } catch (e) { throw HTTPError(400, "Rotation refused: " + e.message + "."); }
      if (added) await saveAuditKeys();
      return json(res, 200, { ok: true, added, keys: auditPub.toJSON().keys.map((k) => ({ id: k.id, from: k.from, until: k.until })) });
    }

    if (m === "GET" && seg[2] === "library" && seg.length === 3) {
      if (!a.tipId) throw HTTPError(403, "Owners only.");
      const out = [], shared = [];
      // objects: files this TIP-ID owns (made or co-owns). shared_with_me: files it can open.
      for (const x of new Set([...store.ownerObjects(a.tipId).map((e) => e.id), ...store.personObjects(a.tipId)])) {
        const mt = await store.getMeta(x); if (!mt || mt.state === "purged" || !mt.file_state) continue;
        const row = { object_id: x, owner: mt.owner, header_hash: mt.header_hash, state: mt.state, stored_len: mt.stored_len, created_at: mt.created_at, record: mt.record, slot: mt.slot, places: mt.places, deleted: mt.state === "deleted" || trashDue(mt.file_state, now()), seq: mt.file_state.seq, deletion_waiting: !!mt.file_state.deletion && !mt.file_state.deleted, trash: mt.state === "stored" ? (mt.file_state.trash ?? null) : null, restore_waiting: !!mt.file_state.restore, unregistered: !!(mt.needs_registration && !mt.registered) };
        if (ownerIn(mt.file_state, a.tipId) || (mt.owner === a.tipId && mt.state !== "stored")) out.push({ ...row, role: mt.owner === a.tipId ? "creator" : "owner" });
        else if (mt.state === "stored" && teamLock(mt.file_state, a.tipId) && (await opens(mt.file_state, a.tipId).catch(() => false))) out.push({ ...row, role: "editor", org: teamLock(mt.file_state, a.tipId).org });
        else if (mt.state === "stored" && !mt.file_state.trash && isReader(mt.file_state, a.tipId)) shared.push({ ...row, role: "reader" });
      }
      const acct = await store.getAccount(a.tipId);
      return json(res, 200, { objects: out, shared_with_me: shared, library_state: acct?.library_state ?? null });
    }
    if (m === "PUT" && seg[2] === "library" && seg.length === 3) {
      if (a.service) throw HTTPError(403, "Owners only.");
      const b = parseJson(body); const cert = a.cert;
      const v = await checkSigned("library", b.state, cert, now());
      if (b.state.body.owner !== v.tipId) throw HTTPError(403, "Not your library.");
      const acct = await store.getAccount(v.tipId); if (!acct) throw HTTPError(404, "Set up your vault first.");
      if (acct.library_state && b.state.body.counter <= acct.library_state.state.body.counter) return json(res, 200, { ok: true, state: "already newer" });
      acct.library_state = { state: b.state, cert }; await store.putAccount(v.tipId, acct);
      return json(res, 200, { ok: true });
    }

    // Whether this place keeps files for the signed-in TIP-ID (or, for the audit service, for a
    // named TIP-ID before it places a copy here).
    if (m === "GET" && seg[2] === "access" && seg.length === 3 && a.tipId) return json(res, 200, { mode: access.mode, approved: await approvedFor(a.tipId) });
    if (m === "GET" && seg[2] === "access" && seg.length === 4 && a.service) {
      let tip; try { tip = decodeURIComponent(seg[3]); } catch { throw HTTPError(400, "Bad TIP-ID."); }
      if (!TIP_ID_RE.test(tip)) throw HTTPError(400, "Bad TIP-ID.");
      return json(res, 200, { mode: access.mode, approved: await approvedFor(tip) });
    }
    if (m === "GET" && seg[2] === "audit" && isStr(seg[3], 64)) {
      if (!a.service) throw HTTPError(403, "Audit service only.");
      const id = seg[3]; const mt = await store.getMeta(id);
      if (mt && mt.state === "stored") await markRegistered(id, mt);
      const tomb = await store.getTombstone(id);
      // The audit service learns about deletions here, even ones made directly at places.
      if (tomb && (!mt || mt.state === "deleted" || mt.state === "purged")) return json(res, 410, { error: "deleted", tombstone: tomb.tombstone ?? null, cert: tomb.cert ?? null, history_seq: tomb.history_seq ?? null });
      if (!mt || mt.state === "purged") throw HTTPError(404, "No such file.");
      if (mt.state !== "stored") throw HTTPError(409, "Not stored.");
      const idx = (url.searchParams.get("idx") ?? "").split(",").filter(Boolean).map(Number);
      if (!idx.length || idx.length > 512 || idx.some((x) => !Number.isSafeInteger(x) || x < 0)) throw HTTPError(400, "Bad block list.");
      const raw = await store.getLeaves(id); if (!raw) throw HTTPError(500, "Leaves missing.");
      let lv = levelCache.get(id);
      if (!lv) { const leaves = []; for (let o = 0; o < raw.length; o += 32) leaves.push(raw.subarray(o, o + 32)); lv = await levelsFromLeaves(leaves); levelCache.set(id, lv); if (levelCache.size > 64) levelCache.delete(levelCache.keys().next().value); }
      const nBlocks = lv[0].length; const stride = segSize(mt) + TAG;
      const answers = [];
      for (const i of idx) {
        if (i >= nBlocks) throw HTTPError(400, "Block out of range.");
        const start = i * AUDIT_BLOCK, end = Math.min(start + AUDIT_BLOCK, mt.stored_len);
        // An object store reads the block with one ranged request; disk reads it by segment.
        const whole = store.readRange ? await store.readRange(id, start, end) : null;
        const parts = whole ? [whole] : []; let pos = whole ? end : start;
        while (pos < end) { const si = Math.floor(pos / stride), so = pos - si * stride; const s = await store.getSegment(id, si); if (!s) throw HTTPError(500, "Segment missing."); const take = Math.min(end - pos, s.length - so); parts.push(s.subarray(so, so + take)); pos += take; }
        answers.push({ i, block: b64(concat(...parts)), path: prove(lv, i).map((p) => ({ left: p.left, h: b64(p.h) })) });
      }
      return json(res, 200, { object_id: id, n_blocks: nBlocks, answers });
    }
    throw HTTPError(404, "Not found.");
  }

  async function adminRoute(req, res) {
    // Legal hold, with a separate admin token (hash configured, never the token itself).
    const tok = req.headers["x-tip-vault-admin"] ?? "";
    const want = cfg.adminTokenSha256 ? Buffer.from(cfg.adminTokenSha256, "hex") : null;
    const got = createHash("sha256").update(String(tok)).digest();
    if (!want || want.length !== got.length || !timingSafeEqual(want, got)) throw HTTPError(401, "Not authorized.");
    const b = parseJson(await readBody(req, 4096));
    if (req.url.split("?")[0] === "/v1/vault/admin/access") {
      // The operator approves or removes a TIP-ID (a person, or an organization whose team
      // members are then approved), or switches between open and approved-only.
      if (b.mode != null) { if (!["open", "approved"].includes(b.mode)) throw HTTPError(400, "Bad mode."); if (nodeOrg != null && b.mode === "open") throw HTTPError(409, "This place is on an organization's node, so it is never open to everyone."); access.mode = b.mode; }
      if (b.tip_id != null) {
        if (!TIP_ID_RE.test(b.tip_id) || !["person", "org"].includes(b.kind ?? "person")) throw HTTPError(400, "Bad TIP-ID.");
        access.allow = access.allow.filter((e) => e.tip_id !== b.tip_id);
        if (b.allow !== false) { if (access.allow.length >= 10000) throw HTTPError(413, "Too many approvals."); access.allow.push({ tip_id: b.tip_id, kind: b.kind ?? "person", at: now() }); }
      }
      await saveAccess();
      return json(res, 200, { ok: true, mode: access.mode, count: access.allow.length });
    }
    const mt = await store.getMeta(b.object_id); if (!mt) throw HTTPError(404, "No such file.");
    mt.legal_hold = !!b.hold; mt.legal_hold_note = String(b.note ?? "").slice(0, 200); await store.putMeta(b.object_id, mt);
    return json(res, 200, { ok: true, legal_hold: mt.legal_hold });
  }

  async function sweep() {
    const t = now();
    // An object store names the few files due from memory instead of reading every record.
    for (const id of store.sweepCandidates ? store.sweepCandidates(t) : await store.listObjects()) {
      const mt = await store.getMeta(id); if (!mt) continue;
      if (mt.state === "uploading" && mt.expires_at < t) { await store.deleteObjectData(id); continue; }
      if (mt.state === "quarantined" && mt.expires_at < t) { await store.deleteObjectData(id); continue; }
      if (mt.state === "deleted" && mt.purge_after <= t && !mt.legal_hold) { await store.deleteObjectData(id); levelCache.delete(id); continue; }
      // Past its Trash date: deleted on the date the owner's own signed change carries. No other
      // signature is needed, and a later signed restore would already have cleared it.
      if (mt.state === "stored" && mt.needs_registration && !mt.registered && mt.unregistered_until <= t && !mt.legal_hold) { await store.deleteObjectData(id); levelCache.delete(id); continue; }
      if (mt.state === "stored" && trashDue(mt.file_state, t - TRASH_GRACE_MS)) {
        await withFile(id, async () => {
          // Read again inside the lock: a restore may have landed since.
          const cur = await store.getMeta(id);
          if (!cur || cur.state !== "stored" || !trashDue(cur.file_state, t - TRASH_GRACE_MS)) return;
          const tr = cur.file_state.trash;
          await store.putTombstone(id, { history_seq: tr.seq, trash: true, at: t, owner: cur.owner });
          cur.state = "deleted"; cur.purge_after = t + purgeDelayMs; await store.putMeta(id, cur);
        });
      }
    }
  }

  // Behind the Cloudflare tunnel every request comes from the tunnel's address; with
  // trustCfIp (ports on loopback only, so nothing else reaches them) the visitor's address from
  // Cloudflare's header is used for limits instead.
  const clientIp = (req) => { const h = cfg.trustCfIp ? String(req.headers["cf-connecting-ip"] ?? "") : ""; return /^[0-9a-fA-F:.]{3,45}$/.test(h) ? h : (req.socket.remoteAddress ?? ""); };
  const server = http.createServer(async (req, res) => {
    res.setHeader("access-control-allow-origin", cfg.corsOrigin ?? "*");
    res.setHeader("access-control-allow-headers", "content-type, x-tip-vault-cert, x-tip-vault-ts, x-tip-vault-nonce, x-tip-vault-sig, x-tip-vault-aud, x-tip-vault-body, x-tip-vault-link-pass, x-tip-vault-drop-pass");
    res.setHeader("access-control-allow-methods", "GET, PUT, POST, DELETE, OPTIONS");
    if (req.method === "OPTIONS") { res.writeHead(204); return res.end(); }
    const ip = clientIp(req);
    const mine = (inflight.get(ip) ?? 0);
    if (mine >= maxInflightPerIp || inflightAll >= maxInflight) { res.writeHead(503, { "retry-after": "5", "content-type": "application/json" }); return res.end('{"error":"This place is busy. Try again shortly."}'); }
    inflight.set(ip, mine + 1); inflightAll++;
    try {
      if (req.url.startsWith("/v1/vault/admin/")) return await adminRoute(req, res);
      await route(req, res);
    } catch (e) {
      const status = e.status ?? 500;
      if (status === 500 && !cfg.quiet) console.error("[vault]", e);
      if (!res.headersSent) json(res, status, { error: status === 500 ? "Something went wrong on this place. Try again." : e.message });
    } finally { const v = (inflight.get(ip) ?? 1) - 1; if (v <= 0) inflight.delete(ip); else inflight.set(ip, v); inflightAll--; }
  });
  const sweeper = setInterval(() => sweep().catch(() => {}), cfg.sweepMs ?? 60000); sweeper.unref?.();
  // Slow senders cannot hold a connection open: headers within 15 s, a whole request (at most a
  // 4 MiB segment) within 2 minutes (review B, CR-B-9).
  server.headersTimeout = cfg.headersTimeoutMs ?? 15000; server.requestTimeout = cfg.requestTimeoutMs ?? 120000;
  await new Promise((r) => server.listen(cfg.port ?? 0, cfg.host ?? "127.0.0.1", r));
  return { server, store, brake, sweep, port: server.address().port, async close() { clearInterval(sweeper); brake.stop?.(); await new Promise((r) => server.close(r)); } };
}

// Run as a service: configuration only from the environment.
if (import.meta.url === `file://${process.argv[1]}`) {
  const env = process.env;
  const staticMap = env.VAULT_IDENTITY_FILE ? JSON.parse((await import("node:fs")).readFileSync(env.VAULT_IDENTITY_FILE, "utf8")) : null;
  const g = await createGateway({
    port: Number(env.VAULT_PORT ?? 7600), host: env.VAULT_HOST ?? "0.0.0.0", dataDir: env.VAULT_DATA_DIR ?? "./data",
    placeId: env.VAULT_PLACE_ID ?? "local", region: env.VAULT_REGION ?? "local", domain: env.VAULT_DOMAIN ?? "local",
    identity: createIdentityResolver({ baseUrl: env.VAULT_IDENTITY_URL ?? "http://localhost:4000", staticMap }),
    identityUrl: env.VAULT_IDENTITY_URL ?? "http://localhost:4000",
    accessMode: env.VAULT_ACCESS === "approved" ? "approved" : "open",
    allow: (env.VAULT_ALLOW ?? "").split(",").map((x) => x.trim()).filter(Boolean).map((x) => { const [tip_id, kind = "person"] = x.split("|"); return { tip_id, kind }; }),
    auditPub: env.VAULT_AUDIT_PUB ? unb64(env.VAULT_AUDIT_PUB) : null,
    adminTokenSha256: env.VAULT_ADMIN_TOKEN_SHA256, quotaBytes: env.VAULT_QUOTA_BYTES ? Number(env.VAULT_QUOTA_BYTES) : undefined,
    defaultAllowanceBytes: env.VAULT_DEFAULT_ALLOWANCE_BYTES ? Number(env.VAULT_DEFAULT_ALLOWANCE_BYTES) : undefined, requireAllowance: env.VAULT_REQUIRE_ALLOWANCE === "1", trustCfIp: env.VAULT_TRUST_CF_IP === "on", requireTicket: env.VAULT_REQUIRE_TICKET === "1", ...(env.VAULT_ERASE_CHECK_FROM ? { eraseFrom: eraseFromEnv(env.VAULT_ERASE_CHECK_FROM) } : {}),
    nodeOrg: env.VAULT_NODE_ORG || undefined, placeBudgetStartBytes: env.VAULT_PLACE_BUDGET_START_BYTES ? Number(env.VAULT_PLACE_BUDGET_START_BYTES) : undefined,
    placeBudgetBytes: env.VAULT_PLACE_BUDGET_BYTES ? Number(env.VAULT_PLACE_BUDGET_BYTES) : undefined, billingPub: env.VAULT_BILLING_PUB ? keyBytes(env.VAULT_BILLING_PUB) : undefined,
    purgeDelayMs: env.VAULT_PURGE_DELAY_MS ? Number(env.VAULT_PURGE_DELAY_MS) : undefined, corsOrigin: env.VAULT_CORS_ORIGIN,
  });
  console.log(`[vault] place ${env.VAULT_PLACE_ID ?? "local"} listening on ${g.port}`);
}

// VAULT_ERASE_CHECK_FROM: when the fresh check to delete for good starts (SPEC section 13a), as an
// ISO date or milliseconds. Set the same value on every place and the audit service.
function eraseFromEnv(v) { const t = /^\d+$/.test(v) ? Number(v) : Date.parse(v); if (!Number.isSafeInteger(t) || t <= 0) throw new Error("VAULT_ERASE_CHECK_FROM must be an ISO date or milliseconds."); return t; }
