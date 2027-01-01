// TIP Vault audit service ("coordinator"). It copies files between places, signs each copy's
// audit root, audits every copy, and repairs lost copies inside the owner's chosen regions.
// It never holds a file key: owners give it only the per-place seal keys, wrapped to its own
// X-Wing key. Reads never go through it, and any single place restores without it.
import http from "node:http";
import { mkdir, readFile, writeFile, rename, readdir } from "node:fs/promises";
import { createHash, timingSafeEqual } from "node:crypto";
import { join } from "node:path";
import { createClient, unwrapSealKeysForAudit } from "../lib/client.js";
import { placeSealer, plan as F_plan, OBJECT_OVERHEAD } from "../lib/format.js";
import { createLeafBuilder, levelsFromLeaves, rootOf, challenge, verify as verifyBlock, segmentHash, segmentTableHash } from "../lib/merkle.js";
import { placeRoot as PLACE, tombstone as TOMB, receipt as RECEIPT, change as CHANGE, selfLock as SELF, headerHash } from "../lib/signed.js";
import { isPayerAct, initialState, apply as applyChange, replay, isOwner, canOpen, isSelfLeave, summary as stateSummary, StateError, isRemovalOnly, historyRoom, logBytes, entryBytes, trashDue, ERASE_CHECK_FROM, people, servesTo, isReader, teamLock } from "../lib/state.js";
import { makeEntryVerifier, sequence } from "../lib/history.js";
import { backupQualifies, copiesWanted, copyStatus, DEFAULT_COPIES } from "../lib/places.js";
import { createMembershipResolver } from "../server/membership.js";
import { keyRing, makeRotation } from "../lib/rotation.js";
import { createBilling, billedBytes, DAY as DAY_MS, READ_ONLY } from "./billing.js";
import { allowance as ALLOW, serviceDelete as SDEL, deletionReceipt as DRECEIPT, uploadTicket as TICKET, payerDelete as PAYDEL } from "../lib/signed.js";
import { sha256hex, keyBytes } from "../lib/vpsig.js";
import { canon } from "../lib/util.js";
import { openRepo, noticeHash } from "./repo.js";
import { createErasure } from "./erasure.js";
import { createBackups } from "./backup.js";
import { LINK_ID_RE, LINK_MAX_MS, LINK_MAX_DOWNLOADS, LINKS_PER_FILE, LINKS_PER_PERSON, LINK_PASS_MS, LINK_SESSION_MS, MAX_BLOB } from "../lib/links.js";
import { linkStatement as LINKST, linkPass as LINKPASS, dropRequest as DROPREQ, dropPass as DROPPASS } from "../lib/signed.js";
import { DROP_ID_RE, DROP_MAX_MS, DROP_MAX_BUDGET, DROP_MAX_FILES, DROPS_PER_PERSON, DROP_PASS_MS, QUARANTINE_MS, DROP_TITLE_MAX, DROP_MAX_FILE } from "../lib/drops.js";
import { initialResource, applyResource, resourceSummary, resChangeHash, ResourceError, RES_KINDS, RES_ID_RE, MAX_DEPTH, RES_ITEMS_MAX, RES_DAY_CHANGES, RES_DAY_BYTES, MEMBER_OPS, MAX_INVITES_RECEIVED, ownerOf } from "../lib/resources.js";
import { resourceChange as RCHANGE, resourceSeq as RSEQ } from "../lib/signed.js";
import { verifyDeviceCert } from "../lib/keys.js";
import { comment as COMMENT } from "../lib/signed.js";
import { COMMENT_ID_RE, COMMENT_CT_MAX, COMMENTS_PER_FILE, COMMENTS_PER_DAY, COMMENT_TOMBSTONES_PER_FILE, COMMENT_TEXT_MAX, COMMENTS_PAGE, COMMENTS_PAGE_MAX, commentCtBytes } from "../lib/comments.js";
import { parseCertHeader, verifyRequestSig, MAX_SKEW_MS } from "../lib/request.js";
import { b64, unb64, randomBytes, concat, parseStrict, equal } from "../lib/util.js";

export const STATES = ["healthy", "late", "suspect", "lost"];
const HTTPError = (status, message) => Object.assign(new Error(message), { status });
// Strict JSON (spec section 8): no duplicate keys, integers only.
const parseBody = (b) => { try { return parseStrict(b); } catch (e) { throw HTTPError(400, "That request is not valid JSON (" + e.message.replace(/^strict JSON: /, "") + ")."); } };

export async function createCoordinator(cfg) {
  const dir = cfg.dataDir; await mkdir(dir, { recursive: true });
  // Indexed store (coordinator/repo.js): every request asks it an indexed question.
  const repo = cfg.repo ?? openRepo(dir);
  // Comments of files deleted for good, or gone, while an earlier release ran (it did not know
  // comments) go at every start (SPEC section 23).
  { const n = repo.comments.sweepOrphans(); if (n && !cfg.quiet) console.log(`[vault audit] removed ${n} comments of deleted files`); }
  const places = new Map(cfg.places.map((p) => [p.id, p]));
  for (const p of places.values()) if (p.node_org != null && !/^tip:\/\/id\/[A-Z]{2}-[0-9a-f]{16}$/.test(p.node_org)) throw new Error(`places.json: node_org of ${p.id} must be the organization's TIP-ID`);
  let backups = null; // set at the end of start-up; health may be asked before that
  // Signing keys (lib/rotation.js, SPEC section 8a): the key ring is kept on disk; the key that
  // signs is the configured one until rotateKey() moves to a new one. During the overlap the old
  // key is kept in memory to send the rotation to places that missed it.
  const keysFile = join(dir, "keys.json");
  let savedKeys = null; try { savedKeys = JSON.parse(await readFile(keysFile, "utf8")); } catch {}
  const ring = keyRing("audit", savedKeys?.keys?.length ? savedKeys : (cfg.sigKeys ?? cfg.sigPub)); await ring.ready;
  // cfg.nextSig ({ sk, pub }, VAULT_AUDIT_NEXT_KEY_FILE): rotate to it at start, or sign with it
  // if a rotation to it already happened.
  let signer = { sk: cfg.sigSk, pub: cfg.sigPub };
  if (cfg.nextSig && ring.keys.some((k) => equal(k.pub, cfg.nextSig.pub))) signer = { sk: cfg.nextSig.sk, pub: cfg.nextSig.pub };
  if (!ring.at(cfg.now ? cfg.now() : Date.now()).some((k) => equal(k, signer.pub))) throw new Error("The audit signing key is not valid in the audit service's key ring (keys.json). Start it with the newest key.");
  const mkSvc = (sk) => createClient({ tipId: "service", deviceSk: sk, cert: null, service: true, timeoutMs: cfg.placeTimeoutMs ?? 60000 });
  let svc = mkSvc(signer.sk);
  let previous = null; const rotationPending = { places: new Set(savedKeys?.pending_places ?? []), keylog: !!savedKeys?.pending_keylog };
  async function saveKeys() { const f = keysFile; await writeFile(f + ".tmp", JSON.stringify({ ...ring.toJSON(), pending_places: [...rotationPending.places], pending_keylog: rotationPending.keylog })); await rename(f + ".tmp", f); }
  const TIP_ID_RE = /^tip:\/\/id\/[A-Z]{2}-[0-9a-f]{16}$/;
  const auditBlocks = cfg.auditBlocks ?? 32;
  const now = cfg.now ?? (() => Date.now());
  const log = cfg.log ?? (() => {});
  // Copies kept per file: two by default, and never more than two (SPEC section 16a). The price
  // pays for two copies; a third copy waits for a paid option, so a setting above two is refused.
  // The service started from its environment (main below) cannot raise this; only code that
  // builds the service itself can (the tests use three copies to exercise repair).
  const COPIES_CAP = Number.isSafeInteger(cfg.copiesCap) ? cfg.copiesCap : 2;
  const maxWant = Math.min(cfg.copies ?? cfg.maxWant ?? DEFAULT_COPIES, COPIES_CAP);
  if ((cfg.copies ?? cfg.maxWant ?? DEFAULT_COPIES) > COPIES_CAP) log("copies setting above 2 ignored", cfg.copies ?? cfg.maxWant);
  const eraseFrom = cfg.eraseFrom !== undefined ? cfg.eraseFrom : ERASE_CHECK_FROM;
  // The erase scope of the certificate a request was signed under (lib/keys.js eraseCertBody).
  const hasErase = (cert) => Array.isArray(cert?.body?.scope) && cert.body.scope.includes("erase");
  const identityAt = cfg.identity.at ?? ((t) => cfg.identity(t));
  const keyAt = async (tipId, at) => identityAt(tipId, at);
  // History goes to places in pages that stay well under a place's request size limit
  // (security review round 3, finding 3).
  const PAGE_BYTES = 1_400_000, PAGE_MAX = 64;
  function pages(entries) {
    const out = []; let cur = [], size = 0;
    for (const e of entries) { const n = JSON.stringify(e).length; if (cur.length && (size + n > PAGE_BYTES || cur.length >= PAGE_MAX)) { out.push(cur); cur = []; size = 0; } cur.push(e); size += n; }
    if (cur.length) out.push(cur); return out;
  }
  const headerAfter = (o, k) => { let h = o.first_header; for (const e of o.log.slice(0, k)) if (e.header) h = e.header; return h; };
  // Changes one signer may make to one file in a day; changes that only remove people are exempt.
  const MAX_CHANGES_PER_DAY = cfg.maxChangesPerDay ?? 200;
  const verifyEntry = makeEntryVerifier({ identityAt, auditPub: ring });
  const membership = cfg.membership ?? (cfg.identityUrl ? createMembershipResolver({ baseUrl: cfg.identityUrl }) : null);
  const isEditor = membership ? (org, tip, at) => membership.isEditor(org, tip, at) : null;
  // Owners, and editors of an organization that owns the file (checked now, against its roster).
  async function canManage(o, tip) {
    if (!o?.state || !tip) return false;
    if (isOwner(o.state, tip)) return true;
    if (!membership) return false;
    for (const [org, w] of Object.entries(o.state.owners)) if (w.kind === "org") { try { if (await membership.isEditor(org, tip, now())) return true; } catch {} }
    return false;
  }
  // An approved-only place keeps files only for the creators its operator approved. Asked of the
  // place itself, remembered for ten minutes.
  const approvals = new Map();
  // A place on an organization's own node takes the accounts VP says store there, nobody else.
  const billedTo = (o) => o.payer ?? o.payer_pending ?? o.owner;
  const nodeTakes = (p, tip) => p.node_org == null || billing.nodeOrgOf(tip) === p.node_org;
  const ownNode = (p, tip) => p.node_org != null && billing.nodeOrgOf(tip) === p.node_org;
  async function placeTakes(p, owner, billed = owner) {
    if (p.node_org != null) return nodeTakes(p, billed);
    if (!p.restricted) return true;
    const k = p.id + "|" + owner, hit = approvals.get(k);
    if (hit && hit.until > now()) return hit.ok;
    let ok = false; try { ok = !!(await svc.call(p, "GET", `/v1/vault/access/${encodeURIComponent(owner)}`)).approved; } catch {}
    approvals.set(k, { ok, until: now() + 600e3 }); if (approvals.size > 20000) approvals.clear();
    return ok;
  }
  // One change at a time per file, so two owners cannot both take the next place in its history.
  const fileLocks = new Map();
  async function lockFile(id) {
    const prev = fileLocks.get(id) ?? Promise.resolve(); let release;
    const mine = new Promise((r) => { release = r; }); const chained = prev.then(() => mine);
    fileLocks.set(id, chained); await prev;
    return () => { release(); if (fileLocks.get(id) === chained) fileLocks.delete(id); };
  }

  async function load(id) { return typeof id === "string" ? repo.objects.get(id) : null; }
  // A file deleted for good takes its comments with it (SPEC section 23).
  async function save(o) { repo.objects.put(o); if (o.tombstoned) repo.comments.dropObject(o.object_id); }
  // Unsolicited access: how many files one sender may share with (or add as owner) people in a
  // day, and how many one person may receive, so nobody can flood an Inbox or a key log lookup
  // (review B, CR-B-10). Kept on disk, so a restart does not reset it.
  const MAX_SHARES_SENT = cfg.maxSharesPerSenderPerDay ?? 500, MAX_SHARES_RECEIVED = cfg.maxSharesPerRecipientPerDay ?? 200;
  // Per person: the times of their shares in the last day (one row each, never a whole-service map).
  const recent = (side, tip) => repo.docs.get("shares-" + side, tip, []).filter((t) => t > now() - 86400e3);
  function shareRoom(by, targets) {
    if (recent("sent", by).length + targets.length > MAX_SHARES_SENT) throw HTTPError(429, "You have shared too many files today. Try again tomorrow.");
    const per = new Map(); for (const t of targets) per.set(t, (per.get(t) ?? 0) + 1);
    for (const [t, n] of per) if (recent("received", t).length + n > MAX_SHARES_RECEIVED) throw HTTPError(429, "This person has been sent too many files today. Try again tomorrow.");
  }
  // Consent. Sharing and making someone an owner
  // each have an operator switch here, so a hidden button is never the only thing that keeps them
  // off; the entry point keeps both off unless VAULT_SHARING / VAULT_OWNERS say "on". Each person
  // also decides who may put files in their vault: nobody, or anyone but the TIP-IDs they blocked,
  // and a file they took out cannot be sent to them again. Kept on disk.
  // editors: shared folder members with the editor role (SPEC section 19), off unless switched on.
  const allow = { share: cfg.allowShare ?? true, owners: cfg.allowOwners ?? true, links: cfg.allowLinks ?? true, comments: cfg.allowComments ?? false, editors: cfg.allowEditors ?? false };
  const MAX_BLOCKED = 1000, MAX_LEFT = 5000;
  const prefOf = (tip) => repo.docs.get("prefs", tip, null);
  const prefsOf = (tip) => { const p = prefOf(tip); return { nobody: !!p?.nobody, blocked: [...(p?.blocked ?? [])] }; };
  function consentFor(o, b) {
    for (const op of b.ops) {
      if (!["share", "add-owner"].includes(op?.op) || typeof op.to !== "string") continue;
      if (op.op === "share" && !allow.share) throw HTTPError(403, "Sharing is switched off right now.");
      if (op.op === "add-owner" && !allow.owners) throw HTTPError(403, "Adding owners is switched off right now.");
      const p = prefOf(op.to); if (!p) continue;
      // A shared folder's owner takes the files its editors add to it, whatever their general
      // choice (blocking the editor still counts) (SPEC section 19).
      const ownFolder = viaFolder(o.object_id, op.to, b.as ?? b.by) && folderOwnerOf(o.object_id) === op.to;
      if ((p.nobody && !ownFolder) || [b.by, b.as].some((t) => t && p.blocked?.includes(t))) throw HTTPError(403, "This person does not take files from you.");
      if (p.left?.includes(o.object_id)) throw HTTPError(403, "This person took this file out of their vault, so it cannot be sent to them again.");
    }
  }
  async function noteLeft(tip, objectId) {
    const p = prefOf(tip) ?? {}; p.left = [...(p.left ?? []).filter((x) => x !== objectId), objectId].slice(-MAX_LEFT); repo.docs.put("prefs", tip, p);
  }
  async function setPrefs(tip, ch) {
    if (!ch || typeof ch !== "object") throw HTTPError(400, "Bad request.");
    const p = prefOf(tip) ?? {};
    if (typeof ch.nobody === "boolean") p.nobody = ch.nobody;
    for (const k of ["block", "unblock"]) if (ch[k] != null && (!TIP_ID_RE.test(ch[k]) || ch[k] === tip)) throw HTTPError(400, "That does not look like another TIP-ID.");
    if (ch.block) { p.blocked = [...(p.blocked ?? []).filter((x) => x !== ch.block), ch.block]; if (p.blocked.length > MAX_BLOCKED) throw HTTPError(413, "You have blocked as many TIP-IDs as a vault can hold."); }
    if (ch.unblock) p.blocked = (p.blocked ?? []).filter((x) => x !== ch.unblock);
    repo.docs.put("prefs", tip, p); return prefsOf(tip);
  }
  // A leave goes out only when every place that keeps the file accepts it, so a place still on an
  // older engine never stalls on it (review 2026-12-17, finding 4). Asked of each place, kept 10 min.
  // Health is public and carries decimals, so it is read as plain JSON (a failed read retries in a minute).
  const featuresSeen = new Map();
  const FEATURES_TTL_MS = cfg.featuresTtlMs ?? 600e3;
  async function placesAccept(o, feature) {
    for (const c of o.copies.filter((x) => x.state !== "lost")) {
      const pl = places.get(c.place_id); if (!pl) return false;
      let f = featuresSeen.get(pl.id);
      if (!f || now() - f.at > FEATURES_TTL_MS) {
        // A good answer is kept 10 minutes. A failed or busy answer keeps the last good list and
        // asks again in 15 seconds, so a place that is briefly busy never switches a feature off.
        let list = null;
        try { const r = await (cfg.fetch ?? fetch)(String(pl.url).replace(/\/+$/, "") + "/v1/vault/health", { signal: AbortSignal.timeout(10000) }); const h = r.ok ? await r.json() : null; if (Array.isArray(h?.features)) list = h.features.filter((x) => typeof x === "string"); } catch {}
        f = list ? { at: now(), list } : { at: now() - FEATURES_TTL_MS + 15e3, list: f?.list ?? [] };
        featuresSeen.set(pl.id, f);
      }
      if (!f.list.includes(feature)) return false;
    }
    return true;
  }
  async function noteShares(by, targets) {
    if (!targets.length) return; const t = now();
    repo.docs.put("shares-sent", by, [...recent("sent", by), ...targets.map(() => t)].slice(-MAX_SHARES_SENT));
    for (const x of new Set(targets)) repo.docs.put("shares-received", x, [...recent("received", x), ...targets.filter((y) => y === x).map(() => t)].slice(-MAX_SHARES_RECEIVED));
  }
  // Operations switch (The AI Lab, not owners): the second copy on or off, for every place or
  // for files whose first copy is in named places, and places on standby (they take no new
  // copies). Places marked `standby: true` or `enabled: false` in places.json are on standby too.
  // Kept on disk, so a restart keeps it.
  let ops = { second_copy: true, second_copy_off_for: [], standby: [], ...(cfg.ops ?? {}), ...repo.kv.get("ops", {}) };
  async function setOps(patch) {
    const next = { ...ops };
    if (patch.second_copy != null) { if (typeof patch.second_copy !== "boolean") throw HTTPError(400, "second_copy must be true or false."); next.second_copy = patch.second_copy; }
    for (const k of ["second_copy_off_for", "standby"]) if (patch[k] != null) {
      if (!Array.isArray(patch[k]) || patch[k].length > 256 || patch[k].some((x) => !places.has(x))) throw HTTPError(400, `${k} must list known places.`);
      next[k] = [...new Set(patch[k])];
    }
    const wasOff = !ops.second_copy || ops.second_copy_off_for.length;
    ops = next; repo.kv.put("ops", ops);
    log("operations switch", JSON.stringify(ops));
    // Switched back on: the next pass re-copies missing files, at the repair rate limit.
    if (wasOff && ops.second_copy && !ops.second_copy_off_for.length) repairSoon = true;
    return { ...ops };
  }
  let repairSoon = false;
  const standby = (p) => !p || p.standby === true || p.enabled === false || ops.standby.includes(p.id);
  const secondCopyOn = (o) => ops.second_copy && !ops.second_copy_off_for.includes(o.copies[0]?.place_id);
  const wantNow = (o) => copiesWanted(o.want_asked ?? o.want, places.get(o.copies[0]?.place_id), maxWant, now(), { secondCopy: secondCopyOn(o) });
  // Repair is rate limited per pass (copies and bytes), so switching the second copy back on
  // cannot flood places or the network; what is left waits for the next pass.
  const repairBudget = () => ({ copies: cfg.repairCopiesPerPass ?? 200, bytes: cfg.repairBytesPerPass ?? 200 * 2 ** 30 });

  // Every file, in pages of ids (the audit pass); nothing else walks all files.
  function* allPages(limit = 1000) { yield* repo.objects.pages(limit); }

  // ---------- placement
  // A place whose copy was lost because the file is gone there can hold it again; a place that
  // answered with wrong bytes cannot.
  const goneAt = (o, id) => o.copies.find((c) => c.place_id === id && c.state === "lost" && c.gone);
  function choosePlaces(o, count) {
    const used = new Set(o.copies.filter((c) => !(c.state === "lost" && c.gone)).map((c) => c.place_id));
    const regions = new Set(o.copies.filter((c) => c.state !== "lost").map((c) => places.get(c.place_id)?.region));
    const domains = new Set(o.copies.filter((c) => c.state !== "lost").map((c) => places.get(c.place_id)?.domain));
    const ok = [...places.values()].filter((p) => !used.has(p.id) && p.accepting !== false && !standby(p) && nodeTakes(p, billedTo(o)) && (!o.residency || o.residency.includes(p.region)));
    // The organization's own node first, then a place that never lost this file, a new domain, a new region, then anything allowed.
    ok.sort((a, b) => (ownNode(b, billedTo(o)) - ownNode(a, billedTo(o))) || (!!goneAt(o, a.id) - !!goneAt(o, b.id)) || (domains.has(a.domain) - domains.has(b.domain)) || (regions.has(a.region) - regions.has(b.region)) || a.id.localeCompare(b.id));
    const out = [];
    for (const p of ok) { if (out.length >= count) break; out.push(p); domains.add(p.domain); regions.add(p.region); }
    return out;
  }
  const nextSlot = (o) => { const s = new Set(o.copies.map((c) => c.slot)); for (let i = 0; i < 8; i++) if (!s.has(i)) return i; throw new Error("no free slot"); };

  // ---------- copy one place's bytes to another, resealed for the new slot
  async function copy(o, from, to, slot) {
    const src = places.get(from.place_id), dst = places.get(to.id);
    const mt = await svc.meta(src, o.object_id);
    if (mt.state === "deleted") { await learnDeletion(o, src); throw HTTPError(410, "deleted"); }
    if (mt.receipt?.body?.unsealed_root !== o.unsealed_root) throw HTTPError(409, "source copy carries another receipt");
    const keys = o.sealKeys;
    const unseal = await placeSealer(unb64(keys[from.slot])), seal = await placeSealer(unb64(keys[slot]));
    // The destination checks the owner's own signatures on all of this (receipt, header
    // change, grants, own locks), so a bad source cannot pass on a forged header or grant.
    // The history comes from this service's own copy, the one it put in order. Own locks come
    // from the source place. The destination checks every signature and replays every change.
    const hist = await svc.call(src, "GET", `/v1/vault/objects/${o.object_id}/history`).catch(() => ({ self_locks: {} }));
    // The first page of the history goes with the new copy, the rest follows page by page.
    const pg = pages(o.log), first = pg[0] ?? [];
    await svc.call(dst, "POST", "/v1/vault/objects", { object_id: o.object_id, header: headerAfter(o, first.length), first_header: o.first_header, log: first, self_locks: pg.length > 1 ? {} : hist.self_locks ?? {}, receipt: mt.receipt, owner_cert: mt.owner_cert, record: mt.record, slot, n: mt.n, stored_len: mt.stored_len, places: mt.places, ...(mt.payer ? { payer: mt.payer } : {}) }).catch(async (e) => { if (e.status === 410) await learnDeletion(o, dst); throw e; });
    for (const p of pg.slice(1)) await svc.call(dst, "POST", `/v1/vault/objects/${o.object_id}/changes`, { entries: p });
    if (pg.length > 1) for (const [tip, sl] of Object.entries(hist.self_locks ?? {})) await svc.call(dst, "POST", `/v1/vault/objects/${o.object_id}/self-lock`, { lock: sl.lock, cert: sl.cert }).catch(() => {});
    // The segment table goes with the copy; every segment is checked against it on the way.
    const table = await svc.call(src, "GET", `/v1/vault/objects/${o.object_id}/table`, null, { raw: true });
    if (table.length !== 32 * mt.n || (await segmentTableHash(mt.n, table)) !== mt.receipt.body.seg_table) throw HTTPError(409, "source segment table does not match the owner's receipt");
    await svc.call(dst, "PUT", `/v1/vault/objects/${o.object_id}/table`, table);
    const lb = createLeafBuilder(), unsealed = createLeafBuilder();
    for (let i = 0; i < mt.n; i++) {
      const stored = await svc.call(src, "GET", `/v1/vault/objects/${o.object_id}/segments/${i}`, null, { raw: true });
      const plain = await unseal(i, stored); await unsealed.push(plain);
      if (!equal(await segmentHash(i, plain), table.subarray(32 * i, 32 * i + 32))) throw HTTPError(409, "source bytes do not match the owner's receipt");
      const resealed = await seal(i, plain);
      await lb.push(resealed);
      await svc.call(dst, "PUT", `/v1/vault/objects/${o.object_id}/segments/${i}`, resealed);
    }
    // Never finish a copy whose bytes are not the ones the owner signed for.
    if (b64(await rootOf(await levelsFromLeaves(await unsealed.finish()))) !== o.unsealed_root) throw HTTPError(409, "source bytes do not match the owner's receipt");
    if (mt.has_thumb) await svc.call(dst, "PUT", `/v1/vault/objects/${o.object_id}/thumb`, await svc.call(src, "GET", `/v1/vault/objects/${o.object_id}/thumb`, null, { raw: true }));
    const leaves = await lb.finish();
    const root = b64(await rootOf(await levelsFromLeaves(leaves)));
    await svc.call(dst, "POST", `/v1/vault/objects/${o.object_id}/complete`, { place_root: root });
    return { root, n_blocks: leaves.length, seq: o.state.seq };
  }

  // The audit service signs the root it computed itself for every copy.
  // It also unseals with the owner's seal key and checks the result against the root in the
  // owner's signed receipt, so wrong seal keys or wrong bytes are caught before any copy.
  async function measure(o, c) {
    const pl = places.get(c.place_id); const mt = await svc.meta(pl, o.object_id);
    const unseal = await placeSealer(unb64(o.sealKeys[c.slot]));
    const lb = createLeafBuilder(), plain = createLeafBuilder();
    const table = await svc.call(pl, "GET", `/v1/vault/objects/${o.object_id}/table`, null, { raw: true }).catch(() => new Uint8Array(0));
    let tableOk = table.length === 32 * mt.n && (await segmentTableHash(mt.n, table)) === mt.receipt?.body?.seg_table;
    for (let i = 0; i < mt.n; i++) {
      const st = await svc.call(pl, "GET", `/v1/vault/objects/${o.object_id}/segments/${i}`, null, { raw: true }); await lb.push(st);
      const ct = await unseal(i, st); await plain.push(ct);
      if (tableOk && !equal(await segmentHash(i, ct), table.subarray(32 * i, 32 * i + 32))) tableOk = false;
    }
    const leaves = await lb.finish();
    if (!tableOk || b64(await rootOf(await levelsFromLeaves(await plain.finish()))) !== o.unsealed_root) throw HTTPError(400, "The seal keys or the stored bytes do not match the owner's receipt.");
    return { root: b64(await rootOf(await levelsFromLeaves(leaves))), n_blocks: leaves.length };
  }
  function signRoot(o, c) {
    return PLACE.sign({ t: "tip-vault-place", v: 1, object_id: o.object_id, place_id: c.place_id, slot: c.slot, root: c.root, n_blocks: c.n_blocks, at: now() }, signer.sk);
  }

  // ---------- upload tickets (SPEC section 16a): the first copy of a file goes to one place only.
  // One ticket per file, for one hour; asking again for the same place renews it, asking for
  // another place while one is open is refused. Kept on disk so a restart cannot hand out a
  // second place for the same file.
  // A ticket opens an upload for one hour; its record stays 8 days (past a place's 24-hour upload
  // window and the 7 days a place keeps a file nobody registered), so the same file never gets a
  // second place, and a long upload still registers at its own place after the hour.
  const laggingIds = new Set();
  const TICKET_MS = 3600e3, TICKET_KEEP_MS = 8 * 86400e3;
  // ---------- share links (SPEC section 20). The creator signs a link's terms; this service
  // keeps them, counts downloads, checks the password's check value and signs short passes.
  const linkLive = (o) => !!o && !o.tombstoned && !o.state?.trash && !o.state?.deletion && !o.state?.deleted;
  const linkView = (l) => ({ link_id: l.id, object_id: l.object_id, created_at: l.created_at, expires_at: l.expires_at, max_downloads: l.max_downloads, downloads: l.downloads, password: !!l.check, revoked_at: l.revoked_at ?? null, disabled_at: l.disabled_at ?? null, last_download_at: l.last_download_at ?? null });
  const linksOn = () => allow.links && allow.share;
  const OFF = "Share links are switched off right now.";
  // People The AI Lab stopped from making or serving links (abuse), by the operations switch.
  const linkBlocked = (tip) => (repo.kv.get("links-blocked", []) ?? []).includes(tip);
  async function linkStatementReq(tipId, devicePub, s) {
    const b = s?.body;
    if (!b || b.t !== "tip-vault-link" || b.v !== 1 || b.by !== tipId || !LINKST.verify(s, devicePub)) throw HTTPError(403, "A link must be signed by the person who sends it.");
    if (!Number.isSafeInteger(b.at) || Math.abs(now() - b.at) > MAX_SKEW_MS) throw HTTPError(400, "A link must be dated now.");
    if (!LINK_ID_RE.test(b.link_id ?? "") || typeof b.object_id !== "string") throw HTTPError(400, "Bad link.");
    const release = await lockFile("link:" + b.link_id);
    try {
      const cur = repo.links.get(b.link_id);
      if (b.op === "revoke") {
        if (!cur || cur.owner !== tipId || cur.object_id !== b.object_id) throw HTTPError(404, "Unknown link.");
        if (!cur.revoked_at) { cur.revoked_at = b.at; cur.revoke = s; repo.links.put(cur); }
        return linkView(cur);
      }
      // A creator can always take a link back, even with links switched off.
      if (b.op !== "create") throw HTTPError(400, "Bad link.");
      notErasing(tipId);
      if (!linksOn()) throw HTTPError(403, OFF);
      if (linkBlocked(tipId)) throw HTTPError(403, "Share links are not available for this vault. Write to tip@theailab.org.");
      if (cur) throw HTTPError(409, "That link id is taken.");
      const o = await load(b.object_id);
      // Only the person who stored the file makes links to it, while it is live.
      if (!o || o.owner !== tipId) throw HTTPError(404, "Unknown file.");
      if (!linkLive(o)) throw HTTPError(409, "This file is in Trash or being deleted.");
      // Every place keeping the file must serve link holders (place 0.7.0, feature link-pass).
      if (!(await placesAccept(o, "link-pass"))) throw HTTPError(409, "Share links are not ready yet where this file is kept. Try again later.");
      if (billing.isHeld(tipId)) throw HTTPError(403, "This vault is read-only while its storage bill is unpaid.");
      if (!Number.isSafeInteger(b.expires_at) || b.expires_at <= b.at || b.expires_at - b.at > LINK_MAX_MS) throw HTTPError(400, "A link lasts at most 30 days.");
      if (b.max_downloads != null && !(Number.isSafeInteger(b.max_downloads) && b.max_downloads >= 1 && b.max_downloads <= LINK_MAX_DOWNLOADS)) throw HTTPError(400, "A download limit is 1 to 1,000.");
      if (b.check != null && !/^[A-Za-z0-9_-]{43}$/.test(b.check)) throw HTTPError(400, "Bad password check.");
      const p = b.package;
      if (!p || typeof p.iv !== "string" || typeof p.ct !== "string" || p.iv.length > 32 || p.ct.length > MAX_BLOB || Object.keys(p).some((k) => !["v", "iv", "ct"].includes(k))) throw HTTPError(400, "Bad link package.");
      const t = now();
      const releaseObj = await lockFile("linkobj:" + b.object_id);
      try {
      if (repo.links.liveForObject(b.object_id, t) >= LINKS_PER_FILE) throw HTTPError(429, "This file has as many open links as it can. Revoke one first.");
      if (repo.links.liveForOwner(tipId, t) >= LINKS_PER_PERSON) throw HTTPError(429, "You have as many open links as a vault can. Revoke some first.");
      // Every link has a download limit: 1,000 when the creator sets none.
      const l = { id: b.link_id, owner: tipId, object_id: b.object_id, created_at: b.at, expires_at: b.expires_at, max_downloads: b.max_downloads ?? LINK_MAX_DOWNLOADS, downloads: 0, check: b.check ?? null, package: p, statement: s, fails: [], reports: 0 };
      repo.links.put(l);
      return linkView(l);
      } finally { releaseObj(); }
    } finally { release(); }
  }
  // Public: what a link page needs before anything is counted.
  async function linkInfoReq(id) {
    if (!linksOn()) throw HTTPError(403, OFF);
    const l = LINK_ID_RE.test(id ?? "") ? repo.links.get(id) : null;
    if (!l) throw HTTPError(404, "This link does not exist.");
    let state = await linkState(l), resumes = null;
    if (state === "open") { const o = await load(l.object_id); resumes = linkPausedUntil(o); if (resumes) { state = "paused"; await tellLinksPaused(o, resumes); } }
    return { link_id: l.id, state, password: !!l.check, expires_at: l.expires_at, downloads_left: l.max_downloads == null ? null : Math.max(0, l.max_downloads - l.downloads), ...(resumes ? { resumes_at: resumes } : {}) };
  }
  async function linkState(l) {
    if (l.disabled_at || linkBlocked(l.owner)) return "disabled"; if (l.revoked_at) return "revoked";
    if (now() >= l.expires_at) return "expired";
    if (l.max_downloads != null && l.downloads >= l.max_downloads) return "used_up";
    return linkLive(await load(l.object_id)) ? "open" : "gone";
  }
  // Link downloads of an account on free storage (SPEC section 20): what every link to the files it
  // pays for may send out in one UTC month, together. An opening counts the file's size, the size it
  // is billed at. Paid storage, a gift or a node's storage has no such limit, checked at each opening.
  const FREE_LINK_BYTES = cfg.freeLinkBytes ?? 0, FREE_LINK_FROM = cfg.freeLinkFrom ?? 0;
  const freeLinkMonth = (t) => new Date(t).toISOString().slice(0, 7);
  const onFreeLinks = (tip) => FREE_LINK_BYTES > 0 && billing.allowanceOf(tip).plan === "closed-test";
  const linkUse = (tip, t = now()) => { const d = repo.docs.get("link-bytes", tip, null); return d?.month === freeLinkMonth(t) ? d : { month: freeLinkMonth(t), bytes: 0, told: false }; };
  const linkSize = (o) => billing.addOf(billId(o))?.bytes ?? (o.bill?.rb ? billedBytes(o.bill.rb).bytes : 0);
  const monthEnds = (t) => { const d = new Date(t); return Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1); };
  function freeLinksOf(tip) {
    if (!onFreeLinks(tip)) return null;
    const t = now();
    return { limit_bytes: FREE_LINK_BYTES, used_bytes: linkUse(tip, t).bytes, from: FREE_LINK_FROM, resets_at: monthEnds(Math.max(t, FREE_LINK_FROM)) };
  }
  // When the file no longer fits in this month's link downloads: when they start again, else null.
  function linkPausedUntil(o) {
    const t = now(), tip = billedTo(o);
    if (t < FREE_LINK_FROM || !onFreeLinks(tip)) return null;
    return linkUse(tip, t).bytes + linkSize(o) > FREE_LINK_BYTES ? monthEnds(t) : null;
  }
  // The account hears once a month that a link is paused. Marked before the notice is written, so
  // openings at the same moment send one.
  async function tellLinksPaused(o, until) {
    const tip = billedTo(o), u = linkUse(tip); if (u.told) return;
    repo.docs.put("link-bytes", tip, { ...u, told: true });
    await addNotice(tip, { id: `vault-links-paused:${u.month}`, kind: "links_paused", object_id: o.object_id, by: tip, about: null, at: now(), until });
  }
  const LINK_STATE_TEXT = { disabled: "This link was switched off by The AI Lab.", revoked: "The person who shared this link took it back.", expired: "This link has expired.", used_up: "This link has been used as many times as it allows.", gone: "This file is no longer kept." };
  // Public: open a link. A wrong password counts against the link (at most 10 an hour, and 100 in
  // all, after which it locks); a right one, or none needed, counts one download and returns
  // the sealed package and a short pass for each place keeping the file.
  // Passes only for places that serve link holders (feature link-pass).
  async function linkPasses(l, o, t) {
    const out = [];
    for (const c of o.copies.filter((x) => x.state !== "lost" && places.get(x.place_id))) if (await placesAccept({ copies: [c] }, "link-pass")) out.push(LINKPASS.sign({ t: "tip-vault-link-pass", v: 1, link_id: l.id, object_id: l.object_id, place_id: c.place_id, issued_at: t, expires_at: t + LINK_PASS_MS }, signer.sk));
    if (!out.length) throw HTTPError(503, "No place can serve this file right now. Try again in a minute.");
    return out;
  }
  async function linkOpenReq(id, body) {
    if (!linksOn()) throw HTTPError(403, OFF);
    const release = await lockFile("link:" + id);
    try {
      const l = LINK_ID_RE.test(id ?? "") ? repo.links.get(id) : null;
      if (!l) throw HTTPError(404, "This link does not exist.");
      const st = await linkState(l); if (st !== "open") throw HTTPError(410, LINK_STATE_TEXT[st]);
      if (billing.isHeld(l.owner)) throw HTTPError(403, "This link is paused for now. Ask the person who sent it.");
      const t = now();
      if (l.check) {
        l.fails = (l.fails ?? []).filter((x) => x > t - 3600e3);
        if ((l.fails_total ?? 0) >= 100) throw HTTPError(423, "This link is locked after too many wrong passwords. Ask for a new one.");
        if (l.fails.length >= 10) throw HTTPError(429, "Too many wrong passwords. Try again in an hour.");
        const got = Buffer.from(String(body?.check ?? "")), want = Buffer.from(l.check);
        if (got.length !== want.length || !timingSafeEqual(got, want)) { l.fails.push(t); l.fails_total = (l.fails_total ?? 0) + 1; repo.links.put(l); throw HTTPError(403, "That password is not right."); }
      }
      const o = await load(l.object_id), passes = await linkPasses(l, o, t);
      // Checked and counted with nothing waited for in between, so openings of different links at
      // the same moment cannot go over the month's link downloads together.
      const until = linkPausedUntil(o);
      if (until) { await tellLinksPaused(o, until); throw Object.assign(HTTPError(429, "This link has reached its downloads for this month."), { extra: { state: "paused", resumes_at: until } }); }
      const payer = billedTo(o);
      if (t >= FREE_LINK_FROM && onFreeLinks(payer)) { const u = linkUse(payer); repo.docs.put("link-bytes", payer, { ...u, bytes: u.bytes + linkSize(o) }); }
      // One opening: a download counted, and a session that renews passes for up to 6 hours.
      const session = b64(randomBytes(18));
      l.sessions = [...(l.sessions ?? []).filter((x) => x.until > t).slice(-49), { h: createHash("sha256").update(session).digest("base64url"), until: t + LINK_SESSION_MS }];
      l.downloads += 1; l.last_download_at = t; repo.links.put(l);
      return { object_id: l.object_id, package: l.package, passes, session, expires_at: l.expires_at, downloads_left: l.max_downloads == null ? null : l.max_downloads - l.downloads };
    } finally { release(); }
  }
  // New passes for an opening in progress; nothing counted. Stops as soon as the link does.
  async function linkRenewReq(id, body) {
    if (!linksOn()) throw HTTPError(403, OFF);
    const l = LINK_ID_RE.test(id ?? "") ? repo.links.get(id) : null;
    if (!l) throw HTTPError(404, "This link does not exist.");
    const st = await linkState(l);
    // Used up means no new openings; an opening already counted may finish.
    if (st !== "open" && st !== "used_up") throw HTTPError(410, LINK_STATE_TEXT[st]);
    if (billing.isHeld(l.owner)) throw HTTPError(403, "This link is paused for now. Ask the person who sent it.");
    const t = now(), h = createHash("sha256").update(String(body?.session ?? "")).digest("base64url");
    if (!(l.sessions ?? []).some((x) => x.h === h && x.until > t)) throw HTTPError(403, "Open the link again.");
    return { passes: await linkPasses(l, await load(l.object_id), t) };
  }
  // ---------- comments (SPEC section 23). People who can open a file add comments sealed under a
  // key made from its file key, signed by their device. This service keeps the sealed text, who
  // and when, checks who may comment and the limits, and tells the file's other people.
  const PER_FILE = cfg.commentsPerFile ?? COMMENTS_PER_FILE, PER_DAY = cfg.commentsPerDay ?? COMMENTS_PER_DAY, TOMBS_PER_FILE = cfg.commentTombstonesPerFile ?? COMMENT_TOMBSTONES_PER_FILE;
  const commentView = (c) => ({ comment_id: c.id, object_id: c.object_id, by: c.by, at: c.at, parent: c.parent ?? null, ...(c.removed_at == null ? { statement: c.statement } : {}), device_cert: c.removed_at == null ? c.device_cert : null, removed_at: c.removed_at ?? null, removed_by: c.removed_by ?? null });
  const commentLimits = (oid) => ({ per_file: PER_FILE, per_person_per_day: PER_DAY, live: repo.comments.liveForObject(oid), text_max: COMMENT_TEXT_MAX, ct_max_bytes: COMMENT_CT_MAX });
  // Who takes part in a file's comments: the people a place serves the file to right now (gateway
  // opens()). Owners and readers from its history; an editor only while their team lock stands and
  // the live roster still lists them as an editor of an owning organization. An organization's
  // own TIP-ID is not a person. `strict`: a roster that cannot be read is an error, not a no.
  async function inComments(o, tip, strict = true) {
    const st = o?.state;
    if (!st || !tip || o.tombstoned || !servesTo(st, tip, now())) return false;
    if (isOwner(st, tip)) return st.owners[tip]?.kind !== "org";
    if (isReader(st, tip)) return true;
    const t = teamLock(st, tip); if (!t || !membership) return false;
    try { return !!(await membership.isEditor(t.org, tip, now())); } catch { if (strict) throw HTTPError(503, "The organization's team could not be checked right now."); return false; }
  }
  // Adds per person per UTC day, kept apart from the comments so deleting a file never resets it.
  const dayOf = (t) => Math.floor(t / 86400e3);
  const addsToday = (tip) => { const d = repo.docs.get("comment-adds", tip, null); return d?.day === dayOf(now()) ? d.n : 0; };
  const noteCommentAdd = (tip) => repo.docs.put("comment-adds", tip, { day: dayOf(now()), n: addsToday(tip) + 1 });
  async function commentReq(tipId, devicePub, cert, s) {
    const b = s?.body;
    if (!b || b.t !== "tip-vault-comment" || b.v !== 1 || b.by !== tipId || !COMMENT.verify(s, devicePub)) throw HTTPError(403, "A comment must be signed by the person who sends it.");
    if (!Number.isSafeInteger(b.at) || Math.abs(now() - b.at) > MAX_SKEW_MS) throw HTTPError(400, "A comment must be dated now.");
    if (!COMMENT_ID_RE.test(b.comment_id ?? "") || typeof b.object_id !== "string" || b.object_id.length > 200) throw HTTPError(400, "Bad comment.");
    // Roster checks (which may wait on the TIP read replica) come first, outside the file's lock;
    // inside it only what can change cheaply is checked again.
    let o = await load(b.object_id), c;
    if (b.op === "remove") {
      if (Object.keys(b).some((k) => !["t", "v", "op", "comment_id", "object_id", "by", "at"].includes(k))) throw HTTPError(400, "Bad comment.");
      c = repo.comments.get(b.comment_id);
      if (!o || !c || c.object_id !== b.object_id) throw HTTPError(404, "Unknown comment.");
      // The author, or an owner of the file. Allowed with comments switched off.
      if (c.by !== tipId && !(await canManage(o, tipId))) throw HTTPError(403, "Only the person who wrote a comment or an owner of the file can remove it.");
    } else {
      if (b.op !== "add") throw HTTPError(400, "Bad comment.");
      if (Object.keys(b).some((k) => !["t", "v", "op", "comment_id", "object_id", "by", "at", "parent", "ct"].includes(k))) throw HTTPError(400, "Bad comment.");
      if (!allow.comments) throw HTTPError(403, "Comments are switched off right now.");
      if (!o?.state || !people(o.state).includes(tipId)) throw HTTPError(404, "Unknown file.");
      if (!linkLive(o)) throw HTTPError(409, "This file is in Trash or being deleted.");
      if (!(await inComments(o, tipId))) throw HTTPError(404, "Unknown file.");
    }
    // The file's own lock, so a comment is never stored beside a change that deletes the file.
    const release = await lockFile(b.object_id);
    try {
      o = await load(b.object_id);
      if (b.op === "remove") {
        c = repo.comments.get(b.comment_id);
        if (!o || !c || c.object_id !== b.object_id) throw HTTPError(404, "Unknown comment.");
        if (c.removed_at == null) {
          const gone = { removed_at: b.at, removed_by: tipId, statement: null, device_cert: null };
          repo.tx(() => {
            repo.comments.put({ ...c, ...gone, removal: s });
            // Replies go with the comment they answer.
            if (c.parent == null) for (const r of repo.comments.replies(c.id)) if (r.removed_at == null) repo.comments.put({ ...r, ...gone });
            // Removed comments stay as tombstones, the newest TOMBS_PER_FILE of them.
            repo.comments.pruneRemoved(b.object_id, TOMBS_PER_FILE);
          });
        }
        return commentView(repo.comments.get(c.id) ?? { ...c, removed_at: b.at, removed_by: tipId });
      }
      // Still live, and the author is still on the file's history (the roster was checked above).
      if (!o?.state || !people(o.state).includes(tipId) || !servesTo(o.state, tipId, now())) throw HTTPError(404, "Unknown file.");
      if (!linkLive(o)) throw HTTPError(409, "This file is in Trash or being deleted.");
      const n = commentCtBytes(b.ct);
      if (n < 12 + 16 + 1) throw HTTPError(400, "Bad comment.");
      if (n > COMMENT_CT_MAX) throw HTTPError(413, "This comment is too long.");
      if (b.parent != null) {
        const p = typeof b.parent === "string" && COMMENT_ID_RE.test(b.parent) ? repo.comments.get(b.parent) : null;
        if (!p || p.object_id !== b.object_id || p.removed_at != null) throw HTTPError(404, "The comment you are answering is not there any more.");
        if (p.parent != null) throw HTTPError(400, "Answer the first comment of a thread, not a reply.");
      }
      if (repo.comments.get(b.comment_id)) throw HTTPError(409, "That comment id is taken.");
      if (repo.comments.liveForObject(b.object_id) >= PER_FILE) throw HTTPError(429, "This file has as many comments as it can take. Remove some first.");
      if (addsToday(tipId) >= PER_DAY) throw HTTPError(429, "You have added as many comments as you can today. Try again tomorrow.");
      c = { id: b.comment_id, object_id: b.object_id, by: tipId, at: b.at, parent: b.parent ?? null, statement: s, device_cert: cert, removed_at: null, removed_by: null };
      // Checked again with nothing awaited in between, so a deletion saved meanwhile is seen.
      if (!linkLive(repo.objects.get(b.object_id))) throw HTTPError(409, "This file is in Trash or being deleted.");
      repo.tx(() => { repo.comments.put(c); noteCommentAdd(tipId); });
    } finally { release(); }
    // One notice per file and commenter, replaced by the newest; no email. Not to the author, to
    // anyone who no longer opens the file, or to someone who blocked the author.
    for (const tip of new Set(people(o.state))) {
      if (tip === tipId || prefOf(tip)?.blocked?.includes(tipId) || !(await inComments(o, tip, false))) continue;
      await addNotice(tip, { id: `vault-comment:${o.object_id}:${tipId}`, kind: "comment", object_id: o.object_id, by: tipId, about: null, at: b.at, comment_id: c.id });
    }
    return commentView(c);
  }
  // A page of a file's comments: the newest `limit` before the cursor ("<at>.<comment id>"),
  // returned oldest first, and whether earlier ones remain.
  // Live comments only, unless `removed` asks for tombstones too.
  async function commentsReq(tipId, objectId, { limit = null, before = null, removed = false } = {}) {
    const o = await load(objectId);
    if (!(await inComments(o, tipId))) throw HTTPError(404, "Unknown file.");
    const n = Math.min(Math.max(1, Number.isSafeInteger(limit) ? limit : COMMENTS_PAGE), COMMENTS_PAGE_MAX);
    let cur = null;
    if (before != null) { const m = /^(\d{1,16})\.([A-Za-z0-9_-]{22})$/.exec(before); if (!m) throw HTTPError(400, "Bad cursor."); cur = { at: Number(m[1]), id: m[2] }; }
    const rows = repo.comments.page(objectId, n + 1, cur, { removed });
    const more = rows.length > n, page = rows.slice(0, n).reverse();
    return { comments: page.map(commentView), more, before: more && page.length ? `${page[0].at}.${page[0].id}` : null, limits: commentLimits(objectId) };
  }
  // Live comment counts for many files at once, for the files this person takes part in, so a page
  // asks for comments only where there are some.
  async function commentCountsReq(tipId, ids) {
    if (!Array.isArray(ids) || ids.length > 200 || ids.some((x) => typeof x !== "string" || x.length > 200)) throw HTTPError(400, "Up to 200 file ids.");
    const counts = {};
    for (const id of new Set(ids)) { const o = await load(id); if (await inComments(o, tipId, false)) counts[id] = repo.comments.liveForObject(id); }
    return { counts };
  }
  // ---------- request links (SPEC section 22): people without a TIP-ID upload files to a person,
  // encrypted on their device to that person's sharing key. The person signs the request's terms;
  // this service keeps them, reserves each upload against the budget, signs a short upload pass
  // for one place and keeps the list of uploads waiting for the person's OK.
  const dropsOn = () => allow.links && allow.share;
  // What counts toward a link's budget and file count: every reservation until this service has
  // checked with its place (reconcileDrops), every upload waiting for the OK, every accepted one.
  const dropView = (d) => {
    const used = repo.drops.countingFor(d.id);
    return { request_id: d.id, title: d.title, created_at: d.created_at, expires_at: d.expires_at, budget_bytes: d.budget_bytes, max_file_bytes: d.max_file_bytes, max_files: d.max_files, folder_id: d.folder_id ?? null,
      used_bytes: used.reduce((a, u) => a + u.stored_len, 0), files: used.length, revoked_at: d.revoked_at ?? null, disabled_at: d.disabled_at ?? null };
  };
  const dropState = (d, t = now()) => d.disabled_at || linkBlocked(d.owner) ? "disabled" : d.revoked_at ? "revoked" : t >= d.expires_at ? "ended" : "open";
  async function dropRequestReq(tipId, devicePub, cert, s) {
    const b = s?.body;
    if (!b || b.t !== "tip-vault-drop-request" || b.v !== 1 || b.by !== tipId || !DROPREQ.verify(s, devicePub)) throw HTTPError(403, "A request must be signed by the person who sends it.");
    if (!Number.isSafeInteger(b.at) || Math.abs(now() - b.at) > MAX_SKEW_MS) throw HTTPError(400, "A request must be dated now.");
    if (!DROP_ID_RE.test(b.request_id ?? "")) throw HTTPError(400, "Bad request link.");
    const release = await lockFile("drop:" + b.request_id);
    try {
      const cur = repo.drops.getRequest(b.request_id);
      if (b.op === "revoke") {
        if (!cur || cur.owner !== tipId) throw HTTPError(404, "Unknown request link.");
        if (!cur.revoked_at) { cur.revoked_at = b.at; repo.drops.putRequest(cur); }
        return dropView(cur);
      }
      if (b.op !== "create") throw HTTPError(400, "Bad request link.");
      notErasing(tipId);
      if (!dropsOn()) throw HTTPError(403, "Request links are switched off right now.");
      if (linkBlocked(tipId)) throw HTTPError(403, "Request links are not available for this vault. Write to tip@theailab.org.");
      if (billing.isHeld(tipId)) throw HTTPError(403, "This vault is read-only while its storage bill is unpaid.");
      if (cur) throw HTTPError(409, "That request id is taken.");
      if (!Number.isSafeInteger(b.expires_at) || b.expires_at <= b.at || b.expires_at - b.at > DROP_MAX_MS) throw HTTPError(400, "A request link lasts at most 30 days.");
      if (!Number.isSafeInteger(b.budget_bytes) || b.budget_bytes < 2 ** 20 || b.budget_bytes > DROP_MAX_BUDGET) throw HTTPError(400, "A budget is 1 MB to 10 GB.");
      if (!Number.isSafeInteger(b.max_file_bytes) || b.max_file_bytes < 1 || b.max_file_bytes > b.budget_bytes || b.max_file_bytes > DROP_MAX_FILE) throw HTTPError(400, "The largest file is at most the budget and at most 2 GB.");
      if (!Number.isSafeInteger(b.max_files) || b.max_files < 1 || b.max_files > DROP_MAX_FILES) throw HTTPError(400, "A request takes 1 to 500 files.");
      if (typeof b.title !== "string" || b.title.length > DROP_TITLE_MAX || /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/.test(b.title)) throw HTTPError(400, "Bad title.");
      if (b.folder_id != null && !RES_ID_RE.test(b.folder_id)) throw HTTPError(400, "Bad folder.");
      if (typeof b.owner_kem !== "string" || !/^[A-Za-z0-9_-]{1000,2200}$/.test(b.owner_kem)) throw HTTPError(400, "Bad sharing key.");
      if (repo.drops.liveRequests(tipId, now()) >= DROPS_PER_PERSON) throw HTTPError(429, "You have as many open request links as a vault can. Take some back first.");
      const d = { id: b.request_id, owner: tipId, created_at: b.at, expires_at: b.expires_at, budget_bytes: b.budget_bytes, max_file_bytes: b.max_file_bytes, max_files: b.max_files, title: b.title, folder_id: b.folder_id ?? null, owner_kem: b.owner_kem, statement: s, cert };
      repo.drops.putRequest(d);
      return dropView(d);
    } finally { release(); }
  }
  // Public: what the upload page shows, with the person's signed terms and device certificate so
  // the page can check them against the person's TIP-ID key before it encrypts anything.
  async function dropInfoReq(id) {
    if (!dropsOn()) throw HTTPError(403, "Request links are switched off right now.");
    const d = DROP_ID_RE.test(id ?? "") ? repo.drops.getRequest(id) : null;
    if (!d) throw HTTPError(404, "This request link does not exist.");
    const v = dropView(d);
    return { request_id: d.id, state: dropState(d), owner: d.owner, title: d.title, expires_at: d.expires_at, max_file_bytes: d.max_file_bytes, left_bytes: Math.max(0, d.budget_bytes - v.used_bytes), left_files: Math.max(0, d.max_files - v.files), owner_kem: d.owner_kem, statement: d.statement, cert: d.cert };
  }
  // Reservations whose 3 hours passed: finished at the place (then they wait for the owner, as if
  // the sender had said so) or not (then the place deletes what it has and they stop counting).
  async function reconcileDrops(d) {
    const t = now();
    for (const u of repo.drops.countingFor(d.id)) {
      if (u.state !== "reserved" || u.reserved_until > t) continue;
      let mt = null, reached = false;
      try { mt = await svc.call(places.get(u.place_id), "GET", `/v1/vault/drops/${u.object_id}`); reached = true; } catch (e) { reached = e?.status === 404; }
      if (mt?.state === "quarantined" && mt.stored_len === u.stored_len && mt.owner === u.owner) { await markWaiting(u, mt); continue; }
      if (!reached) continue;
      try { await svc.call(places.get(u.place_id), "DELETE", `/v1/vault/drops/${u.object_id}`); } catch {}
      u.state = "lapsed"; u.at = t; repo.drops.putUpload(u);
    }
  }
  async function markWaiting(u, mt) {
    Object.assign(u, { state: "waiting", at: now(), waiting_at: now(), expires_at: mt.expires_at });
    repo.drops.putUpload(u);
    await addNotice(u.owner, { id: `vault-drop:${u.object_id}`, kind: "upload_waiting", object_id: u.object_id, by: u.owner, about: null, at: u.at }, { expires_at: Number.isSafeInteger(mt.expires_at) ? mt.expires_at : null });
  }
  const DROP_STATE_TEXT = { revoked: "The person who asked for files took this link back.", ended: "This request link has ended.", disabled: "This request link was switched off by The AI Lab." };
  async function dropStartReq(id, body) {
    if (!dropsOn()) throw HTTPError(403, "Request links are switched off right now.");
    const release = await lockFile("drop:" + id);
    try {
      const d = DROP_ID_RE.test(id ?? "") ? repo.drops.getRequest(id) : null;
      if (!d) throw HTTPError(404, "This request link does not exist.");
      const st = dropState(d); if (st !== "open") throw HTTPError(410, DROP_STATE_TEXT[st]);
      if (billing.isHeld(d.owner)) throw HTTPError(403, "This request link is paused for now.");
      const { object_id: oid, stored_len } = body ?? {};
      if (typeof oid !== "string" || !/^[A-Za-z0-9_-]{16,64}$/.test(oid) || !Number.isSafeInteger(stored_len) || stored_len < 1) throw HTTPError(400, "Bad upload.");
      if (stored_len > d.max_file_bytes) throw HTTPError(413, "This file is larger than the request allows.");
      if (repo.drops.getUpload(oid) || (await load(oid))) throw HTTPError(409, "This upload was already made.");
      await reconcileDrops(d);
      const t = now(), v = dropView(d);
      if (v.files + 1 > d.max_files) throw HTTPError(429, "This request link has taken as many files as it allows.");
      if (v.used_bytes + stored_len > d.budget_bytes) throw HTTPError(413, "This file does not fit in what the request link has left.");
      // A place that takes uploads, chosen at random so no one place holds every quarantine.
      let ready = [];
      for (const p of places.values()) if (await placeTakes(p, d.owner) && await placesAccept({ copies: [{ place_id: p.id, state: "healthy" }] }, "drop-pass")) ready.push(p);
      if (ready.some((p) => ownNode(p, d.owner))) ready = ready.filter((p) => ownNode(p, d.owner));   // on their own node when there is one
      const place = ready.length ? ready[Math.floor(Math.random() * ready.length)] : null;
      if (!place) throw HTTPError(503, "No place can take uploads right now. Try again in a minute.");
      repo.drops.putUpload({ object_id: oid, request_id: d.id, owner: d.owner, state: "reserved", at: t, stored_len, place_id: place.id, reserved_until: t + DROP_PASS_MS });
      const pass = DROPPASS.sign({ t: "tip-vault-drop-pass", v: 1, request_id: d.id, object_id: oid, owner: d.owner, place_id: place.id, max_len: stored_len, issued_at: t, expires_at: t + DROP_PASS_MS }, signer.sk);
      return { place_id: place.id, pass };
    } finally { release(); }
  }
  // The upload is finished at its place: this service checks the place holds it in quarantine
  // with the reserved size, and the owner hears about it.
  async function dropDoneReq(id, body) {
    const oid = body?.object_id;
    const release = await lockFile("drop:" + id);
    try {
      const u = typeof oid === "string" ? repo.drops.getUpload(oid) : null;
      if (!u || u.request_id !== id) throw HTTPError(404, "No such upload.");
      if (u.state !== "reserved") return { state: u.state };
      let mt = null; try { mt = await svc.call(places.get(u.place_id), "GET", `/v1/vault/drops/${oid}`); } catch {}
      if (!mt || mt.state !== "quarantined" || mt.stored_len !== u.stored_len || mt.owner !== u.owner || mt.request_id !== u.request_id) throw HTTPError(409, "The upload is not finished at its place yet.");
      await markWaiting(u, mt);
      return { state: "waiting" };
    } finally { release(); }
  }
  // The owner's answer: accepted (the file is now stored anew as their own) or declined. Either
  // way the quarantined copy is deleted at its place.
  async function dropSettleReq(tipId, oid, op) {
    const u0 = repo.drops.getUpload(oid);
    if (!u0 || u0.owner !== tipId) throw HTTPError(404, "No such upload.");
    if (!["accepted", "declined"].includes(op)) throw HTTPError(400, "Bad answer.");
    const release = await lockFile("drop:" + u0.request_id);
    let u;
    try { u = repo.drops.getUpload(oid); if (u.state === "waiting" || u.state === "reserved") { u.state = op; u.at = now(); repo.drops.putUpload(u); } } finally { release(); }
    try { await svc.call(places.get(u.place_id), "DELETE", `/v1/vault/drops/${oid}`); } catch {}
    await dropNotices(tipId, (n) => n.kind === "upload_waiting" && n.object_id === oid);
    return { state: u.state };
  }
  // folderId: the folder the file will go into. When the uploader is an editor of the shared
  // folder it sits in, the ticket names that folder's owner as payer (SPEC section 19): the file
  // counts toward the owner's storage and bill, at a place that knows payers ("payer-ticket").
  // bytes: the file's size, so a folder owner's full storage refuses it here already.
  // Who pays for a file this person adds to a folder: null when the folder is their own.
  function folderPayer(tip, folderId) {
    const f = typeof folderId === "string" && RES_ID_RE.test(folderId) ? repo.resources.get("folder", folderId) : null;
    if (!f || !canRead(f, tip)) throw HTTPError(404, "Unknown folder.");
    if (ownerOf(f) === tip) return null;
    const root = rootIdOf(f);
    if (!root || !folderEditor(tip, root)) throw HTTPError(403, "You cannot add files to this folder.");
    return { payer: ownerOf(f), root };
  }
  async function issueTicket(owner, object_id, place_id, { folderId = null, bytes = null } = {}) {
    if (typeof object_id !== "string" || !OBJ_ID_RE_STRICT.test(object_id)) throw HTTPError(400, "Bad object id.");
    if (!places.get(place_id)) throw HTTPError(400, "Unknown place.");
    notErasing(owner);
    let payer = null, payerRoot = null, reserve = null;
    if (folderId != null) {
      const pays = folderPayer(owner, folderId);
      if (pays) {
        if (!Number.isSafeInteger(bytes) || bytes < 0) throw HTTPError(400, "Say how large the file is (bytes) to add it to a shared folder.");
        payer = pays.payer; payerRoot = pays.root; reserve = placeCharge(bytes);
        if (!(await placesAccept({ copies: [{ place_id, state: "healthy" }] }, "payer-ticket"))) throw HTTPError(409, "This storage place cannot keep files for a shared folder's owner yet. Upload to another place.");
      }
    }
    if (!nodeTakes(places.get(place_id), payer ?? owner)) throw HTTPError(403, "This storage is for one organization, its team and the guests it lets in.");
    if (!payer && billing.isHeld(owner)) throw HTTPError(403, "This vault is read-only while its storage bill is unpaid. Files still open, download and delete.");
    if (payer && erasure.waiting(payer)) throw HTTPError(403, NO_ROOM);
    // One payer's tickets are checked and reserved one at a time, so parallel requests cannot
    // each find room that only one of them has.
    const release = payer ? await lockFile("ticket:" + payer) : null;
    try {
      if (await load(object_id)) throw HTTPError(409, "This file is already kept. Its other copy is made by the vault.");
      const t = now(), cur = repo.tickets.get(object_id);
      if (cur && (cur.kept_until ?? cur.expires_at) >= t && (cur.owner !== owner || cur.place_id !== place_id)) throw HTTPError(409, "This file already has an upload ticket for another place.");
      // A ticket again for the same file never changes who pays for it, nor for which folder,
      // and a withdrawn one is never given again.
      if (cur && (cur.kept_until ?? cur.expires_at) >= t && ((cur.payer ?? null) !== payer || (cur.root ?? null) !== payerRoot)) throw HTTPError(409, "This file already has an upload ticket for another folder.");
      if (cur?.revoked && (cur.kept_until ?? cur.expires_at) >= t) throw HTTPError(403, "This upload ticket was withdrawn.");
      // Still an editor now that this payer's tickets are ours alone (a removal revokes under the same lock).
      if (payer && !folderEditor(owner, payerRoot)) throw HTTPError(403, "You cannot add files to this folder.");
      if (payer) {
        // Reserved against the owner's room until the file is registered or its upload window
        // closes; waiting uploads of one editor in one folder are capped; the owner's limit for
        // this editor counts what they added and what is waiting.
        const since = t - UPLOAD_WINDOW_MS;
        const mine = cur?.payer === payer && cur.expires_at >= since ? (cur.bytes ?? 0) : 0;
        const waitingAll = repo.tickets.reservedFor(payer, since) - mine + repo.objects.pendingFor(payer);
        if (!roomFor(payer, null, waitingAll + reserve)) throw HTTPError(403, NO_ROOM);
        const waitingMine = repo.tickets.pendingOf(owner, payerRoot, since) - (cur?.root === payerRoot && cur?.owner === owner ? mine : 0) + repo.objects.pendingOf(owner, payerRoot);
        const limit = repo.resources.get("folder", payerRoot)?.scope?.members?.[owner]?.limit_bytes ?? null;
        if (waitingMine + reserve > Math.min(PENDING_MAX, limit ?? Infinity)) throw HTTPError(429, "You have too much waiting to go into this folder. Finish or remove those uploads first.");
        if (limit != null && editorBilled(payerRoot, owner) + waitingMine + reserve > limit) throw HTTPError(403, "This would go over the storage the folder's owner lets you use in this folder.");
      }
      if (!cur || cur.expires_at < t) {
        const { open, kept } = repo.tickets.counts(owner, t);
        if (open >= (cfg.ticketsPerOwner ?? 500) || kept >= (cfg.ticketRecordsPerOwner ?? 5000)) throw HTTPError(429, "Too many uploads waiting. Finish some first.");
      }
      // max_stored: the most a place lets this file charge its payer.
      const body = { t: "tip-vault-upload-ticket", v: 1, object_id, place_id, owner, ...(payer ? { payer, max_stored: F_plan(bytes).storedLen } : {}), issued_at: t, expires_at: t + TICKET_MS };
      repo.tickets.prune(t);
      repo.tickets.set(object_id, { owner, place_id, expires_at: body.expires_at, kept_until: t + TICKET_KEEP_MS, revoked: false, ...(payer ? { payer, root: payerRoot, bytes: reserve } : {}) });
      return TICKET.sign(body, signer.sk);
    } finally { release?.(); }
  }
  // VP's object id rule, stricter at the low end: every object id the ledger names fits it.
  const OBJ_ID_RE_STRICT = /^[A-Za-z0-9_-]{16,64}$/;
  // Whether an account can take bytes more: not on hold, and under its allowance.
  const NO_ROOM = "This shared folder's owner has no storage room right now.";
  // Counted the way places count (lib/format.js): each file's stored size plus OBJECT_OVERHEAD,
  // so a file this service lets through is not refused at the place for the same allowance.
  const placeCharge = (plainBytes) => F_plan(Math.max(0, plainBytes)).storedLen + OBJECT_OVERHEAD;
  // extra: bytes already counted the way places count (reservations).
  function roomFor(tip, bytes = null, extra = 0) {
    if (billing.isHeld(tip)) return false;
    const max = billing.allowanceOf(tip).max_bytes;
    const used = billing.liveAdds(tip).reduce((a, e) => a + placeCharge(e.bytes), 0) + Math.max(0, extra);
    return used + (Number.isSafeInteger(bytes) && bytes >= 0 ? placeCharge(bytes) : 0) <= max && used < max;
  }
  // A place's window to finish an upload; a ticket's reservation lasts that long past its hour.
  const UPLOAD_WINDOW_MS = 25 * 3600e3;
  // At most this much may wait to go into one shared folder for one editor (or their limit).
  const PENDING_MAX = cfg.payerPendingMax ?? 2 * 2 ** 30;

  // ---------- register a new file: owner tells us where the first copy is
  // Only the owner of the first copy can register it, and only with seal keys that turn
  // that copy back into exactly the bytes the owner's signed receipt names (review H3).
  async function register({ owner, object_id, primary, residency, want = maxWant, seal_keys }) {
    if (typeof object_id !== "string" || !OBJ_ID_RE_STRICT.test(object_id)) throw HTTPError(400, "Bad object id.");
    const existing = await load(object_id);
    if (existing) { if (existing.owner !== owner) throw HTTPError(404, "Unknown file."); return existing; }
    // With tickets on, the first copy must sit where its ticket said.
    const tk = repo.tickets.get(object_id);
    if (cfg.requireTicket && (!tk || tk.owner !== owner || tk.place_id !== primary?.place_id)) throw HTTPError(403, "This file was not uploaded with a ticket for that place.");
    // A file uploaded with a payer ticket, for a shared folder's owner (SPEC section 19).
    const pdoc = tk && tk.owner === owner && tk.place_id === primary?.place_id && tk.payer && !tk.revoked ? { payer: tk.payer, root: tk.root } : null;
    if (pdoc ? billing.isHeld(pdoc.payer) : billing.isHeld(owner)) throw HTTPError(403, pdoc ? NO_ROOM : "This vault is read-only while its storage bill is unpaid. Files still open, download and delete.");
    const pl = places.get(primary?.place_id); if (!pl) throw HTTPError(400, "Unknown place.");
    if (!Number.isSafeInteger(primary.slot) || primary.slot < 0 || primary.slot > 7) throw HTTPError(400, "Bad slot.");
    if (residency != null && (!Array.isArray(residency) || residency.length > 16 || residency.some((r) => typeof r !== "string"))) throw HTTPError(400, "Bad residency.");
    const mt = await svc.meta(pl, object_id);
    if (mt.owner !== owner || mt.state !== "stored" || mt.slot !== primary.slot) throw HTTPError(403, "You can only protect your own stored files.");
    const rc = mt.receipt; const cv = await verifyDeviceCert(mt.owner_cert, await keyAt(owner, rc?.body?.created_at), rc?.body?.created_at);
    if (!cv.ok || cv.tipId !== owner || !RECEIPT.verify(rc, cv.devicePub) || rc.body.v !== 2 || rc.body.owner !== owner || rc.body.object_id !== object_id) throw HTTPError(400, "The owner's receipt does not verify.");
    const sealKeys = await unwrapSealKeysForAudit(seal_keys, cfg.kemSk, object_id, owner).catch(() => { throw HTTPError(400, "The seal keys were not wrapped for this file."); });
    // One copy only where that place keeps a qualifying separate backup (lib/places.js), when
    // the owner asked for one or operations switched the second copy off for this place.
    const w = copiesWanted(want, pl, maxWant, now(), { secondCopy: ops.second_copy && !ops.second_copy_off_for.includes(pl.id) });
    const hist = await svc.call(pl, "GET", `/v1/vault/objects/${object_id}/history`);
    if (!hist.first_header || rc.body.header_hash !== await headerHash(hist.first_header)) throw HTTPError(400, "The first header is not the one the owner stored.");
    const r = await replay({ objectId: object_id, creator: owner, firstHeader: hist.first_header, log: hist.log ?? [], verifyEntry, notBefore: rc.body.created_at, isEditor, eraseFrom }).catch((e) => { throw HTTPError(400, "The file's history does not check out: " + e.message); });
    // The place must bill it to the same account the ticket names (or nobody but its creator).
    if ((mt.payer ?? null) !== (pdoc?.payer ?? null)) throw HTTPError(403, "This file was not uploaded with the ticket the vault gave for it.");
    const payer = pdoc?.payer ?? null;
    const o = { object_id, owner, ...(payer ? { payer_pending: payer, payer_root: pdoc.root, charge: rc.body.stored_len + OBJECT_OVERHEAD, bill: { rb: { created_at: rc.body.created_at, stored_len: rc.body.stored_len, n: rc.body.n, plain_len: rc.body.plain_len }, stored_at: mt.stored_at } } : {}), residency: residency ?? null, want: w, want_asked: Number.isSafeInteger(want) ? want : maxWant, sealKeys, unsealed_root: rc.body.unsealed_root, stored_at: rc.body.created_at, copies: [], tombstoned: false, created_at: now(), events: [], first_header: hist.first_header, header: r.header, state: r.state, log: hist.log ?? [] };
    const first = { place_id: primary.place_id, slot: primary.slot, state: "healthy", misses: 0, seq: r.state.seq };
    Object.assign(first, await measure(o, first)); first.signed = signRoot(o, first); first.last_ok = now();
    o.copies.push(first);
    await save(o);
    repo.tickets.del(object_id);
    // Tell the first place the file is taken in, only now that every check passed (a place erases
    // a ticketed file nobody registered). The audit pass says it again if this fails.
    await svc.call(pl, "POST", `/v1/vault/objects/${object_id}/registered`, {}).catch(() => {});
    // A file for a shared folder's owner is billed when it goes into that folder (attachPayer).
    if (!payer) await noteAdd(o, rc.body, mt.stored_at, "register");
    await fill(o);
    return o;
  }

  const NO_PLACE = "no other place can take a copy of this file";
  // Before a new copy is made, the places whose copy was lost are asked once more. A place that was
  // only unreachable still has the file: its copy counts again, after the changes it missed.
  async function askLost(o) {
    let back = false;
    for (const c of o.copies.filter((x) => x.state === "lost")) {
      if (!places.has(c.place_id) || !takeRequest(c.place_id)) continue;
      const r = await auditOne(o, c, `${now()}|lost|${o.object_id}|${c.place_id}`);
      if (r.deleted) return;
      c.last_audit = now();
      if (r.ok) { c.state = "healthy"; c.misses = 0; c.last_ok = now(); delete c.first_miss; delete c.gone; back = true; o.events.push({ at: now(), what: `${c.place_id} healthy: it has the file again` }); }
      else if (!!r.gone !== !!c.gone) { if (r.gone) c.gone = true; else delete c.gone; }
    }
    await save(o);
    if (back && o.state && o.copies.some((c) => c.state !== "lost" && (c.seq ?? 0) < o.state.seq)) await pushChanges(o);
  }
  async function fill(o, budget = null) {
    if (o.tombstoned) return o;
    const live = o.copies.filter((c) => c.state !== "lost");
    const need = o.want - live.length; if (need <= 0) { if (o.repair_waiting) { delete o.repair_waiting; await save(o); } return o; }
    if (budget && (budget.copies <= 0 || budget.bytes < (o.copies[0]?.n_blocks ?? 0) * 65536)) {
      if (!o.repair_waiting) { o.repair_waiting = now(); o.events.push({ at: now(), what: "repair waits for the next pass (repair rate limit)" }); await save(o); }
      return o;
    }
    const source = live.find((c) => c.state === "healthy") ?? live[0];
    if (!source) { o.events.push({ at: now(), what: "no healthy copy left to repair from" }); await save(o); return o; }
    // Candidates in order of preference; places that have not approved this file's creator are skipped.
    const picked = [];
    // A file billed to someone other than its creator goes only to places that know payers.
    const billedElse = !!(o.payer || o.payer_pending);
    for (const p of choosePlaces(o, places.size)) { if (picked.length >= need) break; if (await placeTakes(p, o.owner, billedTo(o)) && (!billedElse || (await placesAccept({ copies: [{ place_id: p.id, state: "healthy" }] }, "payer-ticket")))) picked.push(p); }
    // Said once, until a place is found again: a file must not sit on too few copies unnoticed.
    if (picked.length < need) { if (!o.no_place) { o.no_place = now(); o.events.push({ at: now(), what: NO_PLACE }); await save(o); log("vault repair", NO_PLACE, o.object_id); } }
    else if (o.no_place) delete o.no_place;
    for (const dst of picked) {
      let slot; const old = goneAt(o, dst.id);      // the new copy takes the lost one's slot and record
      try { slot = old ? old.slot : nextSlot(o); } catch { o.events.push({ at: now(), what: "every copy slot is used; no more repairs for this file" }); break; }
      try {
        // The budget is taken before the copy starts, so passes working in parallel share it.
        if (budget) { if (budget.copies <= 0 || budget.bytes <= 0) { o.repair_waiting = o.repair_waiting ?? now(); break; } budget.copies--; budget.bytes -= (source.n_blocks ?? 1) * 65536; }
        const r = await copy(o, source, dst, slot);
        const c = { place_id: dst.id, slot, state: "healthy", misses: 0, last_ok: now(), last_audit: now(), ...r }; c.signed = signRoot(o, c);
        if (old) o.copies = o.copies.filter((x) => x !== old);
        o.copies.push(c); o.events.push({ at: now(), what: `copied to ${dst.id}` }); delete o.repair_waiting;
      } catch (e) {
        if (e.status === 410 && o.tombstoned) { o.events.push({ at: now(), what: "deleted by owner, repair stopped" }); await save(o); break; }
        o.events.push({ at: now(), what: `copy to ${dst.id} failed: ${e.message}` });
      }
      await save(o);
    }
    return o;
  }

  // ---------- audits
  async function auditOne(o, c, seed) {
    const pl = places.get(c.place_id);
    const idx = await challenge(c.n_blocks, auditBlocks, seed);
    try {
      const r = await svc.call(pl, "GET", `/v1/vault/audit/${o.object_id}?idx=${idx.join(",")}`);
      if (r.n_blocks !== c.n_blocks) return { ok: false, why: "block count changed" };
      for (const a of r.answers) {
        if (!idx.includes(a.i)) return { ok: false, why: "unasked block" };
        const good = await verifyBlock(unb64(c.root), c.n_blocks, a.i, unb64(a.block), a.path.map((p) => ({ left: p.left, h: unb64(p.h) })));
        if (!good) return { ok: false, why: `block ${a.i} does not match` };
      }
      if (r.answers.length !== idx.length) return { ok: false, why: "missing answers" };
      return { ok: true };
    } catch (e) {
      if (e.status === 410 && (await learnDeletion(o, pl))) return { ok: false, why: "deleted", deleted: true };
      return { ok: false, why: e.status === 404 ? "place no longer has the file" : e.status === 410 ? "place says deleted without the owner's signature" : `unreachable (${e.message})`, gone: e.status === 404 };
    }
  }

  // A place that holds a deletion answers audits with the owner's signed tombstone. Check it,
  // stop repair for good, and pass the tombstone to every other copy (review H4).
  async function learnDeletion(o, pl) {
    let t;
    try { t = await svc.call(pl, "GET", `/v1/vault/audit/${o.object_id}?idx=0`, null, { okStatuses: [410] }); } catch { return false; }
    // A deletion made through the history is already known here, in the history this service keeps.
    if (t.history_seq != null) return !!o.state?.deleted;
    try { await applyTombstone(o, t.tombstone, t.cert); return true; } catch { return false; }
  }
  // A statement is believed only if it is dated inside the file's life: after the owner's
  // receipt and not in the future (security review round 2, H2).
  const inLife = (o, at) => Number.isSafeInteger(at) && at >= (o.stored_at ?? 0) && at <= now() + MAX_SKEW_MS;
  async function checkTombstone(o, tombstone, cert) {
    const at = tombstone?.body?.at;
    if (!inLife(o, at)) throw HTTPError(403, "Tombstone refused.");
    const v = await verifyDeviceCert(cert, await keyAt(o.owner, at), at);
    if (!v.ok || v.tipId !== o.owner || !TOMB.verify(tombstone, v.devicePub) || tombstone.body.owner !== o.owner || tombstone.body.object_id !== o.object_id) throw HTTPError(403, "Tombstone refused.");
    // A tombstone learnt from a place counts only with the fresh check, like one sent here.
    if (eraseFrom != null && at >= eraseFrom && !v.scope?.includes("erase")) throw HTTPError(403, "Tombstone refused.");
    // A direct deletion is the creator's alone, and only while the creator is still an owner.
    if (o.state && !isOwner(o.state, o.owner)) throw HTTPError(403, "Tombstone refused.");
  }
  async function applyTombstone(o, tombstone, cert) {
    await checkTombstone(o, tombstone, cert);
    if (!o.tombstoned) { o.tombstoned = true; o.tombstone = { tombstone, cert }; o.events.push({ at: now(), what: "tombstone received" }); }
    await billing.record({ at_ms: now(), tip_id: o.owner, object_id: billId(o), kind: "remove", source: "tombstone" });
    return pushTombstone(o, o.copies.map((c) => c.place_id));
  }
  // Places that could not be reached stay on a list and get the tombstone on every later pass,
  // until each one confirms (security review round 2, M3).
  async function pushTombstone(o, ids) {
    const { tombstone, cert } = o.tombstone; const out = [];
    for (const id of ids) out.push(await svc.call(places.get(id), "DELETE", `/v1/vault/objects/${o.object_id}`, { tombstone, cert }).then(() => ({ place_id: id, ok: true }), (e) => ({ place_id: id, ok: e.status === 404, error: e.message })));
    o.tombstone_pending = out.filter((r) => !r.ok).map((r) => r.place_id);
    await save(o);
    return out;
  }

  // ---------- billing (coordinator/billing.js, SPEC section 16)
  // The id a file is billed under in the ledger: its object id (one add and one remove).
  function billId(o) { return o.object_id; }
  const GROWING_OPS = ["share", "add-owner", "team-lock", "ctid"];
  const billing = await createBilling({ dir, now, signer: () => signer, log, cfg: { beforeSend: (t) => expireDueBefore(t), usage: cfg.usage, billingPubs: cfg.billingPubs ?? (cfg.billingPub ? [cfg.billingPub] : []), closedTestBytes: cfg.closedTestBytes, paidSafetyCapBytes: cfg.paidSafetyCapBytes, signedCapMaxBytes: cfg.signedCapMaxBytes, allowanceTtlMs: cfg.allowanceTtlMs, fetch: cfg.fetch } });
  // A file counts once, at its plaintext size, from the earliest time a place saw it complete.
  async function noteAdd(o, rb, storedAt, source) {
    if (!rb || !Number.isSafeInteger(rb.stored_len) || !Number.isSafeInteger(rb.n)) return;
    const { bytes, declared } = billedBytes(rb);
    const at = Math.max(rb.created_at ?? 0, Math.min(Number.isSafeInteger(storedAt) ? storedAt : now(), now()));
    await billing.record({ at_ms: at, tip_id: o.payer ?? o.owner, object_id: billId(o), kind: "add", bytes, source, plain_len_declared: declared });
  }
  // A file uploaded for a shared folder's owner went into that folder: from now on it is billed
  // to the owner, from the time it was stored, for as long as it is kept (SPEC section 19).
  // The caller holds the file's lock. Billed from when it was stored, but never before the
  // current billing month began (months already sent to VP stay as they were).
  async function attachPayerLocked(oid) {
    const o = await load(oid); if (!o?.payer_pending || o.tombstoned) return;
    o.payer = o.payer_pending; delete o.payer_pending; const bill = o.bill; delete o.bill;
    o.events.push({ at: now(), what: `billed to ${o.payer}, the shared folder's owner` });
    await save(o);
    const d = new Date(now()), monthStart = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1);
    await noteAdd(o, { ...bill.rb, created_at: Math.max(bill.rb.created_at ?? 0, monthStart) }, Math.max(bill.stored_at ?? 0, monthStart), "register");
  }
  async function attachPayer(oid) { const release = await lockFile(oid); try { await attachPayerLocked(oid); } finally { release(); } }
  // Bytes an editor added to a shared folder that its owner still pays for (from the files).
  const editorBilled = (root, tip) => repo.objects.billedFor(tip, root);
  // Nobody but its creator has or ever had the file (places check the same before they delete).
  // Waiting payer uploads that were shared all the same (health shows how many).
  function unremovableCount() { let n = 0; for (const ids of repo.objects.pendingIds()) for (const id of ids) if (repo.objects.get(id)?.events?.some((e) => e.what === UNREMOVABLE)) n++; return n; }
  const UNREMOVABLE = "uploaded for a shared folder, never added, and shared all the same: not removed";
  const neverShared = (st) => !!st && !st.shared_ever && Object.keys(st.owners ?? {}).length === 1 && !Object.keys(st.readers ?? {}).length && !Object.keys(st.editors ?? {}).length;
  // A file uploaded for a shared folder's owner that never went into the folder: removed here and
  // at every place keeping it, billed to nobody. A file in the folder goes through Trash instead.
  // grace: the file was shared all the same; places keep its bytes 30 days, serving nobody.
  async function payerDelete(o, why, { grace = false } = {}) {
    const pd = PAYDEL.sign({ t: "tip-vault-payer-delete", v: 1, object_id: o.object_id, payer: o.payer ?? o.payer_pending, at: now(), ...(grace ? { grace: true } : {}) }, signer.sk);
    o.tombstoned = true; o.tombstone = { payer_delete: pd }; o.events.push({ at: now(), what: why });
    await save(o);
    await billing.record({ at_ms: now(), tip_id: o.payer ?? o.owner, object_id: billId(o), kind: "remove", source: "payer-delete" });
    return pushPayerDelete(o, o.copies.map((c) => c.place_id));
  }
  async function pushPayerDelete(o, ids) {
    const out = [];
    for (const id of ids) out.push(await svc.call(places.get(id), "DELETE", `/v1/vault/objects/${o.object_id}`, { payer_delete: o.tombstone.payer_delete }).then(() => ({ place_id: id, ok: true }), (e) => ({ place_id: id, ok: e.status === 404, error: e.message })));
    o.tombstone_pending = out.filter((r) => !r.ok).map((r) => r.place_id); await save(o);
    return out;
  }
  const allowanceFor = (tip, place = null) => ALLOW.sign(billing.allowanceStatement(tip, place), signer.sk);
  // Allowance statements go to every place when an account's standing changes; a place that missed
  // one gets it on a later pass. A place on an organization's node hears only about the accounts
  // that store there or once did (nodeTold, kept across restarts), so taking someone off always
  // reaches it, and it never learns who stores on another organization's node. Its statements end
  // by themselves, so each is renewed once a day.
  const nodePlaces = [...places.values()].filter((p) => p.node_org != null);
  const nodeTold = repo.kv.get("node-told", {});
  const allowanceDue = new Map([...places.keys()].map((id) => [id, new Set()]));
  const queueAllowance = (tip) => { for (const p of places.values()) if (p.node_org == null || ownNode(p, tip) || nodeTold[p.id]?.[tip] != null) allowanceDue.get(p.id).add(tip); };
  function queueNodeAccounts(olderThan) {
    for (const p of nodePlaces) for (const tip of new Set([...billing.nodeAccounts(p.node_org), ...Object.keys(nodeTold[p.id] ?? {})]))
      if (now() - (nodeTold[p.id]?.[tip] ?? 0) >= olderThan) allowanceDue.get(p.id).add(tip);
  }
  async function pushAllowances() {
    queueNodeAccounts(cfg.nodeRenewMs ?? DAY_MS);
    await Promise.all([...places.values()].map(async (p) => {
      const waiting = allowanceDue.get(p.id), due = [...waiting], told = p.node_org != null ? (nodeTold[p.id] ??= {}) : null;
      for (let i = 0; i < due.length; i += 100) {
        const tips = due.slice(i, i + 100);
        tips.forEach((t) => waiting.delete(t));           // a change made while this is on its way counts again
        // Written down before it is sent: a crash in between must not lose who the node knows.
        if (told) { for (const t of tips) told[t] ??= 0; repo.kv.put("node-told", nodeTold); }
        try {
          await svc.call(p, "POST", "/v1/vault/allowance", { allowances: tips.map((t) => allowanceFor(t, p)) });
          if (told) { for (const t of tips) told[t] = now(); repo.kv.put("node-told", nodeTold); }
        } catch { tips.forEach((t) => waiting.add(t)); }
      }
    }));
  }
  async function takeStanding(stmt) {
    const r = await billing.acceptStanding(stmt);
    const tip = stmt.body.tip_id;
    if (r.changed) { queueAllowance(tip); await pushAllowances().catch(() => {}); await holdNotices([tip]).catch((e) => log("hold notices", e?.message)); }
    return { ok: true, result: r.result, seq: r.seq, allowance: billing.allowanceOf(tip) };
  }
  // Co-owners hear on hold day 1 and day 80 that a file they co-own will be deleted (only this
  // service knows co-owners). When the service was away for days, only the latest due notice goes.
  const holdSent = repo.kv.get("hold-notices", {});
  async function holdNotices(tips = billing.heldAccounts()) {
    for (const tip of tips) {
      const s = billing.standingOf(tip); if (!s || !READ_ONLY.has(s.state) || !Number.isSafeInteger(s.hold_ends)) continue;
      const start = s.hold_ends - 90 * DAY_MS, day = Math.floor((now() - start) / DAY_MS) + 1;
      const due = [80, 1].find((d) => day >= d); if (!due) continue;
      const key = `${tip}|${s.hold_ends}|${due}`; if (holdSent[key]) continue;
      const coOwners = new Map();
      for (const page of [...repo.objects.byOwner(tip), ...repo.objects.byPayer(tip)]) for (const o of page) {
        if (!o.state || (o.payer && o.payer !== tip)) continue;
        for (const t of [...Object.keys(o.state.owners ?? {}), ...Object.keys(o.state.editors ?? {})]) if (t !== tip) coOwners.set(t, [...(coOwners.get(t) ?? []), o.object_id]);
      }
      const date = new Date(s.hold_ends).toISOString().slice(0, 10);
      for (const [t, ids] of coOwners) await addNotice(t, { id: `vault-billing:${tip}:${s.hold_ends}:${due}`, kind: "co_owned_file_deletion", by: tip, about: null, at: now(), day: due, delete_on: s.hold_ends, objects: ids.slice(0, 50), count: ids.length, text: `A file you co-own will be deleted on ${date}` });
      holdSent[key] = now(); repo.kv.put("hold-notices", holdSent);
    }
  }
  function forgetHoldNotices(tip) { for (const k of Object.keys(holdSent)) if (k.startsWith(tip + "|")) delete holdSent[k]; repo.kv.put("hold-notices", holdSent); }
  // VP's deletion order after the 90-day hold. Dry run by default: nothing is deleted, the plan
  // and the receipts are returned. Live: each file of the account gets this service's
  // countersignature, every place holding it is told to delete (places check both signatures),
  // and every owner gets a signed deletion receipt.
  // Live only when both sides say so: VP's signed order carries dry_run: false, and this
  // service runs with VAULT_BILLING_DELETE_LIVE=1. A missing dry_run is a dry run.
  const dryRun = (b) => cfg.billingDeletions?.dryRun !== false || b.dry_run !== false;
  async function billingDelete(order) {
    const b = billing.checkOrder(order);
    const prior = billing.orders[b.order_id];
    if (prior && !prior.dry_run) { if (canon(prior.order.body) !== canon(b)) throw HTTPError(409, "Another order with this id was already carried out."); return prior.result; }
    const dry = dryRun(b);
    // The account's own files, except those billed to someone else, and files others made that
    // are billed to it (an editor's files in its shared folders, SPEC section 19).
    const affected = [];
    for (const page of repo.objects.byOwner(b.tip_id)) affected.push(...page.filter((o) => !(o.payer && o.payer !== b.tip_id) && !(o.payer_pending && o.payer_pending !== b.tip_id)));
    for (const page of repo.objects.byPayer(b.tip_id)) affected.push(...page);
    const order_sha256 = sha256hex(canon(b)); const perOwner = new Map(); const files = [];
    for (const o of affected) {
      const owners = new Set([o.owner, ...Object.keys(o.state?.owners ?? {})]);
      for (const t of owners) perOwner.set(t, [...(perOwner.get(t) ?? []), o.object_id]);
      if (dry) { files.push({ object_id: o.object_id, places: o.copies.filter((c) => c.state !== "lost").map((c) => c.place_id), deleted: false }); continue; }
      const sd = SDEL.sign({ t: "tip-vault-service-delete", v: 1, object_id: o.object_id, tip_id: b.tip_id, order_id: b.order_id, order_sha256, at: now() }, signer.sk);
      o.tombstoned = true; o.tombstone = { billing: { order, service_delete: sd } }; o.events.push({ at: now(), what: `deleted by billing order ${b.order_id}` });
      await save(o);
      await billing.record({ at_ms: now(), tip_id: b.tip_id, object_id: billId(o), kind: "remove", source: "billing-delete" });
      const res = await pushBillingDelete(o, o.copies.map((c) => c.place_id));
      files.push({ object_id: o.object_id, places: res.map((x) => ({ place_id: x.place_id, ok: x.ok })), deleted: true });
    }
    const receipts = [];
    for (const [t, ids] of perOwner) {
      const rcpt = DRECEIPT.sign({ t: "tip-vault-deletion-receipt", v: 1, order_id: b.order_id, owner: t, billed_tip_id: b.tip_id, reason: b.reason, objects: ids.slice(0, 1000), count: ids.length, dry_run: dry, at: now() }, signer.sk);
      receipts.push(rcpt);
      if (!dry) await addNotice(t, { id: `vault-billing-deleted:${b.order_id}:${t}`, kind: "billing_deleted", by: b.tip_id, about: null, at: now(), count: ids.length, receipt: rcpt });
    }
    const result = { ok: true, order_id: b.order_id, dry_run: dry, files, receipts };
    billing.orders[b.order_id] = { order, at: now(), dry_run: dry, result: { ...result, files: files.length > 200 ? files.slice(0, 200) : files } }; await billing.saveOrders();
    return result;
  }
  async function pushBillingDelete(o, ids) {
    const { order, service_delete } = o.tombstone.billing; const out = [];
    for (const id of ids) out.push(await svc.call(places.get(id), "DELETE", `/v1/vault/objects/${o.object_id}`, { billing_order: order, service_delete }).then(() => ({ place_id: id, ok: true }), (e) => ({ place_id: id, ok: e.status === 404, error: e.message })));
    o.tombstone_pending = out.filter((r) => !r.ok).map((r) => r.place_id); await save(o);
    return out;
  }

  // ---------- signing key rotation (SPEC section 8a)
  // The rotation is signed by the old key and the new key, applied here, recorded in the key log
  // (witnessed) and sent to every place with the old key, before the new key signs anything.
  async function rotateKey({ newSk, newPub, overlapMs = cfg.rotationOverlapMs ?? 7 * 86400e3 }) {
    const rotation = await makeRotation({ service: "audit", oldSk: signer.sk, oldPub: signer.pub, newSk, newPub, at: now(), overlapMs });
    await ring.apply(rotation, now());
    previous = { ...signer, svc, until: rotation.body.old_until, rotation };
    rotationPending.places = new Set(places.keys()); rotationPending.keylog = !!(cfg.keylogUrl || cfg.recordRotation);
    await saveKeys();
    const out = await sendRotation();
    signer = { sk: newSk, pub: newPub }; svc = mkSvc(newSk);
    log("audit key rotated; old key valid until", new Date(rotation.body.old_until).toISOString());
    return { rotation, ...out };
  }
  async function sendRotation() {
    const rotation = previous?.rotation; if (!rotation) return { places: [], keylog: null };
    const res = [];
    for (const id of [...rotationPending.places]) {
      const p = places.get(id); if (!p) { rotationPending.places.delete(id); continue; }
      try { await previous.svc.call(p, "POST", "/v1/vault/service-key", { rotation }); rotationPending.places.delete(id); res.push({ place_id: id, ok: true }); }
      catch (e) { res.push({ place_id: id, ok: false, error: e.message }); }
    }
    let keylog = null;
    if (rotationPending.keylog) {
      try {
        if (cfg.recordRotation) keylog = await cfg.recordRotation(rotation);
        else { const r = await fetch(cfg.keylogUrl + "/v1/dir/rotation", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ rotation }), signal: AbortSignal.timeout(15000) }); keylog = await r.json(); if (!r.ok) throw new Error(keylog.error ?? "key log refused the rotation"); }
        rotationPending.keylog = false;
      } catch (e) { keylog = { ok: false, error: e.message }; }
    }
    await saveKeys();
    return { places: res, keylog };
  }
  // Places that missed the rotation get it on every pass while the old key is still valid.
  async function retryRotation() { if (previous && now() <= previous.until && (rotationPending.places.size || rotationPending.keylog)) await sendRotation(); }

  // ---------- audit passes
  // The daily pass audits a rotating sample, not every copy of every file: each copy falls on one
  // day of an N-day cycle (default 30) by a hash of its file and place, plus a small random sample
  // each day (default 1%), plus every copy whose last audit failed or is older than N days. Files
  // are worked on a few at a time (bounded concurrency) and each place has a daily budget of audit
  // requests; a copy over the budget waits for the next day and is not counted as a miss. So the
  // cost follows the sample, not the bytes stored (SPEC section 14a). Each audit is still the same
  // Merkle challenge (k random 64 KiB blocks against the root this service signed).
  const DAY = 86400e3;
  const cycleDays = Math.max(1, Math.floor(cfg.auditCycleDays ?? 30));
  const sampleRate = Math.min(1, Math.max(0, cfg.auditSampleRate ?? 0.01));
  const concurrency = Math.max(1, Math.floor(cfg.auditConcurrency ?? 4));
  const requestsPerDay = cfg.placeAuditRequestsPerDay ?? 20000;
  const spent = new Map();
  function takeRequest(placeId) {
    const day = Math.floor(now() / DAY), k = placeId + "|" + day, v = spent.get(k) ?? 0;
    const cap = places.get(placeId)?.audit_requests_per_day ?? requestsPerDay;
    if (v >= cap) return false;
    spent.set(k, v + 1); if (spent.size > 4096) for (const key of spent.keys()) if (!key.endsWith("|" + day)) spent.delete(key);
    return true;
  }
  const bucketOf = (id, placeId) => createHash("sha256").update(id + "|" + placeId).digest().readUInt32BE(0) % cycleDays;
  function dueToday(o, c) {
    if (c.state !== "healthy") return "follow-up";
    const last = c.last_audit ?? c.last_ok ?? 0, t = now();
    if (t - last >= cycleDays * DAY) return "overdue";
    if (t - last >= DAY / 2 && bucketOf(o.object_id, c.place_id) === Math.floor(t / DAY) % cycleDays) return "rotation";
    if (sampleRate > 0 && randomBytes(4).reduce((a, x) => a * 256 + x, 0) / 2 ** 32 < sampleRate) return "random";
    return null;
  }
  async function inPool(items, n, fn) {
    let i = 0;
    const run = async () => { while (i < items.length) { const x = items[i++]; try { await fn(x); } catch (e) { log("audit pass error", x, e?.message ?? e); } } };
    await Promise.all(Array.from({ length: Math.min(n, items.length) }, run));
  }
  let lastPass = null;
  async function pass({ select, seedPrefix = b64(randomBytes(16)), kind }) {
    await retryRotation().catch((e) => log("rotation retry", e?.message));
    await pushAllowances().catch((e) => log("allowance push", e?.message));
    await holdNotices().catch((e) => log("hold notices", e?.message));
    const report = []; const budget = repairBudget(); repairSoon = false;
    const stats = { kind, started: now(), files: 0, audits: 0, deferred: 0, requests: {} };
    for (const ids of allPages()) await inPool(ids, concurrency, async (id) => {
      let o = await load(id); if (!o) return; stats.files++;
      if (o.tombstoned) { if (o.tombstone?.tombstone && o.tombstone_pending?.length) await pushTombstone(o, o.tombstone_pending); if (o.tombstone?.billing && o.tombstone_pending?.length) await pushBillingDelete(o, o.tombstone_pending); if (o.tombstone?.payer_delete && o.tombstone_pending?.length) await pushPayerDelete(o, o.tombstone_pending); if (o.state?.deleted || o.tombstone?.trash) await pushChanges(o); return; }
      // Past its Trash date: deleted on the date the owner's signed change carries. Every place
      // does the same on its own; here repair stops and the bytes leave the bill.
      // Both write the file's record, so each takes its lock and reads the record again inside
      // it: a restore made meanwhile is never overwritten (review 2026-12-19 round 2, finding 1).
      if (o.state?.trash && (trashDue(o.state, now()) || (o.state.trash.until - now() <= TRASH_WARN_MS && o.trash_warned !== o.state.trash.seq))) {
        const release = await lockFile(id);
        try {
          o = await load(id);
          if (o?.state?.trash && !o.tombstoned && trashDue(o.state, now())) { await expireTrash(o); return; }
          // Three days before the Trash date, every owner hears once that the file is about to go.
          if (o?.state?.trash && !o.tombstoned && o.state.trash.until - now() <= TRASH_WARN_MS && o.trash_warned !== o.state.trash.seq) {
            o.trash_warned = o.state.trash.seq; await save(o);
            for (const tip of Object.keys(o.state.owners)) await addNotice(tip, { id: `vault:${o.object_id}:${o.state.trash.seq}:trash_soon`, kind: "trash_soon", about: null, object_id: o.object_id, by: o.state.trash.by, at: now(), seq: o.state.trash.seq, until: o.state.trash.until });
          }
        } finally { release(); }
        if (!o) return;
      }
      // Files registered before the usage ledger existed are counted once ("census").
      // Uploaded for a shared folder and not put in it within a day: removed, billed to nobody.
      // Uploaded for a shared folder and not put in it within a day: put in it after all (an
      // item points at it), else removed, billed to nobody. Nobody but its creator can have had
      // it (shares are refused until it is in the folder); if the history says otherwise, it is
      // left as it is and logged, never billed to its creator.
      if (o.payer_pending && now() - (o.created_at ?? 0) > DAY_MS) {
        const release = await lockFile(id);
        try {
          o = await load(id);
          if (o?.payer_pending && !o.tombstoned) {
            if (repo.resources.objectItem(id)) await attachPayerLocked(id);
            else if (neverShared(o.state)) await payerDelete(o, "uploaded for a shared folder and never added to it");
            else {
              // Shared all the same (only an altered store allows it): logged and counted in
              // health; two days later removed with 30 days' grace at its places, billed to nobody.
              const seen = o.events.find((e) => e.what === UNREMOVABLE);
              if (!seen) { o.events.push({ at: now(), what: UNREMOVABLE }); await save(o); log("payer upload shared before it was added", id); }
              else if (now() - seen.at > 2 * DAY_MS) await payerDelete(o, "uploaded for a shared folder, never added, shared all the same: removed after 30 days' grace", { grace: true });
            }
          }
        } finally { release(); }
        return;
      }
      if (!billing.hasAdd(billId(o)) && !o.payer_pending) { try { const mt = await svc.meta(places.get(o.copies[0]?.place_id), o.object_id); await noteAdd(o, mt.receipt?.body, mt.stored_at, "census"); } catch {} }
      if (o.copies.some((c) => c.state !== "lost" && (c.seq ?? 0) < o.state.seq)) {
        const release = await lockFile(id);
        try { o = await load(id); if (o) await pushChanges(o); } finally { release(); }
        if (!o) return;
      }
      const results = [];
      for (const c of o.copies.filter((x) => x.state !== "lost")) {
        if (!select(o, c)) continue;
        if (!takeRequest(c.place_id)) { stats.deferred++; continue; }
        stats.audits++; stats.requests[c.place_id] = (stats.requests[c.place_id] ?? 0) + 1;
        const r = await auditOne(o, c, seedPrefix + "|" + id + "|" + c.place_id);
        if (r.deleted) return;
        results.push({ place_id: c.place_id, slot: c.slot, r });
      }
      if (results.length) {
        // Results are written to the file's latest record under its lock, so a change made
        // while the audit was out is kept.
        const release = await lockFile(id);
        try {
          o = await load(id); if (!o) return;
          for (const { place_id, slot, r } of results) {
            const c = o.copies.find((x) => x.place_id === place_id && x.slot === slot); if (!c) continue;
            c.last_audit = now();
            if (r.ok) { c.state = "healthy"; c.misses = 0; c.last_ok = now(); delete c.first_miss; delete c.gone; }
            else {
              // How long a copy has been failing counts from its first failed audit, not from its
              // last good one, since a sampled copy may not have been asked for weeks.
              c.misses = (c.misses ?? 0) + 1; c.last_why = r.why; c.first_miss = c.first_miss ?? now();
              const age = now() - c.first_miss;
              if (r.gone) c.gone = true; else delete c.gone;
              c.state = r.gone || c.misses >= 3 ? "lost" : (c.misses >= 2 || age > 72 * 3600e3) ? "suspect" : "late";
              o.events.push({ at: now(), what: `${c.place_id} ${c.state}: ${r.why}` });
            }
            report.push({ object_id: id, place_id: c.place_id, state: c.state, why: r.why });
          }
          await save(o);
        } finally { release(); }
      }
      // The one-place rule is checked on every pass: if the place's backup stops qualifying, the
      // file gets a second copy (security review round 3, finding 7).
      // The operations switch is read here too: copy 2 off keeps one place (where its backup
      // qualifies), copy 2 back on re-copies missing files at the repair rate limit.
      if (!o.tombstoned) { const w = wantNow(o); if (w !== o.want) { o.events.push({ at: now(), what: `copies wanted now ${w}` }); o.want = w; await save(o); } }
      const short = () => !o.tombstoned && o.copies.filter((c) => c.state !== "lost").length < o.want;
      if (short() && o.copies.some((c) => c.state === "lost")) {
        const release = await lockFile(id);
        try { o = await load(id); if (o && short()) await askLost(o); } finally { release(); }
        if (!o) return;
      }
      if (short()) await fill(o, budget);
    });
    // After the files, so today's deletions count today (SPEC section 24).
    await erasure.run().catch((e) => log("vault erasures", e?.message));
    stats.finished = now(); lastPass = stats;
    return report;
  }
  // Every live copy of every file (tests, a manual check after an incident).
  const auditAll = (opts = {}) => pass({ ...opts, kind: "full", select: () => true });
  // The scheduled daily pass: the rotating sample.
  const auditSample = (opts = {}) => pass({ ...opts, kind: "sample", select: dueToday });

  const TRASH_WARN_MS = 3 * 86400e3;
  // Every file whose Trash date passed before t (and before now), deleted now, so its removal is
  // dated in its real month before that month goes to VP.
  async function expireDueBefore(t) {
    const until = Math.min(t, now());
    for (let round = 0; round < 1000; round++) {
      const ids = repo.objects.trashDue(until, 500); if (!ids.length) return;
      let done = 0;
      for (const id of ids) {
        const release = await lockFile(id);
        try { const o = await load(id); if (o?.state?.trash && !o.tombstoned && trashDue(o.state, now())) { await expireTrash(o); done++; } } finally { release(); }
      }
      if (!done) return;
    }
  }
  async function expireTrash(o) {
    if (o.tombstoned) return;
    const tr = o.state.trash;
    o.tombstoned = true; o.tombstone = { history_seq: tr.seq, trash: true }; o.events.push({ at: now(), what: "Trash date passed, deleted" });
    await billing.record({ at_ms: tr.until, tip_id: o.owner, object_id: billId(o), kind: "remove", source: "trash" });
    await save(o);
    for (const tip of Object.keys(o.state.owners)) await addNotice(tip, { id: `vault:${o.object_id}:${tr.seq}:trash_deleted`, kind: "deleted", about: null, object_id: o.object_id, by: tr.by, at: tr.until, seq: tr.seq });
  }

  // ---------- deletion: the owner's signed tombstone goes to every place, and repair stops
  async function deleteObject({ object_id, tombstone, cert }) {
    if (eraseFrom != null && now() >= eraseFrom && !hasErase(cert)) throw HTTPError(403, "Deleting for good needs a fresh fingerprint or face check.");
    const o = await load(object_id); if (!o) throw HTTPError(404, "Unknown file.");
    return applyTombstone(o, tombstone, cert);
  }

  // ---------- file history: owners send changes here; this service puts them in order,
  // countersigns each one and sends it to every copy (lib/state.js has the rules).
  async function change({ object_id, change: ch, header, cert, devicePub, tipId, forErase = null }) {
    const release = await lockFile(object_id);
    try {
      const o = await load(object_id); if (!o) throw HTTPError(404, "Unknown file.");
      if (!o.state) throw HTTPError(404, "Unknown file.");
      const b = ch?.body;
      if (!b || b.by !== tipId || !CHANGE.verify(ch, devicePub)) throw HTTPError(403, "A change must be signed by the owner who sends it.");
      // Owners and editors manage a file; a person it was shared with may only take themselves off.
      const leaving = isSelfLeave(o.state, b);
      // A file's payer moves it to Trash or restores it without being an owner (SPEC section 19).
      if (!leaving && !isPayerAct(o.state, b) && !(await canManage(o, tipId))) throw HTTPError(404, "Unknown file.");
      // The payer a file's history names is the one it is billed to.
      if (b.ops?.some((x) => x?.op === "payer" && x.to !== (o.payer ?? o.payer_pending))) throw HTTPError(403, "That is not who this file is billed to.");
      // A file uploaded for a shared folder goes to nobody before it is in the folder.
      if (o.payer_pending && b.ops?.some((x) => ["share", "add-owner", "team-lock"].includes(x?.op))) throw HTTPError(403, "Put this file into its shared folder first.");

      if (leaving && !(await placesAccept(o, "self-leave"))) throw HTTPError(503, "Removing a shared file is not available on every storage place yet. Nothing changed. Try again later.");
      // Trash needs every copy to understand it: an older place would turn an approval into
      // a deletion for good, or stall on a restore (review 2026-12-19, finding 3).
      const trashOp = b.ops?.some((x) => ["trash", "restore", "restore-request", "restore-cancel"].includes(x?.op) || (x?.op === "delete-request" && x.trash) || (x?.op === "delete-approve" && o.state?.deletion?.trash));
      if (trashOp && !(await placesAccept(o, "trash"))) throw HTTPError(503, "Trash is not available on every storage place that keeps this file yet. Nothing changed. Try again later.");
      // Trash while a co-owner's request waits is a newer rule: an older place would refuse it.
      if (o.state.deletion && b.ops?.some((x) => x?.op === "trash") && !(await placesAccept(o, "trash-over-request"))) throw HTTPError(503, "A deletion is already waiting for this file, and not every storage place can move it to Trash yet. Cancel that request first.");
      // While the vault this file is billed to is being deleted, nobody else brings the file back.
      if (b.ops?.some((x) => ["restore", "restore-request"].includes(x?.op)) && ![b.by, b.as].includes(o.payer ?? o.payer_pending ?? o.owner) && erasure.waiting(o.payer ?? o.payer_pending ?? o.owner)) throw HTTPError(403, "The vault that pays for this file is being deleted, so it cannot be restored.");
      // The creator always stays an owner (it is billed for the file, and it is the owner every
      // other owner can leave to): letting go of a file is a deletion. Otherwise a stranger could
      // make someone an owner, step out, and leave them as the last owner of a file they never
      // wanted (review 2026-12-17, findings 1 and 9).
      if (b.ops.some((x) => x?.op === "remove-owner" && x.to === o.state.creator)) throw HTTPError(403, "The creator stays an owner of a file. To let go of it, the creator deletes it.");
      consentFor(o, b);
      if (!Number.isSafeInteger(b.at) || Math.abs(now() - b.at) > MAX_SKEW_MS) throw HTTPError(400, "A change must be dated now.");
      if (b.seq !== o.state.seq + 1 || b.prev !== o.state.head) throw HTTPError(409, "This file changed meanwhile. Reload and try again.");
      const before = o.state;
      // Limits that keep one owner from freezing a file: a daily count per signer and a size cap
      // on the history. Changes that only remove people are exempt, up to a reserve.
      // Trash and restore may use a full history's reserve, but they count toward the daily limit,
      // so nobody can churn them to fill a history or flood the owners' Inbox.
      const removal = isRemovalOnly(o.state, b) && !b.ops.some((x) => ["trash", "restore", "restore-request"].includes(x?.op));
      const day = now() - 86400e3; o.recent = o.recent ?? {}; const mine = (o.recent[b.by] ?? []).filter((t) => t > day);
      if (!removal && mine.length >= MAX_CHANGES_PER_DAY) throw HTTPError(429, "Too many changes to this file today. Try again tomorrow.");
      // A held account is read-only (SPEC section 16): no new shares, owners, team locks or CTID
      // links, by that account or on a file it is billed for. Removals and deletion still work.
      // The account billed for the file is the one whose hold counts (its payer, else its creator);
      // the editor who made a file billed to someone else is not held by their own bill here.
      const billedTo = o.payer ?? o.payer_pending ?? o.owner;
      if (b.ops.some((x) => GROWING_OPS.includes(x?.op)) && (billedTo !== o.owner ? [b.as, billedTo] : [b.by, b.as, billedTo]).some((t) => t && billing.isHeld(t))) throw HTTPError(403, "This vault is read-only while its storage bill is unpaid. You can still remove people, unshare and delete.");
      // A share from a shared folder's owner or editor to one of its people, or an editor making
      // the folder's owner an owner of what they added, is part of that folder, so it is not
      // counted against the daily share limits (SPEC section 19).
      const targets = b.ops.filter((x) => ["share", "add-owner"].includes(x?.op) && typeof x.to === "string" && !(viaFolder(o.object_id, x.to, b.as ?? b.by) && (x.op === "share" || folderOwnerOf(o.object_id) === x.to))).map((x) => x.to);
      if (targets.length) shareRoom(b.by, targets);
      let r; try { r = await applyChange(o.state, { change: ch, header }, o.header, { isEditor, erase: hasErase(cert), eraseFrom }); } catch (e) { if (e instanceof StateError) throw HTTPError(403, "Change refused: " + e.message + "."); throw e; }
      const entry = { change: ch, cert, seq: await sequence(ch, signer.sk, now()), ...(header ? { header } : {}) };
      // Trash for a request to delete the whole vault counts only while that request waits, so a
      // second tab or device stops at once when the vault is kept. Nothing below this line waits
      // before the file is saved, except the usage record of a file deleted for good.
      if (forErase != null && erasure.waitingId(tipId) !== forErase) throw HTTPError(409, "This vault is no longer set to be deleted.");
      if (b.ops.some((x) => ["trash", "restore"].includes(x?.op)) || r.state.trash == null) delete o.erase_for;
      if (forErase != null && r.state.trash) o.erase_for = forErase;
      // History size is counted exactly as places count it (lib/state.js logBytes), so a place
      // never stalls on a change this service accepted (review B, CR-B-6).
      const bytes = (o.log_bytes ?? logBytes(o.log)) + entryBytes(entry);
      if (!historyRoom(o.state, b, bytes)) throw HTTPError(413, "This file's history is full. Only changes that remove someone can still be made.");
      o.log.push(entry); o.state = r.state; o.header = r.header; o.log_bytes = bytes;
      o.recent[b.by] = [...mine, now()].slice(-MAX_CHANGES_PER_DAY); for (const k of Object.keys(o.recent)) if (!o.recent[k].some((t) => t > day)) delete o.recent[k];
      if (o.state.deleted && !o.tombstoned) { o.tombstoned = true; o.tombstone = { history_seq: b.seq }; o.events.push({ at: now(), what: "deleted by its owners" }); await billing.record({ at_ms: entry.seq.body.at, tip_id: o.owner, object_id: billId(o), kind: "remove", source: "history-delete" }); }
      o.events.push({ at: now(), what: `change ${b.seq} by ${b.by}: ${b.ops.map((x) => x.op).join(", ")}` }); if (o.events.length > 500) o.events = o.events.slice(-500);
      await save(o);
      await noteShares(b.by, targets);
      // Took themselves off a share or an ownership: that file is not sent to them again.
      // Leaving a file of a shared folder one belongs to is not a refusal of that file.
      if ((leaving && !viaFolder(o.object_id, b.by)) || (b.as == null && b.ops.length <= 2 && b.ops.some((x) => x?.op === "remove-owner" && x.to === b.by))) await noteLeft(b.by, o.object_id);
      await noticesFor(o, before, entry);
      await pushChanges(o);
      return { seq: o.state.seq, head: o.state.head, entry };
    } finally { release(); }
  }
  // Every copy gets the changes it is missing, in order. A copy that could not be reached is
  // tried again on the next audit pass.
  async function pushChanges(o) {
    for (const c of o.copies.filter((x) => x.state !== "lost" && (x.seq ?? 0) < o.state.seq)) {
      try {
        for (const p of pages(o.log.slice(c.seq ?? 0))) { const r = await svc.call(places.get(c.place_id), "POST", `/v1/vault/objects/${o.object_id}/changes`, { entries: p }); c.seq = r.seq; }
        if (c.lagging) { o.events.push({ at: now(), what: `${c.place_id} caught up with the history` }); delete c.lagging; }
      } catch (e) {
        if (e.status === 404) c.seq = c.seq ?? 0;
        // A place that refuses or misses changes is flagged, so owners and operators see it lag.
        else { if (!c.lagging) o.events.push({ at: now(), what: `${c.place_id} is behind the history: ${e.message}` }); c.lagging = { since: c.lagging?.since ?? now(), seq: c.seq ?? 0, error: String(e.message).slice(0, 200) }; }
      }
    }
    // A copy behind the history is tried again within minutes, not only on the next audit pass,
    // so a restore reaches every place well before its Trash date (review 2026-12-19, finding 2).
    if (o.copies.some((c) => c.lagging && c.state !== "lost")) laggingIds.add(o.object_id); else laggingIds.delete(o.object_id);
    await save(o);
  }
  async function reconcile(id) {
    const o = await load(id); if (!o) return;
    for (const c of o.copies.filter((x) => x.state !== "lost")) { try { c.seq = (await svc.meta(places.get(c.place_id), id)).seq ?? c.seq; } catch {} }
    await pushChanges(o);
    if (o.tombstoned) return;
    // Own locks: a person's lock held by one copy is passed to copies that lack it.
    const metas = [];
    for (const c of o.copies.filter((x) => x.state !== "lost")) { try { metas.push({ c, m: await svc.meta(places.get(c.place_id), id) }); } catch {} }
    const locks = new Map();
    for (const { m } of metas) for (const [tip, sl] of Object.entries(m.self_locks ?? {})) if (canOpen(o.state, tip) && !locks.has(tip)) { try { const at = sl.lock.body.at; const v = await verifyDeviceCert(sl.cert, await keyAt(tip, at), at); if (v.ok && v.tipId === tip && SELF.verify(sl.lock, v.devicePub) && sl.lock.body.object_id === id && sl.lock.body.to_tip_id === tip) locks.set(tip, sl); } catch {} }
    for (const { c, m } of metas) for (const [tip, sl] of locks) if (!m.self_locks?.[tip]) await svc.call(places.get(c.place_id), "POST", `/v1/vault/objects/${id}/self-lock`, { lock: sl.lock, cert: sl.cert }).catch(() => {});
  }

  // ---------- after a restore from a backup (SPEC section 25). The places kept what changed since:
  // each file's history, signed by the people and by this service. The longest one that continues
  // the history restored here, and checks out, is taken over, so a file moved to Trash, unshared or
  // deleted after the backup is so here too. True when every place that keeps the file answered.
  async function catchUp(id, down) {
    const release = await lockFile(id);
    try {
      const o = await load(id); if (!o?.state || o.tombstoned || o.erased_at) return true;
      let best = o.log, all = true;
      for (const c of o.copies.filter((x) => x.state !== "lost")) {
        if (down.has(c.place_id)) { all = false; continue; }
        try { const h = (await svc.call(places.get(c.place_id), "GET", `/v1/vault/objects/${id}/history`)).log ?? []; c.seq = Math.max(c.seq ?? 0, h.length); if (h.length > best.length) best = h; }
        catch (e) { if (!e.status) down.add(c.place_id); if (e.status !== 404 && e.status !== 410) all = false; }
      }
      if (best === o.log) return all;
      if (canon(best.slice(0, o.log.length)) !== canon(o.log)) { log("after a restore, a place has another history", id); return all; }
      const r = await replay({ objectId: id, creator: o.owner, firstHeader: o.first_header, log: best, verifyEntry, notBefore: o.stored_at, isEditor, eraseFrom }).catch((e) => { log("after a restore, a history does not check out", id, e.message); return null; });
      if (!r) return all;
      o.events.push({ at: now(), what: `caught up with the places after a restore, from change ${o.state.seq} to ${r.state.seq}` });
      o.log = best; o.state = r.state; o.header = r.header; o.log_bytes = logBytes(best);
      if (o.state.deleted) { o.tombstoned = true; o.tombstone = { history_seq: o.state.seq }; await billing.record({ at_ms: best.at(-1).seq.body.at, tip_id: o.owner, object_id: billId(o), kind: "remove", source: "history-delete" }); }
      await save(o); await pushChanges(o); return all;
    } finally { release(); }
  }
  // Runs before this service answers anyone, and again while a place that was away has not answered.
  async function catchUpAll() {
    if (!repo.kv.get("restored", null)) return;
    let open = 0, n = 0; const down = new Set(); // a place that does not answer is asked once a pass
    for (const ids of repo.objects.pages(1000)) await inPool(ids, 8, async (id) => { n++; if (!(await catchUp(id, down).catch((e) => { log("after a restore", id, e?.message); return false; }))) open++; });
    log("after a restore:", n, "files compared with their places,", open, "to try again"); if (!open) repo.kv.put("restored", null);
  }

  // ---------- folders and logical files (SPEC section 18). Each item belongs to the folders of one
  // person (its creator, or a shared folder's owner for what an editor added, SPEC section 19).
  // Each change is signed by a device of the person who sends it, checked here against the folder
  // graph, the shared folder's members and roles, and the stored files, put in order and kept.
  const invitesToday = (tip) => repo.docs.get("invites-received", tip, []).filter((t) => t > now() - 86400e3);
  // The shared folder an item sits in (itself, for a shared folder), or null.
  const rootIdOf = (r) => (r.kind === "folder" && r.scope ? r.id : repo.resources.scopeOf(r.kind, r.id));
  // An item as a list shows it, with the shared folder it sits in (scope_root), if any.
  // A file shows who pays for its current version (payer), so a page can say whose storage it uses.
  const itemView = (r, tip) => { const v = { ...resourceSummary(r, tip), scope_root: rootIdOf(r) ?? null }; if (r.kind === "file" && r.current) { const o = repo.objects.get(r.current); v.payer = o && !o.erased_at ? (o.payer ?? o.payer_pending ?? o.owner) : null; } return v; };
  // An editor of a shared folder: an accepted member with the editor role, while editors are on.
  function folderEditor(tip, root) {
    if (!allow.editors || !tip || !root) return false;
    const m = repo.resources.member(tip, root); return !!m && m.role === "editor" && m.status === "accepted";
  }
  // Who may read a folder or file: the owner of the folders it sits in (its creator, unless an
  // editor added it), and a person invited to or belonging to the shared folder it sits in. An
  // editor who added an item reads it only while they belong to that folder. An invited person
  // sees what the folder holds, to decide; no file opens for them before they accept (file
  // shares wait for their OK, section 6).
  function canRead(r, tip) {
    if (ownerOf(r) === tip) return true;
    const root = repo.resources.scopeOf(r.kind, r.id);
    return !!root && !!repo.resources.member(tip, root);
  }
  const NEW_SEALS = new Set(["create", "scope-wrap", "rename", "version-add"]);
  const MEMBER_SEQ_OPS = new Set(["share-open", "share-close", "member-invite", "member-accept", "member-remove", "member-leave", "member-role", "scope-rotate"]);
  const itemsMax = cfg.resItemsMax ?? RES_ITEMS_MAX, editorItemsMax = cfg.editorItemsMax ?? 20000;
  async function resourceChangeReq({ kind, id, change: ch, cert, devicePub, tipId }) {
    if (!RES_KINDS.has(kind) || !RES_ID_RE.test(id ?? "")) throw HTTPError(400, "Bad item.");
    const b = ch?.body;
    if (!b || b.by !== tipId || !RCHANGE.verify(ch, devicePub)) throw HTTPError(403, "A change must be signed by the person who sends it.");
    if (!Number.isSafeInteger(b.at) || Math.abs(now() - b.at) > MAX_SKEW_MS) throw HTTPError(400, "A change must be dated now.");
    if (!Array.isArray(b.ops)) throw HTTPError(400, "Bad change.");
    // Whose folders the change acts in: the item's owner, or for a new item the owner of the
    // folder it goes into. That person's changes go one at a time (the folder graph checks below
    // read other items, and two moves at once could otherwise each pass and together make a
    // loop), and so do the signer's, for their daily count. Locks are taken in one order.
    const pre = repo.resources.get(kind, id);
    const createOp = b.ops.find((x) => x?.op === "create");
    const parent0 = !pre && typeof createOp?.parent === "string" && RES_ID_RE.test(createOp.parent) ? repo.resources.get("folder", createOp.parent) : null;
    const spaceOwner = pre ? ownerOf(pre) : parent0 ? ownerOf(parent0) : tipId;
    const releases = [];
    for (const t of [...new Set([tipId, spaceOwner])].sort()) releases.push(await lockFile(`space:${t}`));
    releases.push(await lockFile(`res:${kind}:${id}`));
    // The stored files this change makes versions of, locked from the checks through billing
    // (file locks are never held while a folder lock is taken, so the order is safe).
    for (const oid of [...new Set(b.ops.filter((x) => x?.op === "create" || x?.op === "version-add").map((x) => x.object_id).filter((x) => typeof x === "string"))].sort()) releases.push(await lockFile(oid));
    try {
      let cur = repo.resources.get(kind, id);
      const fresh = !cur;
      if (!cur) { if (b.seq !== 1) throw HTTPError(404, "Unknown item."); cur = await initialResource(kind, id, tipId); }
      else if (ownerOf(cur) !== spaceOwner) throw HTTPError(409, "This item changed meanwhile. Reload and try again.");
      // The shared folder the item sits in now (for a new item, the one its folder sits in).
      const root = fresh ? (parent0 ? rootIdOf(parent0) : null) : rootIdOf(cur);
      const rootState = root ? (root === id && kind === "folder" ? cur : repo.resources.get("folder", root)) : null;
      const owns = spaceOwner === tipId;
      // An editor adds, renames, moves and adds versions inside the shared folder, never to the
      // shared folder itself. A person invited to a shared folder may accept or leave it.
      const editor = !owns && !!rootState?.scope && !(kind === "folder" && id === root) && folderEditor(tipId, root);
      const asMember = !owns && !fresh && b.ops.length === 1 && MEMBER_OPS.has(b.ops[0]?.op) && !!cur.scope?.members?.[tipId];
      // An editor may make the new key a shared folder is waiting for, so it is not stuck while
      // its owner is away (the owner's copy goes in an envelope to their sharing key).
      const rotator = !owns && !fresh && kind === "folder" && id === root && !!cur.scope?.rotation_pending && b.ops.length === 1 && b.ops[0]?.op === "scope-rotate" && folderEditor(tipId, root);
      if (!owns && !editor && !asMember && !rotator) throw fresh && parent0 ? HTTPError(400, "That folder does not exist.") : HTTPError(404, "Unknown item.");
      if (b.seq !== cur.seq + 1 || b.prev !== cur.head) throw HTTPError(409, "This item changed meanwhile. Reload and try again.");
      if (editor && fresh) {
        if (b.ops.some((x) => x?.op !== "create" && x?.op !== "scope-wrap") || !b.ops.some((x) => x?.op === "scope-wrap")) throw HTTPError(400, "An item an editor adds carries its wrap under the folder's key.");
      }
      // What an editor adds to a shared folder is billed to its owner (SPEC section 19): the
      // owner's hold and storage apply, not the editor's.
      if (b.ops.some((x) => ["create", "version-add"].includes(x?.op))) {
        if (editor) { if (!roomFor(ownerOf(rootState))) throw HTTPError(403, NO_ROOM); }
        else if (billing.isHeld(tipId)) throw HTTPError(403, "This vault is read-only while its storage bill is unpaid. You can still open, move and restore.");
      }
      // Limits per person: how many folders and files, and how much change history a day.
      // An editor adds at most editorItemsMax items to one shared folder, and nothing once the
      // owner's vault is within 10% of its most items, so editors never fill the owner's vault.
      // A new version counts as an item added, as a new file does.
      const editorAdds = editor && (fresh || b.ops.some((x) => x?.op === "version-add"));
      if (editorAdds) {
        if (repo.docs.get("editor-items", `${root}|${tipId}`, 0) >= editorItemsMax) throw HTTPError(403, `You have added ${editorItemsMax.toLocaleString("en-US")} items to this shared folder, as many as an editor can. Ask its owner.`);
        if (repo.resources.space(spaceOwner).items >= Math.floor(itemsMax * 0.9)) throw HTTPError(403, "The folder's owner has nearly as many folders and files as a vault can hold, so editors cannot add more. Ask the owner to make room.");
      }
      if (b.seq === 1 && repo.resources.space(spaceOwner).items >= itemsMax) throw HTTPError(403, spaceOwner === tipId ? "This vault holds as many folders and files as it can. Contact The AI Lab." : "The folder's owner holds as many folders and files as a vault can.");
      const size = JSON.stringify(ch).length + JSON.stringify(cert ?? null).length;
      const today = Math.floor(now() / 86400e3);
      const d0 = repo.docs.get("res-day", tipId, null); const day = d0?.day === today ? { ...d0 } : { day: today, n: 0, bytes: 0 };
      if (day.n + 1 > RES_DAY_CHANGES || day.bytes + size > RES_DAY_BYTES) throw HTTPError(429, "Too many folder changes today. Try again tomorrow.");
      day.n += 1; day.bytes += size;
      // The folder graph: a parent is a folder of the same person, and a folder never ends up
      // inside itself or deeper than MAX_DEPTH, counting the folders it already holds.
      const heightOf = (fid) => { let h = 0, level = [fid], seen = 0; while (level.length) { h++; const next = []; for (const x of level) next.push(...repo.resources.folderIds(spaceOwner, x)); seen += next.length; if (seen > RES_ITEMS_MAX) break; level = next; } return h; };
      // Shared folders (SPEC section 19): one shared folder never sits inside another, so a
      // folder is shared only outside any shared folder and with none inside it, and a folder
      // holding a shared folder never moves into one.
      const holdsShared = (fid) => { const level = [fid]; let n = 0; while (level.length) { const x = level.shift(); if (repo.resources.get("folder", x)?.scope) return true; for (const k of repo.resources.folderIds(spaceOwner, x)) { if (++n > RES_ITEMS_MAX) return true; level.push(k); } } return false; };
      // The shared folder a folder id is (or sits in).
      const rootOfFolder = (fid) => { const f = repo.resources.get("folder", fid); return f ? rootIdOf(f) : null; };
      for (const op of b.ops) {
        if (op?.op === "share-open") {
          if (!allow.share) throw HTTPError(403, "Sharing is switched off right now.");
          if (cur.parent && repo.resources.scopeOf("folder", cur.parent)) throw HTTPError(400, "This folder is inside a shared folder. Share that folder instead.");
          if (holdsShared(id)) throw HTTPError(400, "A folder inside this one is shared already. Stop sharing it first.");
        }
        if (op?.op === "move" && op.parent != null && kind === "folder" && repo.resources.scopeOf("folder", op.parent) && holdsShared(id)) throw HTTPError(400, "A shared folder cannot go inside another shared folder.");
        // An editor moves items only from one place in the shared folder to another.
        if (op?.op === "move" && editor && (op.parent == null || !RES_ID_RE.test(op.parent) || rootOfFolder(op.parent) !== root)) throw HTTPError(403, "An editor moves items only inside the shared folder.");
        if ((op?.op === "member-invite" || op?.op === "member-role") && op.role === "editor" && !allow.editors) throw HTTPError(403, "Editors are switched off right now. Invite as a viewer.");
        if (op?.op === "member-invite") {
          if (!allow.share) throw HTTPError(403, "Sharing is switched off right now.");
          try { await cfg.identity(op.to); } catch { throw HTTPError(400, "That TIP-ID was not found."); }
          const p = prefOf(op.to);
          if (p && (p.nobody || p.blocked?.includes(tipId))) throw HTTPError(403, "This person does not take files from you.");
          if (invitesToday(op.to).length >= MAX_INVITES_RECEIVED) throw HTTPError(429, "This person has been invited to too many folders today. Try again tomorrow.");
        }
      }
      // After someone left, nothing new is sealed for the folder until its owner's device has
      // given it a new key (SPEC section 19). Enforced while editors are on; the same change may
      // carry the new key.
      if (allow.editors && !b.ops.some((x) => x?.op === "scope-rotate")) {
        const pending = (r) => !!(r && repo.resources.get("folder", r)?.scope?.rotation_pending);
        const sealsHere = b.ops.some((x) => NEW_SEALS.has(x?.op)) && pending(root);
        const movesIn = b.ops.some((x) => x?.op === "move" && x.parent != null && RES_ID_RE.test(x.parent) && rootOfFolder(x.parent) !== root && pending(rootOfFolder(x.parent)));
        if (sealsHere || movesIn) throw HTTPError(423, "This shared folder needs a new key after someone left. Its owner's device makes one when they next open the vault.");
      }
      for (const op of b.ops) {
        if (!["create", "move"].includes(op?.op) || op.parent == null) continue;
        const parent = repo.resources.get("folder", op.parent);
        if (!parent || ownerOf(parent) !== spaceOwner) throw HTTPError(400, "That folder does not exist.");
        let at = parent, depth = 0;
        while (at) { if (kind === "folder" && at.id === id) throw HTTPError(400, "A folder cannot go inside itself."); if (++depth > MAX_DEPTH) break; at = at.parent ? repo.resources.get("folder", at.parent) : null; }
        const own = kind === "folder" ? (op.op === "move" ? heightOf(id) : 1) : 0;
        if (depth + own > MAX_DEPTH) throw HTTPError(400, "Folders go at most 64 deep.");
      }
      // A rename keeps its item key only while the item's folder wrap is for this shared folder's
      // newest key; otherwise someone who left may hold that key, so the name needs a new one,
      // which only its creator or the folder's owner gives (SPEC section 19).
      if (rootState?.scope && cur.skey && (cur.skey.root !== root || cur.skey.epoch < rootState.scope.epoch) && b.ops.some((x) => x?.op === "rename" && x.skey === undefined)) throw HTTPError(409, "This item's name needs a new key first: its creator or the folder's owner renames it.");
      // A new version is one of the signer's own stored files, not in Trash, not being deleted,
      // and not already a version of another file. A version this file already has may be made
      // current again whoever stored it (an editor's version, or the owner's), while it is kept.
      const objectOk = async (oid) => {
        const o = await load(oid);
        if (!o || o.tombstoned || o.state?.trash || o.state?.deletion || o.state?.deleted) return false;
        const used = repo.resources.objectItem(oid);
        if (used) return used.kind === kind && used.id === id;
        // A file uploaded for a shared folder's owner goes only into that owner's shared folder, by an editor.
        if (o.payer_pending && (!editor || ownerOf(rootState) !== o.payer_pending || (o.payer_root && o.payer_root !== root))) throw HTTPError(403, "This file was uploaded for a shared folder and can only be added there.");
        // Its history names the folder's owner as payer first, so the owner can move it to Trash.
        if (o.payer_pending && o.state?.payer !== o.payer_pending) throw HTTPError(409, "The file must name the folder's owner as its payer first.");
        return o.owner === tipId;
      };
      let next; try { next = await applyResource(cur, ch, { objectOk, rights: editor ? "editor" : rotator ? "rotator" : null, space: fresh && spaceOwner !== tipId ? spaceOwner : null }); } catch (e) { if (e instanceof ResourceError) throw HTTPError(403, "Change refused: " + e.message + "."); throw e; }
      // A key wrapped under the shared folder's key names the folder the item sits in after this
      // change and its newest key: an item is never sealed for an older key once a newer one exists.
      const skeys = b.ops.filter((x) => x?.op === "scope-wrap" || (x?.op === "rename" && x.skey !== undefined)).map((x) => x.skey);
      if (skeys.length) {
        const rootAfter = next.kind === "folder" && next.scope ? next.id : next.parent ? rootOfFolder(next.parent) : null;
        const rs = rootAfter === next.id ? next : rootAfter ? repo.resources.get("folder", rootAfter) : null;
        if (!rs?.scope) throw HTTPError(400, "This item is not in a shared folder.");
        if (skeys.some((k) => k?.root !== rs.id || k?.epoch !== rs.scope.epoch)) throw HTTPError(409, "This shared folder has a newer key. Reload and try again.");
      }
      const objects = b.ops.filter((x) => x?.op === "create" || x?.op === "version-add").map((x) => x.object_id).filter((x) => x && !repo.resources.objectItem(x));
      const seq = RSEQ.sign({ t: "tip-vault-resource-seq", v: 1, kind, id, seq: b.seq, change_hash: await resChangeHash(ch), at: now() }, signer.sk);
      const space_seq = repo.resources.commit(next, { change: ch, cert, seq }, { objects, day, dayTip: tipId });
      for (const oid of objects) { const ob = await load(oid); if (ob?.payer_pending) await attachPayerLocked(oid); }
      // Someone who stops being an editor of the folder loses their open payer tickets for it.
      if (kind === "folder") for (const op of b.ops) {
        const gone = op?.op === "member-remove" ? [op.to] : op?.op === "member-leave" ? [tipId] : op?.op === "member-role" && op.role !== "editor" ? [op.to] : op?.op === "scope-rotate" ? (op.drop ?? []) : op?.op === "share-close" ? Object.keys(cur.scope?.members ?? {}) : [];
        if (gone.length) { const rel = await lockFile("ticket:" + ownerOf(next)); try { for (const t of gone) repo.tickets.revoke(t, id); } finally { rel(); } }
      }
      if (editorAdds) repo.docs.put("editor-items", `${root}|${tipId}`, repo.docs.get("editor-items", `${root}|${tipId}`, 0) + 1);
      // Who belongs to a shared folder changed: a device's next settle looks at every file again.
      if (kind === "folder" && b.ops.some((x) => MEMBER_SEQ_OPS.has(x?.op))) repo.docs.put("scope-mseq", id, space_seq);
      // Notices: an invitation reaches the person invited; a member who leaves is heard by the
      // creator; a member whose role changes is told. A new key needs no notice.
      for (const op of b.ops) {
        if (op?.op === "member-invite") repo.docs.put("invites-received", op.to, [...invitesToday(op.to), now()]);
        if (op?.op === "member-invite") await addNotice(op.to, { id: `vault-folder:${id}:${tipId}`, kind: "folder_shared", folder_id: id, by: tipId, about: op.to, role: op.role, at: b.at });
        if (op?.op === "member-role") await addNotice(op.to, { id: `vault-folder:${id}:${tipId}:role`, kind: "folder_role", folder_id: id, by: tipId, about: op.to, role: op.role, at: b.at });
        if (op?.op === "member-leave") await addNotice(ownerOf(next), { id: `vault-folder:${id}:${tipId}:left:${b.seq}`, kind: "folder_left", folder_id: id, by: tipId, about: tipId, at: b.at });
        if (op?.op === "member-leave" || op?.op === "member-remove") await dropNotices(op.to ?? tipId, (n) => (n.kind === "folder_shared" || n.kind === "folder_role") && n.folder_id === id);
        // People dropped from a new key because their sharing key could not be found: the owner
        // hears who, and they lose the invitation.
        if (op?.op === "scope-rotate" && op.drop?.length) {
          await addNotice(ownerOf(next), { id: `vault-folder:${id}:dropped:${b.seq}`, kind: "folder_dropped", folder_id: id, by: tipId, about: null, people: op.drop, at: b.at });
          for (const t of op.drop) await dropNotices(t, (n) => (n.kind === "folder_shared" || n.kind === "folder_role") && n.folder_id === id);
        }
      }
      return { ...itemView(next, tipId), space_seq };
    } finally { for (const r of releases.reverse()) r(); }
  }
  // What this person's device owes a shared folder (SPEC section 19), one page of its items at a
  // time: for every kept version of a file in it that this person is an owner of, the folder's
  // people (and its owner) who cannot open it yet, and the people who left who still can. The
  // device makes those file changes itself; only owners of a file can. The page also carries the
  // items themselves, so a device checks their folder wraps in the same request.
  // since: the device's watermark (the `upto` of its last complete settle). Only items changed
  // after it are looked at, unless the folder's people changed after it (then every item).
  // objectId: only that file (a version just added). closing: the owner, before stopping sharing,
  // takes the file back from every member and everyone who left.
  async function scopeOwed(root, tip, { after = 0, objectId = null, since = null, closing = false } = {}) {
    const r = repo.resources.get("folder", root);
    if (!r?.scope) throw HTTPError(404, "Unknown folder.");
    const owner = ownerOf(r), mine = tip === owner || repo.resources.member(tip, root)?.status === "accepted";
    if (!mine || (closing && tip !== owner)) throw HTTPError(404, "Unknown folder.");
    // Read before the items, so anything changed meanwhile is after it.
    const upto = repo.resources.space(owner).seq;
    const from = closing || since == null || since < repo.docs.get("scope-mseq", root, 0) ? 0 : since;
    const want = closing ? [] : [owner, ...Object.keys(r.scope.members)].filter((t) => t !== tip);
    const gone = (closing ? [...Object.keys(r.scope.members), ...Object.keys(r.scope.gone ?? {})] : Object.keys(r.scope.gone ?? {}).filter((t) => !r.scope.members[t])).filter((t) => t !== owner && t !== tip);
    const owedFor = async (it, oid) => {
      const o = await load(oid);
      if (!o || o.tombstoned || o.state?.deleted || !isOwner(o.state, tip)) return null;
      const st = o.state;
      const has = (t) => isOwner(st, t) || isReader(st, t) || Object.hasOwn(st.editors ?? {}, t);
      // Someone who took this one file out of their vault themselves is not sent it again.
      const selfLeft = (t) => { for (let i = o.log.length - 1; i >= 0; i--) { const cb = o.log[i].change?.body; if (cb?.ops?.some((x) => ["share", "unshare", "add-owner", "remove-owner"].includes(x?.op) && x.to === t)) return cb.by === t && cb.ops.some((x) => x.op === "unshare"); } return false; };
      const takes = (t) => { const p = prefOf(t); if (!p) return true; if (p.blocked?.includes(tip) || p.left?.includes(o.object_id)) return false; return !p.nobody || t === owner; };
      const grant = st.trash ? [] : want.filter((t) => !has(t) && !selfLeft(t) && takes(t)).map((t) => ({ to: t, as: t === owner && allow.owners ? "owner" : "reader" }));
      const take = [...new Set(gone)].filter((t) => isReader(st, t));
      return grant.length || take.length ? { object_id: o.object_id, item_id: it.id, grant, take } : null;
    };
    if (objectId != null) {
      const ref = typeof objectId === "string" ? repo.resources.objectItem(objectId) : null;
      const it = ref ? repo.resources.get(ref.kind, ref.id) : null;
      if (!it || repo.resources.scopeOf(it.kind, it.id) !== root) throw HTTPError(404, "That file is not in this shared folder.");
      const x = await owedFor(it, objectId);
      return { owed: x ? [x] : [], items: [], next: after, done: true, upto, from };
    }
    const rows = repo.resources.scopeItems(root, Math.max(after, from), 200);
    const owed = [];
    for (const { state: it } of rows) {
      if (it.kind !== "file") continue;
      for (const v of it.versions ?? []) { const x = await owedFor(it, v.object_id); if (x) owed.push(x); }
    }
    return { owed, items: closing ? [] : rows.map((x) => ({ space_seq: x.space_seq, item: itemView(x.state, tip) })), next: rows.length ? rows[rows.length - 1].space_seq : Math.max(after, from), done: rows.length < 200, upto, from };
  }

  // ---------- notices for the VP Inbox: owners hear when an owner is added or removed and when
  // a deletion is asked for, approved or cancelled; a person hears when a file is shared with them.
  // Notices, one row per person (keyed by the SHA-256 of the TIP-ID, as the earlier files were).
  const getNotices = (tip) => repo.docs.get("notices-h", noticeHash(tip), []);
  const putNotices = (tip, list) => repo.docs.put("notices-h", noticeHash(tip), list);
  // One notice per (file, sender, kind of share) is kept and moved to the top when repeated; a
  // sender keeps at most 20 notices with one person; files are written only for TIP-IDs that exist
  // (security review round 3, finding 6).
  async function addNotice(tip, n, mail = null) {
    try { await cfg.identity(tip); } catch { return; }
    let list = getNotices(tip).filter((x) => x.id !== n.id);
    // Comment notices go first in both trims, so they never push out a deletion or restore request.
    const fromSender = list.filter((x) => x.by === n.by);
    if (fromSender.length >= 20) {
      const order = [...fromSender.filter((x) => x.kind === "comment").reverse(), ...fromSender.filter((x) => x.kind !== "comment").reverse()];
      const drop = new Set(order.slice(0, fromSender.length - 19).map((x) => x.id)); list = list.filter((x) => !drop.has(x.id));
    }
    list.unshift(n);
    // A full list then loses "shared with you" notices, so a flood of shares never pushes out a
    // deletion request or an ownership change (review 2026-12-17, finding 2).
    while (list.length > 200) {
      let i = list.findLastIndex((x, k) => k > 0 && x.kind === "comment");
      if (i < 1) i = list.findLastIndex((x) => x.kind === "shared_with_you" || x.kind === "folder_shared");
      if (i < 1) i = list.length - 1; list.splice(i, 1);
    }
    putNotices(tip, list);
    notifyVp(tip, n, mail);
  }
  // Share emails (SPEC section 21): for a file or folder shared with someone, or someone made an
  // owner, VP is told who and by whom (never a file or folder name, which this service does not
  // have), and emails the person if they have an address on their TIP-ID and have not turned
  // these emails off. Best effort, a few tries; the Inbox notice is the record.
  // A file someone sent through the owner's request link (SPEC section 22) is told too, with no
  // sender (the sender has no TIP-ID) and only when it stops waiting unopened.
  const NOTIFY_KINDS = new Set(["shared_with_you", "folder_shared", "owner_added", "upload_waiting"]);
  // The token travels only over https, or to this machine.
  const notifyOk = !!cfg.notifyUrl && /^(https:\/\/|http:\/\/(127\.0\.0\.1|localhost)(:\d+)?\/)/.test(cfg.notifyUrl);
  if (cfg.notifyUrl && !notifyOk && !cfg.quiet) console.error("share emails off: VAULT_NOTIFY_URL must be https");
  function notifyVp(tip, n, mail = null) {
    if (!notifyOk || !cfg.notifyToken || !NOTIFY_KINDS.has(n.kind)) return;
    if (n.kind === "owner_added" && n.about !== tip) return;
    const upload = n.kind === "upload_waiting";
    if (!upload && (!n.by || n.by === tip)) return;
    // Only what VP needs to write the email: who, what kind, by whom (for an upload, when it stops
    // waiting). Never a file name, a request's title or what the sender typed.
    const body = JSON.stringify(upload ? { tip_id: tip, kind: n.kind, expires_at: mail?.expires_at ?? null } : { tip_id: tip, kind: n.kind, by: n.by });
    const send = async (tries) => {
      try {
        const r = await fetch(cfg.notifyUrl, { method: "POST", headers: { "content-type": "application/json", "x-tip-vault-notify": cfg.notifyToken }, body, signal: AbortSignal.timeout(5000) });
        if (r.ok || (r.status >= 400 && r.status < 500 && r.status !== 429)) return;
      } catch {}
      if (tries < 3) setTimeout(() => send(tries + 1), 2000 * 4 ** tries).unref?.();
    };
    send(0);
  }
  // Deleting a whole vault (SPEC section 24). VP is told apart from the share emails: true only
  // when it answered, so the caller keeps the message until then.
  async function tellVp(tip, n) {
    if (!notifyOk || !cfg.notifyToken) return false;
    try { return (await fetch(cfg.notifyUrl, { method: "POST", headers: { "content-type": "application/json", "x-tip-vault-notify": cfg.notifyToken }, body: JSON.stringify({ tip_id: tip, ...n }), signal: AbortSignal.timeout(10000) })).ok; } catch { return false; }
  }
  const allPlacesAccept = (feature) => placesAccept({ copies: [...places.values()].map((p) => ({ place_id: p.id, state: "healthy" })) }, feature);
  const erasure = createErasure({ repo, places, now, signer: () => signer, svc: () => svc, inPool, lockFile, allPlacesAccept, hasErase, tell: tellVp, forget: forgetHoldNotices, skewMs: MAX_SKEW_MS, log });
  function notErasing(tip) { if (erasure.waiting(tip)) throw HTTPError(403, "This vault is set to be deleted. Keep the vault first."); }
  // Whether a file sits in a shared folder that `tip` owns, was invited to or belongs to, and
  // (with actor) whether the one acting is that folder's owner or one of its editors.
  function folderOf(objectId) {
    const it = repo.resources.objectItem(objectId); if (!it) return null;
    const root = repo.resources.scopeOf(it.kind, it.id); if (!root) return null;
    const r = repo.resources.get("folder", root); return r?.scope ? { root, owner: ownerOf(r) } : null;
  }
  const folderOwnerOf = (objectId) => folderOf(objectId)?.owner ?? null;
  function viaFolder(objectId, tip, actor = null) {
    const f = folderOf(objectId); if (!f) return false;
    if (tip !== f.owner && !repo.resources.member(tip, f.root)) return false;
    return actor == null || actor === f.owner || folderEditor(actor, f.root);
  }
  async function dropNotices(tip, test) {
    const list = getNotices(tip); const kept = list.filter((x) => !test(x)); if (kept.length === list.length) return;
    putNotices(tip, kept);
  }
  async function notices(tip) { return getNotices(tip); }
  async function noticesFor(o, before, entry) {
    const b = entry.change.body; const after = o.state;
    // Owners, and editors holding a team lock for an owning organization, hear about owners and deletions.
    // An editor hears only while still on the organization's team (review 2026-12-17, finding 8).
    const owners = new Set([...Object.keys(before.owners), ...Object.keys(after.owners)]);
    for (const [t, e] of [...Object.entries(before.editors ?? {}), ...Object.entries(after.editors ?? {})]) { if (owners.has(t)) continue; try { if (!isEditor || (await isEditor(e.org, t, now()))) owners.add(t); } catch {} }
    const actor = b.as ?? b.by;
    const base = { object_id: o.object_id, by: actor, ...(b.as ? { via: b.by } : {}), at: b.at, seq: b.seq };
    for (const op of b.ops) {
      const kind = { "add-owner": "owner_added", "remove-owner": "owner_removed", "delete-request": after.deleted ? "deleted" : "delete_requested", "delete-approve": after.trash && !before.trash ? "trashed" : "deleted", "delete-cancel": "delete_cancelled", trash: "trashed", "restore-request": "restore_requested", restore: "restored", "restore-cancel": "restore_cancelled" }[op.op];
      // The folder's owner made an owner of what an editor added is told by the folder, not file by file.
      if (kind && !(kind === "owner_added" && viaFolder(o.object_id, op.to, actor))) for (const tip of owners) await addNotice(tip, { id: `vault:${o.object_id}:${b.seq}:${kind}`, kind, about: op.to ?? null, ...base, ...(kind === "trashed" ? { until: after.trash?.until ?? null } : {}) });
      // A file shared because it sits in a shared folder the person belongs to is told once,
      // by the folder's invitation, not file by file.
      if (op.op === "share" && !viaFolder(o.object_id, op.to, actor)) await addNotice(op.to, { id: `vault:${o.object_id}:shared:${actor}`, kind: "shared_with_you", about: op.to, ...base });
      // Someone took themselves off a file shared with them: its owners hear, and the leaver's
      // own "shared with you" notice for it goes.
      if (op.op === "unshare" && op.to === b.by && !isOwner(before, b.by)) {
        for (const tip of Object.keys(after.owners)) await addNotice(tip, { id: `vault:${o.object_id}:${b.seq}:share_left`, kind: "share_left", about: b.by, ...base });
        await dropNotices(b.by, (n) => n.object_id === o.object_id && n.kind === "shared_with_you");
      }
    }
  }

  // ---------- HTTP API (owner-facing)
  const readBody = (req) => new Promise((res, rej) => { const ch = []; let n = 0; req.on("data", (c) => { n += c.length; if (n > 1 << 20) { rej(HTTPError(413, "too large")); req.destroy(); } else ch.push(c); }); req.on("end", () => res(new Uint8Array(Buffer.concat(ch)))); req.on("error", rej); });
  const hits = new Map();
  function rateLimit(key, max) { const k = key + "|" + Math.floor(now() / 60000); const v = (hits.get(k) ?? 0) + 1; hits.set(k, v); if (hits.size > 50000) hits.clear(); if (v > max) throw HTTPError(429, "Too many requests. Try again in a minute."); }
  async function ownerAuth(req, path, body) {
    let cert; try { cert = parseCertHeader(req.headers["x-tip-vault-cert"] ?? ""); } catch { throw HTTPError(401, "Unreadable certificate."); }
    if (!TIP_ID_RE.test(cert?.body?.tip_id ?? "")) throw HTTPError(401, "Missing certificate.");
    const v = await verifyDeviceCert(cert, await cfg.identity(cert.body.tip_id), now()); if (!v.ok) throw HTTPError(401, v.why);
    const r = await verifyRequestSig({ method: req.method, path, body, headers: req.headers, devicePub: v.devicePub, aud: "audit", now: now() }); if (!r.ok) throw HTTPError(401, r.why);
    // The nonce list starts empty, so a request signed before this service started is refused (review B, CR-B-11).
    if (r.ts < startedAt) throw HTTPError(401, "Request refused: it was signed before this service started. Try again.");
    const t = now(); if (nonces.size > 100000) for (const [k, e] of nonces) if (e < t) nonces.delete(k);
    if (nonces.has(r.nonce)) throw HTTPError(401, "This request was already used."); nonces.set(r.nonce, t + 2 * MAX_SKEW_MS);
    return v;
  }
  const nonces = new Map(); const startedAt = now();
  // Behind the Cloudflare tunnel every request comes from the tunnel's address; with trustCfIp
  // (ports on loopback only, so nothing else reaches them) the visitor's address from
  // Cloudflare's header is used for limits instead.
  const clientIp = (req) => { const h = cfg.trustCfIp ? String(req.headers["cf-connecting-ip"] ?? "") : ""; return /^[0-9a-fA-F:.]{3,45}$/.test(h) ? h : (req.socket.remoteAddress ?? ""); };
  const server = http.createServer(async (req, res) => {
    const send = (s, o) => { res.writeHead(s, { "content-type": "application/json", "access-control-allow-origin": cfg.corsOrigin ?? "*" }); res.end(JSON.stringify(o)); };
    if (req.method === "OPTIONS") { res.writeHead(204, { "access-control-allow-origin": cfg.corsOrigin ?? "*", "access-control-allow-headers": "content-type, x-tip-vault-cert, x-tip-vault-ts, x-tip-vault-nonce, x-tip-vault-sig, x-tip-vault-aud, x-tip-vault-body", "access-control-allow-methods": "GET, POST, OPTIONS" }); return res.end(); }
    try {
      const url = new URL(req.url, "http://x"); const seg = url.pathname.split("/").filter(Boolean);
      rateLimit(clientIp(req), cfg.ipPerMinute ?? 600);
      // Request links, public (SPEC section 22): no TIP-ID, limits per address and per link.
      if (seg[0] === "v1" && seg[1] === "drop" && seg.length >= 3) {
        rateLimit("drop|" + clientIp(req), cfg.dropPerMinute ?? 120);
        rateLimit("dropid|" + seg[2], cfg.dropIdPerMinute ?? 240);
        if (req.method === "GET" && seg.length === 3) return send(200, await dropInfoReq(seg[2]));
        if (req.method === "POST" && seg.length === 4 && seg[3] === "start") return send(200, await dropStartReq(seg[2], parseBody(await readBody(req))));
        if (req.method === "POST" && seg.length === 4 && seg[3] === "done") return send(200, await dropDoneReq(seg[2], parseBody(await readBody(req))));
        throw HTTPError(404, "Not found.");
      }
      // Share links, public (SPEC section 20): no TIP-ID, a tighter limit per address.
      if (seg[0] === "v1" && seg[1] === "link" && seg.length >= 3) {
        rateLimit("link|" + clientIp(req), cfg.linkPerMinute ?? 60);
        // And per link, whoever asks, so no one address range can hammer one link.
        rateLimit("linkid|" + seg[2], cfg.linkIdPerMinute ?? 120);
        if (req.method === "GET" && seg.length === 3) return send(200, await linkInfoReq(seg[2]));
        if (req.method === "POST" && seg.length === 4 && seg[3] === "open") return send(200, await linkOpenReq(seg[2], parseBody(await readBody(req))));
        if (req.method === "POST" && seg.length === 4 && seg[3] === "renew") return send(200, await linkRenewReq(seg[2], parseBody(await readBody(req))));
        throw HTTPError(404, "Not found.");
      }
      if (req.method === "GET" && url.pathname === "/v1/coord/health") return send(200, { ok: true, backup: backups?.status() ?? "off", payer_pending: repo.objects.pendingCount(), payer_unremovable: unremovableCount(), features: { consent: true, sharing: allow.share, owners: allow.owners, trash: await placesAccept({ copies: [...places.values()].map((p) => ({ place_id: p.id, state: "healthy" })) }, "trash"), links: allow.links && allow.share && (await placesAccept({ copies: [...places.values()].map((p) => ({ place_id: p.id, state: "healthy" })) }, "link-pass")), drops: allow.links && allow.share && (await placesAccept({ copies: [...places.values()].map((p) => ({ place_id: p.id, state: "healthy" })) }, "drop-pass")), comments: allow.comments, folder_editors: allow.editors, upload_ticket: !!cfg.requireTicket, max_copies: maxWant }, places: [...places.values()].map((p) => ({ id: p.id, region: p.region, domain: p.domain, label: p.label, backup_ok: backupQualifies(p, now()).ok, standby: standby(p) })), copies: { target: maxWant, second_copy: ops.second_copy, second_copy_off_for: ops.second_copy_off_for }, audits: { cycle_days: cycleDays, sample_rate: sampleRate, concurrency, requests_per_place_per_day: requestsPerDay, last_pass: lastPass }, kem_pub: b64(cfg.kemPub), sig_pub: b64(signer.pub), sig_keys: ring.toJSON().keys, rotations: ring.rotations });
      // The VP server reads a person's notices for their Inbox with its own token (hash
      // configured here, never the token), only after its own sign-in check for that person.
      if (req.method === "GET" && seg[2] === "notices" && seg[3] && req.headers["x-tip-vault-relay"] != null) {
        const want = cfg.relayTokenSha256 ? Buffer.from(cfg.relayTokenSha256, "hex") : null;
        const got = createHash("sha256").update(String(req.headers["x-tip-vault-relay"])).digest();
        if (!want || want.length !== got.length || !timingSafeEqual(want, got)) throw HTTPError(401, "Not authorized.");
        let tip; try { tip = decodeURIComponent(seg[3]); } catch { throw HTTPError(400, "Bad TIP-ID."); }
        if (seg.length !== 4 || !TIP_ID_RE.test(tip)) throw HTTPError(400, "Bad TIP-ID.");
        return send(200, { notices: await notices(tip) });
      }
      // Operations switch, with its own token (hash configured here, never the token). The AI
      // Lab can also switch off one share link (abuse reports): POST /v1/coord/ops/links/{id}.
      if (seg[1] === "coord" && seg[2] === "ops" && (seg.length === 3 || (seg.length === 4 && seg[3] === "erasures") || (seg.length === 5 && (seg[3] === "links" || seg[3] === "links-owner")))) {
        const want = cfg.opsTokenSha256 ? Buffer.from(cfg.opsTokenSha256, "hex") : null;
        const got = createHash("sha256").update(String(req.headers["x-tip-vault-ops"] ?? "")).digest();
        if (!want || want.length !== got.length || !timingSafeEqual(want, got)) throw HTTPError(401, "Not authorized.");
        if (seg.length === 5 && seg[3] === "links" && req.method === "POST") {
          const lid = LINK_ID_RE.test(seg[4]) ? seg[4] : null; if (!lid) throw HTTPError(404, "Unknown link.");
          const release = await lockFile("link:" + lid);
          try {
            const l = repo.links.get(lid); if (!l) throw HTTPError(404, "Unknown link.");
            if (!l.disabled_at) { l.disabled_at = now(); repo.links.put(l); await addNotice(l.owner, { id: `vault-link:${l.id}:disabled`, kind: "link_disabled", object_id: l.object_id, by: l.owner, about: null, at: l.disabled_at }); }
            return send(200, linkView(l));
          } finally { release(); }
        }
        // Stop one person's links, all of them and any new ones ({ "blocked": true|false }).
        if (seg.length === 5 && seg[3] === "links-owner" && req.method === "POST") {
          let tip; try { tip = decodeURIComponent(seg[4]); } catch { throw HTTPError(400, "Bad TIP-ID."); }
          if (!TIP_ID_RE.test(tip)) throw HTTPError(400, "Bad TIP-ID.");
          const on = parseBody(await readBody(req)).blocked !== false;
          const list = (repo.kv.get("links-blocked", []) ?? []).filter((x) => x !== tip); if (on) list.push(tip);
          repo.kv.put("links-blocked", list.slice(-10000));
          return send(200, { tip_id: tip, blocked: on });
        }
        if (seg.length === 4) { if (req.method !== "GET") throw HTTPError(405, "Read only."); return send(200, { erasures: erasure.open() }); }
        if (req.method === "GET") return send(200, { ...ops });
        if (req.method === "POST") return send(200, await setOps(parseBody(await readBody(req))));
      }
      // VP's billing statements, checked on VP's billing-key signature (SPEC section 16).
      if (req.method === "POST" && url.pathname === "/v1/coord/standing") { rateLimit("billing", cfg.billingPerMinute ?? 600); return send(200, await takeStanding(parseBody(await readBody(req)))); }
      if (req.method === "POST" && url.pathname === "/v1/coord/billing/delete") { rateLimit("billing", cfg.billingPerMinute ?? 600); return send(200, await billingDelete(parseBody(await readBody(req)))); }
      const body = req.method === "GET" ? new Uint8Array(0) : await readBody(req);
      const v = await ownerAuth(req, url.pathname + url.search, body);
      // The signed-in account's allowance statement, for the page to attach to uploads.
      if (req.method === "GET" && url.pathname === "/v1/coord/allowance") { const link_downloads = freeLinksOf(v.tipId); return send(200, { allowance: allowanceFor(v.tipId), ...(link_downloads ? { link_downloads } : {}) }); }
      // Folders and logical files (SPEC section 18).
      if (seg[0] === "v2" && seg[1] === "coord") {
        rateLimit("res|" + v.tipId, cfg.resourcePerMinute ?? 600);
        if (req.method === "POST" && seg[2] === "resources" && seg.length === 6 && seg[5] === "changes") {
          const b = parseBody(body);
          return send(200, await resourceChangeReq({ kind: seg[3], id: seg[4], change: b.change, cert: parseCertHeader(req.headers["x-tip-vault-cert"]), devicePub: v.devicePub, tipId: v.tipId }));
        }
        if (req.method === "GET" && seg[2] === "resources" && seg.length === 5) {
          const r = RES_KINDS.has(seg[3]) && RES_ID_RE.test(seg[4]) ? repo.resources.get(seg[3], seg[4]) : null;
          if (!r || !canRead(r, v.tipId)) throw HTTPError(404, "Unknown item.");
          const after = Number(url.searchParams.get("after") ?? -1);
          // Histories stay with the creator and the owner of the folders the item sits in.
          const hist = url.searchParams.has("history") && (r.creator === v.tipId || ownerOf(r) === v.tipId);
          return send(200, { ...itemView(r, v.tipId), ...(hist ? { history: repo.resources.events(seg[3], seg[4], Number.isSafeInteger(after) ? after : 0), versions_all: r.versions } : {}) });
        }
        if (req.method === "GET" && seg[2] === "children" && seg.length === 3) {
          const parent = url.searchParams.get("parent") || null;
          if (parent != null && !RES_ID_RE.test(parent)) throw HTTPError(400, "Bad folder.");
          const after = url.searchParams.get("after") || null;
          if (after != null && !/^(file|folder):[A-Za-z0-9_-]{22}$/.test(after)) throw HTTPError(400, "Bad cursor.");
          // Another person's folder lists only for an accepted member of the shared folder it is in.
          let owner = v.tipId;
          if (parent) { const pf = repo.resources.get("folder", parent); if (!pf || !canRead(pf, v.tipId)) throw HTTPError(404, "Unknown folder."); owner = ownerOf(pf); }
          const items = repo.resources.children(owner, parent, { after, limit: Number(url.searchParams.get("limit") ?? 200) || 200 }).map((x) => itemView(x, v.tipId));
          return send(200, { items, next: items.length ? `${items[items.length - 1].kind}:${items[items.length - 1].id}` : null });
        }
        // Shared folders this person was invited to or belongs to, with their role, the folder's
        // key epoch and whether a new key is owed; `owned`: the folders this person shares.
        if (req.method === "GET" && seg[2] === "scopes" && seg.length === 3) {
          // Pages of 500 each: `next` and `owned_next` (folder ids) continue them (?after=, ?owned_after=).
          const out = [];
          const page = repo.resources.memberships(v.tipId, url.searchParams.get("after") || "", 500);
          for (const m of page) { const r = repo.resources.get("folder", m.root); if (r?.scope?.members?.[v.tipId]) out.push({ ...m, epoch: r.scope.epoch, rotation_pending: !!r.scope.rotation_pending, files: repo.resources.scopeFiles(m.root), item: itemView(r, v.tipId) }); }
          const ownPage = repo.resources.ownScopes(v.tipId, url.searchParams.get("owned_after") || "", 500);
          // key_waiting: an editor made the folder's new key; the owner's device takes it in.
          const owned = ownPage.map((r) => ({ root: r.id, owner: v.tipId, epoch: r.scope.epoch, rotation_pending: !!r.scope.rotation_pending, key_waiting: !!r.scope.owner_env, members: Object.keys(r.scope.members).length, files: repo.resources.scopeFiles(r.id), item: itemView(r, v.tipId) }));
          return send(200, { scopes: out, owned, next: page.length === 500 ? page[page.length - 1].root : null, owned_next: ownPage.length === 500 ? ownPage[ownPage.length - 1].id : null });
        }
        // What this device owes a shared folder: file shares to its people, shares to take back.
        if (req.method === "GET" && seg[2] === "scopes" && seg[4] === "owed" && seg.length === 5) {
          if (!RES_ID_RE.test(seg[3])) throw HTTPError(404, "Unknown folder.");
          const num = (k) => { const x = url.searchParams.get(k); if (x == null) return null; const n = Number(x); return Number.isSafeInteger(n) && n >= 0 ? n : null; };
          return send(200, await scopeOwed(seg[3], v.tipId, { after: num("after") ?? 0, objectId: url.searchParams.get("object"), since: num("since"), closing: url.searchParams.get("closing") === "1" }));
        }
        // Everything in a shared folder, in change order, for its creator and its people.
        if (req.method === "GET" && seg[2] === "scopes" && seg[4] === "items" && seg.length === 5) {
          const root = RES_ID_RE.test(seg[3]) ? repo.resources.get("folder", seg[3]) : null;
          if (!root?.scope || !canRead(root, v.tipId)) throw HTTPError(404, "Unknown folder.");
          const after = Number(url.searchParams.get("after") ?? 0);
          const rows = repo.resources.scopeItems(root.id, Number.isSafeInteger(after) && after >= 0 ? after : 0);
          return send(200, { items: rows.map((r) => ({ space_seq: r.space_seq, item: itemView(r.state, v.tipId) })), next: rows.length ? rows[rows.length - 1].space_seq : after });
        }
        if (req.method === "GET" && seg[2] === "space" && seg[3] === "changes" && seg.length === 4) {
          const after = Number(url.searchParams.get("after") ?? 0);
          const rows = repo.resources.changes(v.tipId, Number.isSafeInteger(after) && after >= 0 ? after : 0);
          return send(200, { changes: rows.map((r) => ({ space_seq: r.space_seq, item: itemView(r.state, v.tipId) })), next: rows.length ? rows[rows.length - 1].space_seq : after });
        }
        throw HTTPError(404, "Not found.");
      }
      // Request links (SPEC section 22), for their owner.
      if (url.pathname === "/v1/coord/drop-requests") {
        rateLimit("drops|" + v.tipId, cfg.linkMakePerMinute ?? 30);
        if (req.method === "POST") return send(200, await dropRequestReq(v.tipId, v.devicePub, parseCertHeader(req.headers["x-tip-vault-cert"]), parseBody(body).statement));
        if (req.method === "GET") return send(200, { requests: repo.drops.requestsOf(v.tipId).map((d) => ({ ...dropView(d), state: dropState(d) })) });
      }
      if (url.pathname === "/v1/coord/drops" && req.method === "GET") {
        const t = now();
        return send(200, { uploads: repo.drops.waitingFor(v.tipId, t - QUARANTINE_MS).map((u) => ({ object_id: u.object_id, request_id: u.request_id, place_id: u.place_id, stored_len: u.stored_len, waiting_at: u.waiting_at, expires_at: u.expires_at, title: repo.drops.getRequest(u.request_id)?.title ?? "", folder_id: repo.drops.getRequest(u.request_id)?.folder_id ?? null })) });
      }
      if (seg[2] === "drops" && seg.length === 4 && req.method === "POST") return send(200, await dropSettleReq(v.tipId, seg[3], parseBody(body).op));
      // Comments on a file (SPEC section 23).
      if (url.pathname === "/v1/coord/comments" && req.method === "POST") {
        rateLimit("comments|" + v.tipId, cfg.commentPerMinute ?? 60);
        return send(200, await commentReq(v.tipId, v.devicePub, parseCertHeader(req.headers["x-tip-vault-cert"]), parseBody(body).statement));
      }
      if (url.pathname === "/v1/coord/comments/counts" && req.method === "POST") {
        rateLimit("comments-read|" + v.tipId, cfg.commentReadPerMinute ?? 300);
        return send(200, await commentCountsReq(v.tipId, parseBody(body).object_ids));
      }
      if (seg[1] === "coord" && seg[2] === "comments" && seg.length === 4 && req.method === "GET") {
        rateLimit("comments-read|" + v.tipId, cfg.commentReadPerMinute ?? 300);
        let oid; try { oid = decodeURIComponent(seg[3]); } catch { throw HTTPError(400, "Bad file id."); }
        const lim = url.searchParams.get("limit");
        return send(200, await commentsReq(v.tipId, oid, { limit: lim == null ? null : Number(lim), before: url.searchParams.get("before"), removed: url.searchParams.get("removed") === "1" }));
      }
      if (url.pathname === "/v1/coord/links") {
        rateLimit("links|" + v.tipId, cfg.linkMakePerMinute ?? 30);
        if (req.method === "POST") return send(200, await linkStatementReq(v.tipId, v.devicePub, parseBody(body).statement));
        if (req.method === "GET") {
          const oid = url.searchParams.get("object_id") ?? "";
          const o = await load(oid); if (!o || o.owner !== v.tipId) throw HTTPError(404, "Unknown file.");
          return send(200, { links: repo.links.byObject(oid).map(linkView) });
        }
      }
      // The places on the node of a shared folder's owner, for an editor about to add a file there.
      if (req.method === "GET" && url.pathname === "/v1/coord/folder-places") {
        rateLimit("ticket|" + v.tipId, cfg.ticketsPerMinute ?? 120);
        const payer = folderPayer(v.tipId, url.searchParams.get("folder_id"))?.payer ?? v.tipId;
        return send(200, { node_places: nodePlaces.filter((p) => ownNode(p, payer)).map((p) => p.id) });
      }
      // folder_id (and bytes): an upload into a folder; for an editor of a shared folder the
      // answer also names the payer and carries the payer's allowance for the place.
      if (req.method === "POST" && url.pathname === "/v1/coord/ticket") {
        rateLimit("ticket|" + v.tipId, cfg.ticketsPerMinute ?? 120); const b = parseBody(body);
        const ticket = await issueTicket(v.tipId, b.object_id, b.place_id, { folderId: b.folder_id ?? null, bytes: Number.isSafeInteger(b.bytes) ? b.bytes : null });
        const payer = ticket.body.payer ?? null;
        return send(200, { ticket, ...(payer ? { payer, allowance: allowanceFor(payer) } : {}) });
      }
      if (req.method === "POST" && url.pathname === "/v1/coord/objects") {
        const b = parseBody(body);
        const o = await register({ ...b, owner: v.tipId });
        return send(200, summary(o));
      }
      if (req.method === "GET" && seg[1] === "coord" && seg[2] === "objects" && seg[3]) {
        const o = await load(seg[3]); if (!o || !(o.owner === v.tipId || o.payer === v.tipId || (await canManage(o, v.tipId)))) throw HTTPError(404, "Unknown file.");
        // Live comments, for people who take part in them, so the page can skip asking for none.
        return send(200, { ...summary(o), ...((await inComments(o, v.tipId, false)) ? { comments: repo.comments.liveForObject(o.object_id) } : {}) });
      }
      if (req.method === "POST" && seg[2] === "objects" && seg[3] && seg[4] === "changes") {
        const b = parseBody(body);
        const r = await change({ object_id: seg[3], change: b.change, header: b.header ?? undefined, cert: parseCertHeader(req.headers["x-tip-vault-cert"]), devicePub: v.devicePub, tipId: v.tipId, forErase: b.for_erase ?? null });
        return send(200, { seq: r.seq, head: r.head });
      }
      // Deleting the whole vault (SPEC section 24): its state and certificates, and the owner's
      // signed request or change of mind.
      if (url.pathname === "/v1/coord/erase") {
        if (req.method === "GET") return send(200, erasure.view(v.tipId, { list: true, restore: true }));
        if (req.method === "POST") { rateLimit("erase|" + v.tipId, 10); return send(200, await erasure.request(v.tipId, v.devicePub, parseCertHeader(req.headers["x-tip-vault-cert"]), parseBody(body).statement)); }
      }
      if (req.method === "GET" && url.pathname === "/v1/coord/notices") return send(200, { notices: await notices(v.tipId) });
      // Who may put files in this person's vault (signed in as that person).
      if (url.pathname === "/v1/coord/sharing" && req.method === "GET") return send(200, prefsOf(v.tipId));
      if (url.pathname === "/v1/coord/sharing" && req.method === "POST") { rateLimit("prefs|" + v.tipId, 30); return send(200, await setPrefs(v.tipId, parseBody(body))); }
      if (req.method === "POST" && seg[2] === "objects" && seg[4] === "delete") {
        const b = parseBody(body);
        return send(200, { results: await deleteObject({ object_id: seg[3], tombstone: b.tombstone, cert: parseCertHeader(req.headers["x-tip-vault-cert"]) }) });
      }
      throw HTTPError(404, "Not found.");
    } catch (e) { send(e.status ?? 500, { error: e.status ? e.message : "Audit service error.", ...(e.extra ?? {}) }); if (!e.status && !cfg.quiet) console.error(e); }
  });
  function summary(o) { return { object_id: o.object_id, payer: o.payer ?? o.owner, ...(o.payer_pending ? { payer_pending: o.payer_pending } : {}), tombstoned: o.tombstoned, want: o.want, want_asked: o.want_asked ?? o.want, residency: o.residency, seq: o.state?.seq ?? 0, head: o.state?.head ?? null, file: o.state ? stateSummary(o.state) : null, copies: o.copies.map((c) => ({ place_id: c.place_id, region: places.get(c.place_id)?.region, domain: places.get(c.place_id)?.domain, state: c.state, last_ok: c.last_ok, signed_root: c.signed, seq: c.seq ?? 0, lagging: c.lagging ?? null })), protected: protectedLabel(o), copy_state: copyState(o), repair_waiting: !!o.repair_waiting }; }
  // Machine-readable copy state for the vault page (lib/places.js copyStatus), honest whether the
  // second copy is on or off.
  function copyState(o) { return copyStatus({ copies: o.copies.map((c) => ({ state: c.state, place: places.get(c.place_id) })), target: o.want, secondCopy: secondCopyOn(o), deleted: !!o.tombstoned, now: now() }); }
  // "protected": every wanted copy (at least two) answers, each with a different organization in a
  // different region. "kept-N-places": N copies answer in N regions (three copies also need two clouds).
  function protectedLabel(o) {
    const live = o.copies.filter((c) => c.state === "healthy"); const N = Math.max(2, o.want);
    const doms = new Set(live.map((c) => places.get(c.place_id)?.domain)), orgs = new Set(live.map((c) => places.get(c.place_id)?.org ?? places.get(c.place_id)?.domain));
    const regions = new Set(live.map((c) => places.get(c.place_id)?.region));
    if (live.length >= N && orgs.size >= N && regions.size >= N) return "protected";
    if (live.length >= N && regions.size >= N && (N < 3 || doms.size >= 2)) return `kept-${N}-places`;
    if (live.length >= 1 && o.want === 1 && live.some((c) => backupQualifies(places.get(c.place_id), now()).ok)) return "one-place-backed-up";
    if (live.length >= 1 && o.want === 1) return "one-place";
    if (live.length >= 1) return "partial";
    return "at-risk";
  }
  server.headersTimeout = cfg.headersTimeoutMs ?? 15000; server.requestTimeout = cfg.requestTimeoutMs ?? 60000;
  await catchUpAll();
  await new Promise((r) => server.listen(cfg.port ?? 0, cfg.host ?? "127.0.0.1", r));
  if (cfg.nextSig && !equal(signer.pub, cfg.nextSig.pub)) await rotateKey({ newSk: cfg.nextSig.sk, newPub: cfg.nextSig.pub }).catch((e) => log("key rotation failed", e?.message));
  let timer = null, usageTimer = null;
  // Encrypted backups of these records (SPEC section 25), off unless a restore key is set.
  if (cfg.backup?.pub) backups = createBackups({ db: repo.db, dataDir: dir, outDir: cfg.backup.dir, keyFiles: cfg.backup.keyFiles, signer: () => signer, backupPub: cfg.backup.pub, everyMs: cfg.backup.everyMs, now, log, ...(cfg.backup.timers ?? {}) });
  let lagRunning = false;
  async function retryLagging() {
    if (lagRunning) return; lagRunning = true;
    try {
      await catchUpAll();
      for (const id of [...laggingIds]) {
        const release = await lockFile(id);
        try { const o = await load(id); if (o && !o.erased_at) await pushChanges(o); else laggingIds.delete(id); }
        catch (e) { log("lag retry", id, e?.message); }
        finally { release(); }
      }
    } finally { lagRunning = false; }
  }
  const lagTimer = setInterval(() => { retryLagging().catch(() => {}); pushAllowances().catch(() => {}); }, cfg.lagRetryMs ?? 300000); lagTimer.unref?.();
  queueNodeAccounts(0);     // at a start, every node hears again about everyone it should know of
  pushAllowances().catch((e) => log("allowance push", e?.message));
  if (cfg.auditEveryMs) { timer = setInterval(() => auditSample().catch((e) => log("audit error", e)), cfg.auditEveryMs); timer.unref?.(); }
  if (cfg.usage?.url && cfg.usage?.everyMs !== 0) { usageTimer = setInterval(() => billing.pushUsage().catch((e) => log("usage push error", e?.message)), cfg.usage.everyMs ?? 600e3); usageTimer.unref?.(); }
  // A folder change and its billing are two writes: a file a folder item already points at but
  // still waiting for its payer (a crash between them) is billed now.
  for (const ids of repo.objects.pendingIds()) for (const oid of ids) if (repo.resources.objectItem(oid)) await attachPayer(oid).catch((e) => log("attach payer", e?.message));
  return { server, port: server.address().port, repo, issueTicket, register, fill, auditAll, auditSample, rotateKey, keyRing: ring, get signingPub() { return signer.pub; }, dueToday, get lastPass() { return lastPass; }, auditOne, deleteObject, setOps, get ops() { return { ...ops }; }, copyState, applyTombstone, learnDeletion, reconcile, change, pushChanges, notices, load, save, summary, choosePlaces, billing, takeStanding, billingDelete, allowanceFor, holdNotices, get backups() { return backups; }, catchUpAll, async close() { await backups?.close(); clearInterval(timer); clearInterval(usageTimer); clearInterval(lagTimer); await new Promise((r) => server.close(r)); if (!cfg.repo) repo.close(); } };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { readFileSync } = await import("node:fs");
  const { createIdentityResolver } = await import("../server/identity.js");
  const env = process.env; const k = JSON.parse(readFileSync(env.VAULT_AUDIT_KEY_FILE, "utf8"));
  const nk = env.VAULT_AUDIT_NEXT_KEY_FILE ? JSON.parse(readFileSync(env.VAULT_AUDIT_NEXT_KEY_FILE, "utf8")) : null;
  const places = JSON.parse(readFileSync(env.VAULT_PLACES_FILE, "utf8"));
  const c = await createCoordinator({ dataDir: env.VAULT_DATA_DIR ?? "./audit", places, sigSk: unb64(k.sig_sk), sigPub: unb64(k.sig_pub), nextSig: nk ? { sk: unb64(nk.sig_sk), pub: unb64(nk.sig_pub) } : undefined, keylogUrl: env.VAULT_KEYLOG_URL, kemSk: unb64(k.kem_sk), kemPub: unb64(k.kem_pub), identity: createIdentityResolver({ baseUrl: env.VAULT_IDENTITY_URL }), relayTokenSha256: env.VAULT_RELAY_TOKEN_SHA256, identityUrl: env.VAULT_IDENTITY_URL, port: Number(env.VAULT_PORT ?? 7670), host: env.VAULT_HOST ?? "0.0.0.0", corsOrigin: env.VAULT_CORS_ORIGIN, auditEveryMs: Number(env.VAULT_AUDIT_EVERY_MS ?? 24 * 3600 * 1000), copies: env.VAULT_COPIES ? Number(env.VAULT_COPIES) : undefined, opsTokenSha256: env.VAULT_OPS_TOKEN_SHA256, ops: env.VAULT_SECOND_COPY === "off" ? { second_copy: false } : undefined, auditBlocks: Number(env.VAULT_AUDIT_BLOCKS ?? 32), auditCycleDays: env.VAULT_AUDIT_CYCLE_DAYS ? Number(env.VAULT_AUDIT_CYCLE_DAYS) : undefined, auditSampleRate: env.VAULT_AUDIT_SAMPLE_RATE ? Number(env.VAULT_AUDIT_SAMPLE_RATE) : undefined, auditConcurrency: env.VAULT_AUDIT_CONCURRENCY ? Number(env.VAULT_AUDIT_CONCURRENCY) : undefined, placeAuditRequestsPerDay: env.VAULT_AUDIT_REQUESTS_PER_PLACE_PER_DAY ? Number(env.VAULT_AUDIT_REQUESTS_PER_PLACE_PER_DAY) : undefined,
    backup: env.VAULT_BACKUP_PUB ? { pub: unb64(env.VAULT_BACKUP_PUB), dir: env.VAULT_BACKUP_DIR ?? "/backup", everyMs: Number(env.VAULT_BACKUP_EVERY_HOURS || 24) * 3600e3, keyFiles: { "vault-audit-key.json": env.VAULT_AUDIT_KEY_FILE, "vault-audit-next-key.json": env.VAULT_AUDIT_NEXT_KEY_FILE } } : undefined,
    billingPub: env.VAULT_BILLING_PUB ? keyBytes(env.VAULT_BILLING_PUB) : undefined, billingDeletions: { dryRun: env.VAULT_BILLING_DELETE_LIVE !== "1" },
    usage: env.VAULT_USAGE_URL ? { url: env.VAULT_USAGE_URL, token: env.VAULT_USAGE_TOKEN, source: env.VAULT_USAGE_SOURCE ?? "audit" } : undefined,
    allowShare: env.VAULT_SHARING === "on", allowOwners: env.VAULT_OWNERS === "on", allowLinks: env.VAULT_LINKS === "on", allowComments: env.VAULT_COMMENTS === "on", allowEditors: env.VAULT_FOLDER_EDITORS === "on", notifyUrl: env.VAULT_NOTIFY_URL || null, notifyToken: env.VAULT_NOTIFY_TOKEN || null, trustCfIp: env.VAULT_TRUST_CF_IP === "on", requireTicket: env.VAULT_REQUIRE_TICKET === "1", ...(env.VAULT_ERASE_CHECK_FROM ? { eraseFrom: eraseFromEnv(env.VAULT_ERASE_CHECK_FROM) } : {}),
    freeLinkBytes: env.VAULT_FREE_LINK_BYTES ? wholeFromEnv("VAULT_FREE_LINK_BYTES", env.VAULT_FREE_LINK_BYTES) : undefined, freeLinkFrom: env.VAULT_FREE_LINK_FROM ? dateFromEnv("VAULT_FREE_LINK_FROM", env.VAULT_FREE_LINK_FROM) : undefined,
    closedTestBytes: env.VAULT_CLOSED_TEST_BYTES ? Number(env.VAULT_CLOSED_TEST_BYTES) : undefined, paidSafetyCapBytes: env.VAULT_PAID_SAFETY_CAP_BYTES ? Number(env.VAULT_PAID_SAFETY_CAP_BYTES) : undefined, signedCapMaxBytes: env.VAULT_SIGNED_CAP_MAX_BYTES ? Number(env.VAULT_SIGNED_CAP_MAX_BYTES) : undefined, log: (...a) => console.log("[vault audit]", ...a) });
  console.log(`[vault audit] listening on ${c.port}, ${places.length} places`);
}

// VAULT_ERASE_CHECK_FROM: when the fresh check to delete for good starts (SPEC section 13a), as an
// ISO date or milliseconds. Set the same value on every place and the audit service.
function dateFromEnv(name, v) { const t = Date.parse(v); if (!/^\d{4}-\d{2}-\d{2}/.test(v) || !Number.isSafeInteger(t)) throw new Error(name + " must be an ISO date."); return t; }
function wholeFromEnv(name, v) { const n = Number(v); if (!Number.isSafeInteger(n) || n < 0) throw new Error(name + " must be a whole number of bytes."); return n; }
function eraseFromEnv(v) { const t = /^\d+$/.test(v) ? Number(v) : Date.parse(v); if (!Number.isSafeInteger(t) || t <= 0) throw new Error("VAULT_ERASE_CHECK_FROM must be an ISO date or milliseconds."); return t; }
