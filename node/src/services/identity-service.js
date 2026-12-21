"use strict";

const {
  shake256, generateTIPID, verifyTxId,
} = require("../../../shared/crypto");
const { nowMs } = require("../../../shared/time");
const { verifyDedupProof } = require("../../../shared/zk");
const { TX_TYPES, TX_TYPE_SET, SIGNED_BY_KIND, TIP_ID_TYPES, TIP_ID_TYPE_VALUES, ORG_MEMBERS } = require("../../../shared/constants");
const { SCORE, SOCIAL_LINK } = require("../../../shared/protocol-constants");
const registerIdentitySchema = require("../schemas/register-identity");
const orgRegistryAttachedSchema = require("../schemas/org-registry-attached");
const linkPlatformSchema = require("../schemas/link-platform");
const unlinkPlatformSchema = require("../schemas/unlink-platform");
const roster = require("../schemas/_org-members");
const bioFetcher = require("./bio-fetcher");
const { schemaError, verifyPayload, sortCosignatures } = require("../schemas/_common");
const { validateTransaction } = require("../validators/tx-validator");
const rules = require("../validators/business-rules");
const { withTxId, orgIdBasisOf } = require("./helpers");
const { PrefixIndex, nameTokens, nameKeys } = require("./name-index");
const { validate } = require("../middleware/validate");
const { log } = require("../logger");

const ACTIVITY_DEFAULT_LIMIT = 50;
const ACTIVITY_MAX_LIMIT = 200;
const SEARCH_MIN_QUERY = 2;
const SEARCH_DEFAULT_LIMIT = 10;
const SEARCH_MAX_LIMIT = 20;
// Index entries one search may read, whatever the query: a short common prefix ("jo") reads at
// most this many and returns the best of them.
const SEARCH_SCAN = 2000;
// A network up to this many identities indexes at once when the service starts; a bigger one
// indexes in slices of SEARCH_BUILD_SLICE between other work. The count is checked for drift
// every SEARCH_DRIFT_CHECK_MS, never on a request.
const SEARCH_SYNC_BUILD = 50000;
const SEARCH_BUILD_SLICE = 20000;
const SEARCH_DRIFT_CHECK_MS = 10 * 60 * 1000;

// Statuses the activity feed can include. Default is "committed" only —
// preserves back-compat for clients that pre-date the no-loss work.
const ACTIVITY_STATUSES = Object.freeze(["committed", "pending", "rejected"]);

function parseActivityQuery(query) {
  let limit = ACTIVITY_DEFAULT_LIMIT;
  if (query.limit !== undefined) {
    const n = Number(query.limit);
    if (!Number.isInteger(n) || n < 1 || n > ACTIVITY_MAX_LIMIT) {
      throw { status: 400, error: `limit must be an integer between 1 and ${ACTIVITY_MAX_LIMIT}` };
    }
    limit = n;
  }

  let before = null;
  if (query.before) {
    const t = query.before;
    if (Number.isNaN(t)) throw { status: 400, error: "before must be a valid ISO 8601 timestamp" };
    before = t;
  }

  let types = null;
  if (query.types) {
    const list = String(query.types).split(",").map(s => s.trim()).filter(Boolean);
    const invalid = list.filter(t => !TX_TYPE_SET.has(t));
    if (invalid.length) throw { status: 400, error: `Unknown tx_type(s): ${invalid.join(", ")}` };
    if (list.length) types = new Set(list);
  }

  // ?include=committed,pending,rejected — opt-in to merge pending +
  // rejected streams into the feed. Default = committed only so
  // existing clients see no behavior change.
  let include = new Set(["committed"]);
  if (query.include) {
    const list = String(query.include).split(",").map(s => s.trim()).filter(Boolean);
    const invalid = list.filter(s => !ACTIVITY_STATUSES.includes(s));
    if (invalid.length) throw { status: 400, error: `Unknown status(es): ${invalid.join(", ")}. Allowed: ${ACTIVITY_STATUSES.join(", ")}` };
    include = new Set(list);
  }

  return { limit, before, types, include };
}

// Project a raw tx into a UI-shaped activity item: trims tx-internal fields
// (signatures, prev refs, dedup_hash, zk_proof) that the timeline doesn't
// need, surfaces the role this tip_id played in the tx, and keeps ctid +
// origin_code / status / delta / reason where present so the UI can render
// "Registered content X", "Verified Y", "Score +5 for Z" without a second call.
//
// `status` here is the lifecycle status (committed | pending | rejected),
// distinct from the `data.status` field on some tx types — the UI needs
// both so it can render "Pending: Verify content X" or
// "Rejected: Identity already registered".
function projectActivityItem(tx, tipId, status, extra = {}) {
  const d = tx.data || {};
  // Broader role set now that activity includes verifier/juror/etc. We
  // surface the single most-specific role for display; the UI can
  // ignore it but the field name lets a feed renderer template differently.
  let role = "other";
  if (d.tip_id === tipId) role = "subject";
  // signer_tip_id is the CNA-2.2 canonical field on REGISTER_CONTENT;
  // author_tip_id remains the field name on UPDATE_ORIGIN /
  // CONTENT_RETRACTED / ADJUDICATION_RESULT. Both map to the "author"
  // role for activity-feed display purposes.
  else if (d.signer_tip_id === tipId || d.author_tip_id === tipId) role = "author";
  else if (d.verifier_tip_id === tipId) role = "verifier";
  else if (d.disputer_tip_id === tipId) role = "disputer";
  else if (d.juror_tip_id === tipId) role = "juror";
  else if (d.appellant_tip_id === tipId) role = "appellant";

  return {
    tx_id: tx.tx_id,
    tx_type: tx.tx_type,
    timestamp: tx.timestamp,
    status,                                            // committed | pending | rejected
    role,
    ctid: d.ctid || null,
    origin_code: d.origin_code || null,
    data_status: d.status || null,                     // tx.data.status (verified/disputed/etc.)
    delta: typeof d.delta === "number" ? d.delta : null,
    reason: d.reason || null,
    related_tx_id: d.related_tx_id || null,
    ...extra,                                          // rejection-only fields injected by caller
  };
}

function createIdentityService({ dag, scoring, config, submitTx, seatAllowance }) {

  async function register(body) {
    // GH #51 — accept both legacy `vp_signature` (current WP plugin /
    // VP app shape) and the new top-level `signature` so new clients
    // can opt into the unified wire format without a server change.
    // Service-side path is uniform from here on.
    const normalisedBody = (body && typeof body === "object")
      ? { ...body, vp_signature: body.vp_signature || body.signature }
      : body;

    // Single envelope gate — schemas/register-identity owns shape + DAG
    // presence (VP must exist and be active). Spec: §1 of the
    // register-identity schema module.
    registerIdentitySchema.validateRequest(normalisedBody, {
      dag, now: nowMs(), labIssuedOrgsActivationMs: config ? config.labIssuedOrgsActivationMs : undefined,
    });

    const {
      public_key, dedup_hash, zk_proof, vp_id, vp_signature,
    } = normalisedBody;

    const region = typeof normalisedBody.region === "string" ? normalisedBody.region.toUpperCase() : "US";
    const tipId = generateTIPID(region, public_key);

    const { valid, error } = rules.canRegisterIdentity(dag, { tip_id: tipId, dedup_hash, vp_id });
    if (!valid) {
      const code = error.message.startsWith("Identity already") || error.message.startsWith("TIP-ID")
        ? "DUPLICATE_IDENTITY"
        : error.code;
      const e = schemaError(error.status, error.message, code);
      // Surface the existing tip_id on duplicate-registration so the FE can
      // pivot to the recovery flow (POST /v1/identity/:tipId/keys/recover)
      // without a separate by-dedup-hash lookup round-trip.
      if (code === "DUPLICATE_IDENTITY" && typeof dag.getDedupRegistration === "function") {
        const existing = dag.getDedupRegistration(dedup_hash);
        if (existing && existing.tip_id) {
          e.details = { tip_id: existing.tip_id };
        }
      }
      throw e;
    }

    // Build the canonical signed payload, verify the VP's signature
    // over it. canonicalPayload is also written verbatim onto tx.data
    // (mirroring CNA-2.2 content-register pattern) so commit-handler
    // can replay buildSigningPayload(d) deterministically.
    const canonicalPayload = registerIdentitySchema.buildSigningPayload(normalisedBody);
    const vp = registerIdentitySchema.resolveVP(vp_id, dag);
    if (!registerIdentitySchema.verifySignature(canonicalPayload, vp_signature, vp.public_key)) {
      throw schemaError(403, "VP signature verification failed", "signature_invalid");
    }

    const proofValid = await verifyDedupProof(dedup_hash, zk_proof);
    if (!proofValid) throw schemaError(400, "ZK proof verification failed", "zk_proof_invalid");

    const registeredAt = nowMs();
    const founding = false;

    const txBody = {
      tx_type: TX_TYPES.REGISTER_IDENTITY, timestamp: registeredAt,
      data: {
        // ── Server-derived / tx-level fields ──────────────────────
        tip_id: tipId,
        founding,
        // ── Signed canonical fields (mirror canonicalPayload so
        //    commit-handler can replay buildSigningPayload(d))
        algorithm: canonicalPayload.algorithm,
        biometric_commit: canonicalPayload.biometric_commit,
        creator_name: canonicalPayload.creator_name,
        dedup_hash: canonicalPayload.dedup_hash,
        public_key: canonicalPayload.public_key,
        region: canonicalPayload.region,
        tip_id_type: canonicalPayload.tip_id_type,
        verification_tier: canonicalPayload.verification_tier,
        vp_id: canonicalPayload.vp_id,
        zk_proof: canonicalPayload.zk_proof,
        // Organization-only, absent on persons. buildSignedPayload strips it
        // when unset, so identities without it hash exactly as before.
        ...(canonicalPayload.org_type ? { org_type: canonicalPayload.org_type } : {}),
        ...(canonicalPayload.org_id_basis ? { org_id_basis: canonicalPayload.org_id_basis } : {}),
      },
      // GH #51 — VP signature lives at tx.signature (unified storage).
      signature: vp_signature,
    };
    const signedTx = withTxId(txBody, dag);

    const validation = validateTransaction(signedTx, dag, {});
    if (!validation.valid) throw schemaError(400, validation.errors, "tx_validation_failed");

    submitTx(signedTx);
    log.info(`Identity proposed: ${tipId} (type: ${canonicalPayload.tip_id_type}, tier: ${canonicalPayload.verification_tier}, vp: ${vp_id})`);

    // Note: direct dag.saveIdentity / addDedupHash / setScore happen in
    // commit-handler when the tx commits via consensus. API returns 202-style
    // "proposed" so client knows to expect async finalization.
    return {
      tip_id: tipId, public_key, tx_id: signedTx.tx_id,
      tip_id_type: canonicalPayload.tip_id_type,
      score: SCORE.INITIAL_IDENTITY, registered_at: registeredAt,
      confirmation: "proposed",
      ...(canonicalPayload.creator_name ? { creator_name: canonicalPayload.creator_name } : {}),
    };
  }

  // Search by name or TIP-ID, for the roster invite box and the vault's share box.
  // Indexed (services/name-index.js): a lookup is O(log n) plus at most SEARCH_SCAN index reads and
  // the identity records of those reads (from memory), however many identities exist.
  // Public fields only (creator_name is on-chain data, and only there when its owner published it).
  // A name matches when each word of the query starts a word of the name, in any order:
  // "smi jo" finds "John Smith". Words inside a word ("ohn") do not match: it keeps lookups
  // bounded and makes listing everyone harder.
  //
  // Three indexes: every name word, whole-name keys ("john smith", "smith john"), and the TIP-ID.
  // They are built away from requests: at once for a small network, otherwise in slices between
  // other work, while search answers 503 for those seconds. A save goes to the index at once
  // through dag.onIdentitySaved; a timer rebuilds a fresh index if the count ever drifts
  // (rows a snapshot sync removed), so no request ever pays for a rebuild.
  const idKey = (tipId) => String(tipId).replace(/^tip:\/\/id\//, "").toLowerCase();
  let ix = null;               // { words, phrases, ids } in use
  let building = null;         // set of ids saved while a build runs
  let again = false;           // a reset came in during a build: build once more after it
  function freshIndex() { return { words: new PrefixIndex(), phrases: new PrefixIndex(), ids: new PrefixIndex() }; }
  function put(into, rec) {
    into.words.set(rec.tip_id, nameTokens(rec.creator_name));
    into.phrases.set(rec.tip_id, nameKeys(rec.creator_name));
    into.ids.set(rec.tip_id, [idKey(rec.tip_id)]);
  }
  function indexOne(tipId) {
    if (building) building.add(tipId);
    if (!ix || !tipId) return;
    const rec = dag.getIdentity(tipId);
    if (rec) put(ix, rec); else { ix.words.delete(tipId); ix.phrases.delete(tipId); ix.ids.delete(tipId); }
  }
  function build() {
    if (building) { again = true; return; }
    building = new Set();
    const all = dag.getAllIdentities(), next = freshIndex();
    const finish = () => { ix = next; const touched = building; building = null; for (const t of touched) indexOne(t); if (again) { again = false; build(); } };
    if (all.length <= SEARCH_SYNC_BUILD) { for (const rec of all) put(next, rec); finish(); return; }
    let i = 0;
    const step = () => { const end = Math.min(all.length, i + SEARCH_BUILD_SLICE); for (; i < end; i++) put(next, all[i]); if (i < all.length) setImmediate(step); else finish(); };
    setImmediate(step);
  }
  if (typeof dag.onIdentitySaved === "function") dag.onIdentitySaved((tipId) => indexOne(tipId));
  if (typeof dag.onIdentitiesReset === "function") dag.onIdentitiesReset(() => build());
  build();
  const drift = setInterval(() => { try { if (ix && !building && ix.ids.size !== dag.identityCount()) build(); } catch { /* checked again next time */ } }, SEARCH_DRIFT_CHECK_MS);
  if (drift.unref) drift.unref();

  function search(query = {}) {
    const q = String(query.q || "").trim();
    if (q.length < SEARCH_MIN_QUERY) {
      throw { status: 400, error: `q must be at least ${SEARCH_MIN_QUERY} characters`, code: "query_too_short" };
    }
    const type = query.type ? String(query.type) : TIP_ID_TYPES.PERSONAL;
    if (type !== "any" && !TIP_ID_TYPE_VALUES.includes(type)) {
      throw { status: 400, error: `type must be one of ${[...TIP_ID_TYPE_VALUES, "any"].join(", ")}`, code: "type_invalid" };
    }
    let limit = SEARCH_DEFAULT_LIMIT;
    if (query.limit !== undefined) {
      const n = Number(query.limit);
      if (!Number.isInteger(n) || n < 1 || n > SEARCH_MAX_LIMIT) {
        throw { status: 400, error: `limit must be an integer between 1 and ${SEARCH_MAX_LIMIT}`, code: "limit_invalid" };
      }
      limit = n;
    }
    if (!ix) throw { status: 503, error: "Search is starting. Try again in a few seconds.", code: "search_warming_up" };
    const idNeedle = idKey(q.toLowerCase());
    const words = nameTokens(q);
    const full = words.join(" ");
    const found = new Map();   // tipId -> { rank, rec }
    const consider = (tipId, rank, known) => {
      const prev = found.get(tipId); if (prev && prev.rank <= rank) return;
      const rec = known ?? dag.getIdentity(tipId);
      if (!rec || rec.status !== "active" || dag.isRevoked(tipId)) return;
      if (type !== "any" && (rec.tip_id_type || TIP_ID_TYPES.PERSONAL) !== type) return;
      found.set(tipId, { rank, rec });
    };
    // TIP-ID: exact first, then by prefix.
    if (/^[a-z]{2}-[0-9a-f]{1,16}$/.test(idNeedle)) {
      for (const hit of ix.ids.prefix(idNeedle, SEARCH_SCAN)) consider(hit.id, hit.key === idNeedle ? 0 : 1);
    }
    if (words.length) {
      // Whole name first ("john smith", "smith john", or the start of either): the exact person
      // even when millions share one of the words.
      for (const hit of ix.phrases.prefix(full, SEARCH_SCAN)) consider(hit.id, hit.key === full ? 2 : 3);
      // Then word by word, starting from the word with the fewest matches.
      const usable = words.filter((w) => Array.from(w).length >= 2);
      if (usable.length && found.size < limit) {
        const lead = usable.map((w) => ({ w, n: ix.words.count(w) })).sort((a, b) => a.n - b.n)[0].w;
        for (const hit of ix.words.prefix(lead, SEARCH_SCAN)) {
          if (found.has(hit.id)) continue;
          const rec = dag.getIdentity(hit.id); if (!rec) continue;
          const have = nameTokens(rec.creator_name);
          if (!words.every((w) => have.some((t) => t.startsWith(w)))) continue;
          consider(hit.id, have.includes(lead) ? 4 : 5, rec);
        }
      }
    }
    const ranked = [...found.values()];
    ranked.sort((a, b) => a.rank - b.rank || a.rec.tip_id.localeCompare(b.rec.tip_id));
    return {
      query: q,
      results: ranked.slice(0, limit).map(({ rec }) => {
        const scoreData = scoring.getScore(rec.tip_id);
        return {
          tip_id: rec.tip_id,
          creator_name: rec.creator_name || null,
          tip_id_type: rec.tip_id_type || TIP_ID_TYPES.PERSONAL,
          region: rec.region,
          score: scoreData.score,
          tier: scoreData.tier.name,
          orgs: orgsOf(rec.tip_id),
        };
      }),
    };
  }
  // The organizations a person is an active member of (their Team roster), at most three, with
  // the organization's published name: an indexed lookup by member, so it adds little to a search.
  function orgsOf(tipId) {
    const out = [];
    for (const m of roster.activeMemberships(dag, tipId)) {
      const org = dag.getIdentity(m.org_tip_id);
      if (!org || org.status !== "active" || dag.isRevoked(org.tip_id) || out.some((o) => o.tip_id === org.tip_id)) continue;
      out.push({ tip_id: org.tip_id, name: org.creator_name || null });
    }
    return out.sort((a, b) => String(a.name ?? "~").localeCompare(String(b.name ?? "~")) || a.tip_id.localeCompare(b.tip_id)).slice(0, 3);
  }

  function resolve(tipId) {
    const rec = dag.getIdentity(tipId);
    if (!rec) throw { status: 404, error: "TIP-ID not found" };

    const scoreData = scoring.getScore(tipId);
    const content = dag.getContentByAuthor(tipId);
    const revoked = dag.isRevoked(tipId);
    const tx = rec.tx_id ? dag.getTx(rec.tx_id) : null;
    const txValid = tx ? verifyTxId(tx) : false;

    return {
      tip_id: rec.tip_id, region: rec.region, public_key: rec.public_key,
      vp_id: rec.vp_id, verification_tier: rec.verification_tier, founding: rec.founding,
      status: revoked ? "revoked" : rec.status, score: scoreData.score,
      tier: scoreData.tier.name, tier_color: scoreData.tier.color,
      content_count: content.length, bylined_count: dag.getContentBylined(tipId).length,
      registered_at: rec.registered_at,
      creator_name: rec.creator_name || null,
      tip_id_type: rec.tip_id_type || TIP_ID_TYPES.PERSONAL,
      org_type: rec.org_type || null,
      org_id_basis: orgIdBasisOf(rec),
      ..._rosterSummary(rec),
      verification: { tx_exists: !!tx, tx_id_valid: txValid, on_dag: true },
    };
  }

  // Orgs report seat usage; people report the orgs they are active in.
  function _rosterSummary(rec) {
    const type = rec.tip_id_type || TIP_ID_TYPES.PERSONAL;
    if (type === TIP_ID_TYPES.ORGANIZATION) {
      return {
        members: {
          active: roster.activeMembers(dag, rec.tip_id).length,
          limit: Math.min(
            seatAllowance ? seatAllowance.peek(rec.tip_id).limit : ORG_MEMBERS.FREE_MEMBER_LIMIT,
            roster.memberLimit(dag, rec.tip_id, nowMs())),
        },
      };
    }
    return { member_of: roster.activeMemberships(dag, rec.tip_id).map(r => r.org_tip_id) };
  }

  // Ownership-proof: client signs the canonical payload { challenge, tip_id }
  // (alphabetical key order, SHAKE-256 → ASCII-hex bytes → ML-DSA-65) —
  // same canonical-payload pattern the rest of the protocol uses.
  //
  // Binding `tip_id` into the signed bytes prevents a signature from being
  // replayed against a different TIP-ID (the old raw-challenge signing
  // had no such binding — a captured signature was valid for any TIP-ID
  // sharing the public key).
  function verifyOwnership(body) {
    validate(body, { tip_id: { required: true }, challenge: { required: true }, signature: { required: true } });
    const { tip_id, challenge, signature } = body;

    const identity = dag.getIdentity(tip_id);
    if (!identity) throw schemaError(404, "TIP-ID not found", "tip_id_not_found");
    if (dag.isRevoked(tip_id)) throw schemaError(403, "TIP-ID is revoked", "tip_id_revoked");

    const canonicalPayload = { challenge, tip_id };
    const valid = verifyPayload(canonicalPayload, signature, identity.public_key);
    if (!valid) throw schemaError(403, "Signature verification failed — you do not own this TIP-ID", "signature_invalid");

    const scoreData = scoring.getScore(tip_id);
    return {
      verified: true,
      tip_id,
      tip_id_type: identity.tip_id_type || "personal",
      verification_tier: identity.verification_tier || "T1",
      region: identity.region || "US",
      vp_id: identity.vp_id || null,
      founding: !!identity.founding,
      creator_name: identity.creator_name || null,
      score: scoreData.score,
      tier: scoreData.tier.name,
      status: identity.status,
    };
  }

  function getScore(tipId) {
    const rec = dag.getIdentity(tipId);
    if (!rec) throw { status: 404, error: "TIP-ID not found" };

    const { score, tier, offense_count } = scoring.getScore(tipId);
    const displayMode = rec.score_display_mode || "TIER_ONLY";

    return {
      tip_id: tipId, tier: tier.name, tier_label: tier.label, tier_color: tier.color,
      verified_since: rec.registered_at, content_count: dag.getContentByAuthor(tipId).length,
      status: dag.isRevoked(tipId) ? "revoked" : rec.status,
      creator_name: rec.creator_name || null,
      ...(displayMode === "FULL_PUBLIC" ? { score, offense_count } : {}),
    };
  }

  function getHistory(tipId) {
    const rec = dag.getIdentity(tipId);
    if (!rec) throw { status: 404, error: "TIP-ID not found" };

    const { score, tier, offense_count, history } = scoring.computeScore(tipId);
    return {
      tip_id: tipId, creator_name: rec.creator_name || null,
      score, tier: tier.name, offense_count, history,
    };
  }

  // Full per-identity activity feed: every tx where tipId played any
  // role (subject, author, verifier, disputer, juror, appellant) as
  // attributed by tx-attribution.subjectTipId. Distinct from getHistory()
  // which returns only score-affecting txs filtered through
  // `scoreTargetTipId` (narrower — only tip_id || author_tip_id).
  //
  // ?include=committed,pending,rejected merges in still-pending and
  // dropped txs from the mempool + tx_rejections tables so the UI can
  // show one consolidated "what happened to my submissions" view.
  // Default = committed only for back-compat.
  function getActivity(tipId, query = {}) {
    const rec = dag.getIdentity(tipId);
    if (!rec) throw { status: 404, error: "TIP-ID not found" };

    const { limit, before, types, include } = parseActivityQuery(query);
    const beforeMs = before ? before : null;
    const inWindow = (ts) => beforeMs == null || ts < beforeMs;
    const typeAllowed = (t) => !types || types.has(t);

    // Collect items from each requested stream. Each item carries its
    // lifecycle status so the UI can render appropriately.
    const items = [];

    if (include.has("committed")) {
      for (const tx of dag.getTxsBySubject(tipId)) {
        if (!typeAllowed(tx.tx_type)) continue;
        if (!inWindow(tx.timestamp)) continue;
        items.push(projectActivityItem(tx, tipId, "committed"));
      }
    }

    if (include.has("pending") && typeof dag.getMempoolTxsByTipId === "function") {
      for (const tx of dag.getMempoolTxsByTipId(tipId)) {
        if (!typeAllowed(tx.tx_type)) continue;
        if (!inWindow(tx.timestamp)) continue;
        items.push(projectActivityItem(tx, tipId, "pending"));
      }
    }

    if (include.has("rejected") && typeof dag.getTxRejectionsByTipId === "function") {
      for (const row of dag.getTxRejectionsByTipId(tipId)) {
        if (!typeAllowed(row.tx_type)) continue;
        // Rejected rows carry their own timestamp surrogate
        // (rejected_at_ms). Use the original tx timestamp when the
        // body is preserved (typical case); fall back to rejection
        // wall-clock so the entry still slots into the timeline.
        const tx = row.tx_data || { tx_id: row.tx_id, tx_type: row.tx_type, timestamp: row.rejected_at_ms, data: {} };
        if (!inWindow(tx.timestamp)) continue;
        items.push(projectActivityItem(tx, tipId, "rejected", {
          reason: row.reason,
          reason_detail: row.reason_detail,
          rejected_at: row.rejected_at_ms,
          rejected_at_round: row.rejected_at_round,
        }));
      }
    }

    // Canonical activity order — strict reverse-chronological:
    //   1. timestamp DESC                  — newer batch on top
    //   2. SCORE_UPDATE before anchor       — within a same-batch tie, the
    //                                         side-effect shows above its
    //                                         trigger because it's the
    //                                         logically-latest event in the
    //                                         causal chain ("latest on top"
    //                                         applies uniformly)
    //   3. tx_id DESC                       — final deterministic tie-break,
    //                                         stable across calls
    // Same rule mirrored in MemoryStore.getTxsBySubject and the SQL
    // ORDER BY — single source of truth.
    items.sort((a, b) => {
      // Coerce — see MemoryStore.getTxsBySubject. PG returns bigint as
      // string by default; mixed-type subtraction yields NaN which V8
      // treats as "don't swap" and the feed drifts out of order.
      const d = Number(b.timestamp) - Number(a.timestamp);
      if (d !== 0) return d;
      const ap = a.tx_type === "SCORE_UPDATE" ? 0 : 1;
      const bp = b.tx_type === "SCORE_UPDATE" ? 0 : 1;
      if (ap !== bp) return ap - bp;
      return a.tx_id < b.tx_id ? 1 : -1;
    });

    const total = items.length;
    const page = items.slice(0, limit);
    const nextCursor = page.length === limit && total > limit
      ? page[page.length - 1].timestamp
      : null;

    return {
      tip_id: tipId,
      creator_name: rec.creator_name || null,
      total,
      count: page.length,
      next_cursor: nextCursor,
      items: page,
    };
  }

  // GH #60 — public hash→tip_id lookup. Used by VP backends + FE clients
  // to decide between registration and recovery flows when the user
  // re-presents the same gov-id-derived dedup_hash. The dedup_hash is
  // already public on-chain (carried in REGISTER_IDENTITY tx.data), so
  // exposing it as an indexed lookup leaks no additional information.
  function findByDedupHash(dedupHash) {
    if (typeof dedupHash !== "string" || dedupHash.length === 0) {
      throw { status: 400, error: "dedup_hash is required" };
    }
    const rec = typeof dag.getDedupRegistration === "function" ? dag.getDedupRegistration(dedupHash) : null;
    if (!rec || !rec.tip_id) throw { status: 404, error: "no identity registered for this dedup_hash" };
    const identity = dag.getIdentity(rec.tip_id);
    if (!identity) throw { status: 404, error: "identity row missing for dedup_hash" };
    return {
      tip_id: identity.tip_id,
      vp_id: identity.vp_id,
      region: identity.region,
      verification_tier: identity.verification_tier,
      registered_at: identity.registered_at,
      status: dag.isRevoked(identity.tip_id) ? "revoked" : identity.status,
    };
  }

  async function linkPlatform({ tipId, platform, profileUrl, claimSignature, claimedAt, vpId, vpOauthSignature, vpOauthHandle, vpOauthVerifiedAt }) {
    // Schema owns every request-time check (shape, allowlist, URL pattern,
    // claim age, OAuth gate, identity / active-link / mempool state, user
    // claim signature, VP OAuth proof). Service handles only IO + tx build.
    const body = {
      tip_id: tipId, platform, profile_url: profileUrl,
      claim_signature: claimSignature, claimed_at: claimedAt,
      vp_id: vpId,
      vp_oauth_signature: vpOauthSignature,
      vp_oauth_handle: vpOauthHandle,
      vp_oauth_verified_at: vpOauthVerifiedAt,
    };
    linkPlatformSchema.validateRequest(body, { dag, urlTipId: tipId });

    const existingLinkTxs = dag.getTxsByTipId(tipId).filter(t => t.tx_type === TX_TYPES.LINK_PLATFORM);
    // Re-link after UNLINK is allowed but never earns another bonus. Cap
    // is per unique platform ever linked (re-links don't consume a slot).
    const isRelink = existingLinkTxs.some(t => t.data?.platform === platform);
    const uniqueLinkedPlatforms = new Set(existingLinkTxs.map(t => t.data?.platform));

    // Handle source depends on path:
    //   OAuth path → VP attestation supplies it (vp_oauth_handle)
    //   Bio path   → bioFetcher extracts from URL / scraped bio
    let handle;
    if (vpOauthSignature && vpId) {
      handle = vpOauthHandle ?? null;
      log.info(`VP OAuth verified: ${tipId} -> ${platform} (handle: ${handle ?? "null"}) via VP ${vpId}`);
    } else {
      ({ handle } = await bioFetcher.verifyBio({ tipId, profileUrl, platform }));
    }

    const verifiedAt = nowMs();
    // User's claim sig rides as a SUBJECT cosignature per the unified
    // pattern (BIND_DOMAIN, link-platform schema getCosignatureContract).
    const txData = {
      tip_id: tipId,
      platform,
      profile_url: profileUrl,
      handle: handle ?? null,
      claimed_at: claimedAt,
      verified_at: verifiedAt,
      node_id: config.nodeRegisteredId || config.nodeId,
      cosignatures: sortCosignatures([{
        signer_kind: SIGNED_BY_KIND.SUBJECT,
        signer_ref:  tipId,
        signature:   claimSignature,
      }]),
    };
    if (vpOauthSignature && vpId) {
      txData.vp_id = vpId;
      txData.vp_oauth_signature = vpOauthSignature;
      txData.vp_oauth_verified_at = vpOauthVerifiedAt;
    }

    const canonicalPayload = linkPlatformSchema.buildSigningPayload(txData);

    const nodePrivKey = config.nodePrivateKey;
    if (!nodePrivKey) throw schemaError(500, "Node private key not configured", "node_key_missing");
    const nodeSig = linkPlatformSchema.sign(canonicalPayload, nodePrivKey);

    const linkTx = withTxId({
      tx_type: TX_TYPES.LINK_PLATFORM,
      timestamp: verifiedAt,
      signature: nodeSig,
      data: txData,
    }, dag);

    const validation = validateTransaction(linkTx, dag, { skipPrevCheck: true });
    if (!validation.valid) {
      throw schemaError(400, validation.errors.join("; "), "tx_validation_failed");
    }

    submitTx(linkTx);

    // Score bonus is now applied inline at consensus commit time via
    // applyScoreEffect's LINK_PLATFORM case (issue #86 Option A).
    // No separate SCORE_UPDATE is emitted — per-platform uniqueness and
    // cap enforcement are structural on (tip_id, platform), closing both
    // reason-string-spoofing and phantom-platform attacks.
    const scoreDelta = !isRelink && uniqueLinkedPlatforms.size < SOCIAL_LINK.MAX_SOCIAL_ACCOUNTS
      ? SOCIAL_LINK.SOCIAL_LINK_BONUS
      : 0;
    const scoreTxId = null;

    log.info(`Social account linked: ${tipId} -> ${platform} (${handle || "no-handle"})${scoreDelta > 0 ? "" : " [no bonus - cap reached]"}`);
    return {
      tip_id: tipId, platform, handle: handle ?? null,
      tx_id: linkTx.tx_id, score_tx_id: scoreTxId,
      score_delta: scoreDelta,
      profile_url: profileUrl,
      verified_at: verifiedAt,
      confirmation: "proposed",
    };
  }

  function getPlatformLinks(tipId) {
    const links = dag.getPlatformLinksByTipId(tipId) || [];
    return { tip_id: tipId, platform_links: links };
  }

  async function unlinkPlatform({ tipId, platform, linkTxId, signature, claimedAt }) {
    // SUBJECT-signed: the user signs the canonical 4-field body
    // client-side and the resulting signature becomes tx.signature
    // directly. Service is a thin relay — no node attestation, no
    // cosignatures. Same shape as UPDATE_PROFILE.
    const body = {
      tip_id: tipId, platform, link_tx_id: linkTxId,
      signature, claimed_at: claimedAt,
    };
    unlinkPlatformSchema.validateRequest(body, { dag, urlTipId: tipId });

    const timestamp = nowMs();
    const unlinkTx = withTxId({
      tx_type: TX_TYPES.UNLINK_PLATFORM,
      timestamp,
      data: {
        tip_id: tipId,
        platform,
        link_tx_id: linkTxId,
        claimed_at: claimedAt,
      },
      signature,
    }, dag);

    const validation = validateTransaction(unlinkTx, dag, { skipPrevCheck: true });
    if (!validation.valid) {
      throw schemaError(400, validation.errors.join("; "), "tx_validation_failed");
    }

    submitTx(unlinkTx);

    log.info(`Social account unlinked: ${tipId} -> ${platform}`);
    return {
      tip_id: tipId,
      platform,
      tx_id: unlinkTx.tx_id,
      unlinked_at: timestamp,
      confirmation: "proposed",
    };
  }

  // A lab_issued org's real registry number: VP-signed, org-cosigned, same TIP-ID.
  async function attachRegistry(tipId, body) {
    orgRegistryAttachedSchema.validateRequest(body, {
      dag, urlTipId: tipId, now: nowMs(),
      labIssuedOrgsActivationMs: config ? config.labIssuedOrgsActivationMs : undefined,
    });
    const payload = orgRegistryAttachedSchema.buildSigningPayload(body);
    if (!(await verifyDedupProof(payload.dedup_hash, payload.zk_proof))) {
      throw schemaError(400, "ZK proof verification failed", "zk_proof_invalid");
    }

    const tx = withTxId({
      tx_type: TX_TYPES.ORG_REGISTRY_ATTACHED,
      timestamp: nowMs(),
      data: {
        ...payload,
        cosignatures: sortCosignatures([
          { signer_kind: SIGNED_BY_KIND.SUBJECT, signer_ref: tipId, signature: body.org_signature },
        ]),
      },
      signature: body.vp_signature,
    }, dag);
    const validation = validateTransaction(tx, dag, {});
    if (!validation.valid) throw schemaError(400, validation.errors, "tx_validation_failed");

    submitTx(tx);
    log.info(`Registry number proposed for lab_issued org ${tipId} (vp: ${payload.vp_id})`);
    return { tip_id: tipId, tx_id: tx.tx_id, confirmation: "proposed" };
  }

  return { register, resolve, search, verifyOwnership, getScore, getHistory, getActivity, findByDedupHash, linkPlatform, unlinkPlatform, getPlatformLinks, attachRegistry };
}

module.exports = { createIdentityService };
