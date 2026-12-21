/**
 * @file @tip-protocol/node/src/schemas/content-register.js
 * @description Canonical signing schema for `REGISTER_CONTENT` —
 * implements CNA-2.2 from docs/CONTENT_SIGNING.md.
 *
 * Single source of truth for what the canonical 9-field signed payload
 * looks like. Both content-service.register (API time) and
 * commit-handler (consensus replay) import this module — the field
 * list, default-fill rules, and verifier all live here.
 *
 * Spec: docs/CONTENT_SIGNING.md (full reference). Quick summary of the
 * 8 signed fields:
 *
 *   attribution_mode  string,  default "self" (enum: self/employed/hosted)
 *   authors[]         array,   ≥1 entry, each entry exactly 5 keys
 *   cna_version       string,  literal "CNA-2.2" (current); whitelisted versions accepted at verify
 *   content_hash      string,  required (no default)
 *   extras            object,  default {}
 *   origin_code       string,  required (no default), uppercased
 *   parent_url        string,  OPTIONAL (strip rule: bound only when present)
 *   registered_urls   string[],default [], index 0 = canonical / primary URL
 *   signer_tip_id     string,  required (no default)
 *
 * NOTE: `signer_type` was previously signed but was dropped — the
 * signer's type is already on the identity record (DAG-resident),
 * not asserted per-message. See docs/CONTENT_SIGNING.md change log.
 *
 * Every field is always present in the canonical payload; default
 * values fill in for omitted optionals. Reject-on-extra: the builder
 * picks exactly these 8 fields and ignores any extras at the top level
 * (client junk doesn't get bound to the signature).
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const zlib = require("zlib");
const web = require("tip-content-fingerprint/src/web");
const {
  payloadHashHex, signPayload, verifyPayload, schemaError, canonicalJson, assertBounded,
} = require("./_common");

// content.media_canonical_hash is varchar(64); a client-supplied value that
// overflows it is accepted into memory and refused by the DB, which fail-stops
// the node. Enforced on both the API and gossip paths.
const MCH_SPEC = Object.freeze({
  field: "media_canonical_hash", max: 64,
  pattern: /^[0-9a-f]{64}$/, describe: "a 64-char lowercase hex string",
});
const {
  TX_TYPES, ORIGIN, CNA_VERSIONS, CNA22_AUTHOR_KEYS, MAX_AUTHORS_PER_POST, TIP_ID_TYPES, ORG_MEMBER_ROLES,
  AUTHOR_EXTRA_ROLES, ATTRIBUTION_MODES, ATTRIBUTION_MODE_VALUES,
  SIGNATURE_SCOPE, SIGNED_BY_KIND, TIP_ID_FIELDS,
  PERCEPTUAL_FINGERPRINT_KINDS, PERCEPTUAL_FINGERPRINT_KIND_VALUES, PERCEPTUAL_FINGERPRINT_MAX_COMPONENTS,
  PERCEPTUAL_FINGERPRINTS_PROFILE, PERCEPTUAL_FINGERPRINTS_ENCODINGS, TEXT_LSH, DOCUMENT_FINGERPRINT, WEB_PAGE_FINGERPRINT,
} = require("../../../shared/constants");
const { shake256 } = require("../../../shared/crypto");
const { nowMs } = require("../../../shared/time");
const roster = require("./_org-members");
const { validateContentSize } = require("../middleware/validate");
const { DOCUMENT_MIME_VALUES } = require("../../../shared/constants");

const MEDIA_MIME_RE = /^(image|audio|video)\/[a-z0-9.+\-]+$/i;
const DOCUMENT_MIME_SET = new Set(DOCUMENT_MIME_VALUES);

const TX_TYPE = TX_TYPES.REGISTER_CONTENT;
// GH #51 — unified signature storage. The signer (`signer_tip_id` —
// the author or attributed publisher under CNA-2.2) signs the
// canonical 8-field payload returned by buildSigningPayload.
const SIGNATURE_SCOPE_VALUE = SIGNATURE_SCOPE.BODY;
const SIGNED_BY = SIGNED_BY_KIND.SUBJECT;
const SUBJECT_TIP_ID_FIELD = TIP_ID_FIELDS.SIGNER_TIP_ID;
// `current` is the CNA version new submissions are signed under;
// `versions` is the full whitelist of historically-released CNA
// versions that verification must accept (replay correctness — old
// committed txs keep verifying forever).
const CURRENT_CNA_VERSION = CNA_VERSIONS.REGISTER_CONTENT.current;
const SUPPORTED_CNA_VERSIONS = CNA_VERSIONS.REGISTER_CONTENT.versions;
const ORIGIN_CODES = Object.keys(ORIGIN);
const AUTHOR_KEYS = CNA22_AUTHOR_KEYS;

/**
 * Walk authors[] and reject if any author's tip_id is not registered
 * on the DAG. Internal helper — used by both validateRequest (API
 * time) and verifyTx (consensus replay) so the predicate is identical
 * in both code paths.
 */
function _checkAuthorsRegistered(authors, dag) {
  for (const a of authors) {
    const identity = dag.getIdentity(a.tip_id);
    if (!identity) {
      throw schemaError(412, `Author TIP-ID not registered on DAG: ${a.tip_id}`, "author_not_registered");
    }
    // Strict cross-check: the per-author tip_id_type claim in the
    // signed payload MUST match the type on the DAG identity row.
    // Catches misattribution (e.g., claiming an org TIP-ID as a
    // personal byline). identity.tip_id_type defaults to "personal"
    // for any pre-tip_id_type-field identity (back-compat default
    // applied at DB level too).
    const claimedType = a.tip_id_type || "personal";
    const actualType = identity.tip_id_type || "personal";
    if (claimedType !== actualType) {
      throw schemaError(
        412,
        `Author tip_id_type mismatch for ${a.tip_id}: payload claims "${claimedType}", DAG identity is "${actualType}"`,
        "author_tip_id_type_mismatch",
      );
    }
  }
}

/**
 * Roster gate, behind the same activation epoch as the roster tx types:
 * at most MAX_AUTHORS_PER_POST authors, and an organization may attribute
 * content only to itself or to its active members. `atMs` is the API clock
 * at submit and the frozen tx.timestamp at commit.
 */
function _checkAuthorRoster(signerTipId, authors, dag, atMs, opts) {
  if (!roster.checkActive(atMs, opts).ok) return;
  if (authors.length > MAX_AUTHORS_PER_POST) {
    throw schemaError(400, `authors[] may have at most ${MAX_AUTHORS_PER_POST} entries`, "authors_too_many");
  }
  // An organization is an author only of what it signs itself: nobody
  // attributes content to another org, and an org never lists one. A
  // revoked identity cannot be attributed either (a revoked member keeps
  // its roster row, so this is what retires it as an author).
  for (const a of authors) {
    // `signed` / `co_signed` claim a co-signature in the envelope; none can
    // be supplied yet, so the claim is always false and must not be recorded.
    if (a.signed === true || a.key_mode === "co_signed") {
      throw schemaError(400, `Author ${a.tip_id} is marked as co-signed but no co-signature is attached. Update the TIP extension to the latest version and try again.`, "author_cosignature_missing");
    }
    if (typeof dag.isRevoked === "function" && dag.isRevoked(a.tip_id)) {
      throw schemaError(412, `Author ${a.tip_id} is revoked`, "invalid_author");
    }
    if (a.tip_id === signerTipId) continue;
    const author = dag.getIdentity(a.tip_id);
    if ((author?.tip_id_type || TIP_ID_TYPES.PERSONAL) === TIP_ID_TYPES.ORGANIZATION) {
      throw schemaError(412, `Author ${a.tip_id} is an organization and not the signer`, "invalid_author");
    }
  }
  const signer = dag.getIdentity(signerTipId);
  if ((signer?.tip_id_type || TIP_ID_TYPES.PERSONAL) !== TIP_ID_TYPES.ORGANIZATION) return;
  if (typeof dag.getOrgMembersByOrg !== "function") return;
  for (const a of authors) {
    if (a.tip_id === signerTipId) continue;
    const membership = roster.activeMembership(dag, signerTipId, a.tip_id);
    if (!membership) {
      throw schemaError(412, `Author ${a.tip_id} is not a member of ${signerTipId}`, "invalid_author");
    }
    // A member's signed role is what they did for this post, chosen at publish
    // time from the roster vocabulary; it need not match their team title.
    const role = typeof a.role === "string" ? a.role : "contributor";
    if (!ORG_MEMBER_ROLES.includes(role)) {
      throw schemaError(412, `Author ${a.tip_id} role must be one of ${ORG_MEMBER_ROLES.join(", ")}`, "author_role_invalid");
    }
  }
}

/**
 * A person's further roles on the post (`extra_roles`, normalized entries),
 * accepted from AUTHOR_EXTRA_ROLES.ACTIVATION_MS. `role` must be a roster role;
 * the extras are 1 to MAX other roster roles, each once, in ORG_MEMBER_ROLES
 * order, so one set of roles has exactly one signed form. `atMs` is the API
 * clock at submit and the round's certificate time at commit.
 */
function _checkExtraRoles(authors, atMs, opts = {}) {
  const listed = authors.filter((a) => a.extra_roles !== undefined);
  if (listed.length === 0) return;
  const opensAt = Number.isFinite(opts.authorExtraRolesActivationMs)
    ? opts.authorExtraRolesActivationMs : AUTHOR_EXTRA_ROLES.ACTIVATION_MS;
  if (!(atMs >= opensAt)) {
    throw schemaError(409, "More than one role per author is not accepted yet", "author_extra_roles_not_open");
  }
  for (const a of listed) {
    const pos = a.extra_roles.map((r) => ORG_MEMBER_ROLES.indexOf(r));
    const inOrder = pos.every((p, i) => p >= 0 && (i === 0 || p > pos[i - 1]));
    if (!ORG_MEMBER_ROLES.includes(a.role) || pos.length === 0 || pos.length > AUTHOR_EXTRA_ROLES.MAX
      || !inOrder || a.extra_roles.includes(a.role)) {
      throw schemaError(
        400,
        `Author ${a.tip_id}: extra_roles must list 1 to ${AUTHOR_EXTRA_ROLES.MAX} roles other than role, each once, in this order: ${ORG_MEMBER_ROLES.join(", ")}`,
        "author_extra_roles_invalid",
      );
    }
  }
}

/**
 * Commit-time author check (consensus replay). The signer's signature is
 * verified by the unified dispatcher; this re-runs the DAG presence, type
 * and roster predicates on the frozen tx.timestamp. A gossiped tx never
 * passes validateRequest, so this is the only place they bind.
 */
function verifyAuthors(tx, dag, opts = {}) {
  const d = tx.data || {};
  // Only a tx that carries extra_roles is normalized here, so replay of every
  // older tx is unchanged.
  if (Array.isArray(d.authors) && d.authors.some((a) => a && a.extra_roles != null)) {
    try {
      _checkExtraRoles(d.authors.map(_normalizeAuthor), Number.isFinite(opts.atMs) ? opts.atMs : tx.timestamp, opts);
    } catch (err) {
      if (err && err.status) return { ok: false, status: err.status, error: err.error, code: err.code };
      throw err;
    }
  }
  if (!roster.checkActive(tx.timestamp, opts).ok) return { ok: true };
  try {
    const authors = (Array.isArray(d.authors) ? d.authors : []).map(_normalizeAuthor);
    _checkAuthorsRegistered(authors, dag);
    _checkAuthorRoster(d.signer_tip_id, authors, dag, tx.timestamp, opts);
  } catch (err) {
    if (err && err.status) return { ok: false, status: err.status, error: err.error, code: err.code };
    throw err;
  }
  return { ok: true };
}

/**
 * Canonical-form validation for a single signed URL field (<=2048 chars,
 * http(s), no #fragment, already canonical). Shared by every URL-bearing
 * signed field so their accept/reject predicate can't drift.
 */
function validateCanonicalUrl(u, fieldName) {
  const code = `${fieldName}_invalid`;
  if (typeof u !== "string" || u.length > 2048) {
    throw schemaError(400, `${fieldName} entries must be strings of at most 2048 chars`, code);
  }
  let parsed;
  try { parsed = new URL(u); } catch {
    throw schemaError(400, `${fieldName} entry is not a valid URL: ${u}`, code);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw schemaError(400, `${fieldName} entries must be http(s) URLs`, code);
  }
  if (parsed.hash !== "") {
    throw schemaError(400, `${fieldName} entries must not carry a #fragment: ${u}`, code);
  }
  if (u !== parsed.href) {
    throw schemaError(400, `${fieldName} entry is not canonical (expected ${parsed.href}): ${u}`, code);
  }
}

/**
 * Per-entry canonical validation for registered_urls (<=16, canonical http(s),
 * no #fragment). Shared so REGISTER_CONTENT and UPDATE_REGISTERED_URLS agree.
 */
function validateRegisteredUrls(urls) {
  if (!Array.isArray(urls)) {
    throw schemaError(400, "registered_urls must be an array of strings", "registered_urls_invalid");
  }
  if (urls.length > 16) {
    throw schemaError(400, "registered_urls: at most 16 entries", "registered_urls_invalid");
  }
  for (const u of urls) validateCanonicalUrl(u, "registered_urls");
}

/**
 * Comprehensive request-envelope validator for POST /v1/content/register.
 * Single gate — runs before any crypto work and covers:
 *
 *   1. Shape — signer_tip_id, origin_code, signature presence,
 *      content/media XOR, content size, authors[] shape
 *   2. DAG presence — signer_tip_id MUST be on DAG and not revoked;
 *      every authors[].tip_id MUST also be on DAG (no off-DAG credit
 *      attribution)
 *
 * Throws `{ status, error, code }` shaped errors so callers can surface
 * them through the HTTP layer with structured codes. Void return —
 * the caller fetches the identity itself via `resolveSigner` once
 * validation has passed.
 *
 * @param {Object} body         req.body
 * @param {Object} deps         { mediaLimits, dag } — mediaLimits from
 *                              server config; dag for identity lookups
 */
function validateRequest(body, deps) {
  if (!body || typeof body !== "object") {
    throw schemaError(400, "request body is required", "body_invalid");
  }
  if (typeof body.signer_tip_id !== "string" || !body.signer_tip_id.startsWith("tip://id/")) {
    throw schemaError(400, "signer_tip_id is required (tip://id/...)", "signer_tip_id_required");
  }
  const originCode = typeof body.origin_code === "string" ? body.origin_code.toUpperCase() : "";
  if (!ORIGIN_CODES.includes(originCode)) {
    throw schemaError(400, `origin_code must be one of ${ORIGIN_CODES.join(", ")}`, "origin_code_invalid");
  }
  if (typeof body.signature !== "string" || body.signature.length === 0) {
    throw schemaError(400, "signature is required", "signature_required");
  }
  if (isHashOnlyEmail(body)) {
    _validateHashOnlyEmail(body);
  } else if (!body.content && !body.media_canonical_hash && !Array.isArray(body.media)) {
    throw schemaError(400, "content, media_canonical_hash, or media[] required", "content_required");
  }
  // Legacy path: with no media[] to derive from, the client value is stored
  // verbatim, so this is the only thing standing between it and the column.
  assertBounded(body.media_canonical_hash, MCH_SPEC);
  if (body.content) validateContentSize(body.content, body.content_type, deps.mediaLimits);

  // M3 — media[] references to uploaded media (POST /v1/media/upload).
  // Each entry is { media_id, mime, role? } pointing at a pre-uploaded
  // object. The worker fetches bytes from storage at scan time so the
  // prescan_jobs payload stays small (refs only, no inlined base64).
  if (body.media !== undefined) {
    if (!Array.isArray(body.media)) {
      throw schemaError(400, "media must be an array", "media_invalid");
    }
    if (body.media.length > (deps.mediaLimits?.media_items_max ?? Infinity)) {
      throw schemaError(400, `media[] exceeds max ${deps.mediaLimits.media_items_max}`, "media_items_max");
    }
    for (let i = 0; i < body.media.length; i++) {
      const m = body.media[i];
      if (!m || typeof m !== "object") {
        throw schemaError(400, `media[${i}] must be an object`, "media_entry_invalid");
      }
      if (typeof m.media_id !== "string" || !/^[0-9a-f]{64}$/.test(m.media_id)) {
        throw schemaError(400, `media[${i}].media_id must be 64-char lowercase hex`, "media_id_invalid");
      }
      if (typeof m.mime !== "string" || !(MEDIA_MIME_RE.test(m.mime) || DOCUMENT_MIME_SET.has(m.mime.toLowerCase()))) {
        throw schemaError(400, `media[${i}].mime must be image/*, audio/*, video/* or a supported document type`, "media_mime_invalid");
      }
    }
  }

  // Perceptual fingerprints envelope (advisory, off-DAG). Optional; when present
  // it must be bound by a matching fingerprint_commit so the signature covers it
  // (mirrors media[]/media_canonical_hash). Both-or-neither at submission: a
  // blob with no commit can't be bound, a commit with no blob has nothing to
  // ingest. See docs/NODE_FINGERPRINT_CONTRACT.md.
  const hasFps = body.fingerprints !== undefined;
  const hasFpCommit = body.fingerprint_commit !== undefined;
  if (hasFps || hasFpCommit) {
    if (!hasFps || !hasFpCommit) {
      throw schemaError(400, "fingerprints and fingerprint_commit must be provided together", "fingerprint_commit_required");
    }
    if (typeof body.fingerprint_commit !== "string" || !/^[0-9a-f]{64}$/.test(body.fingerprint_commit)) {
      throw schemaError(400, "fingerprint_commit must be a 64-char lowercase hex string", "fingerprint_commit_invalid");
    }
    _validateFingerprintsEnvelope(body.fingerprints, { registeredUrls: body.registered_urls });
    // Bind check: the SIGNED commit must equal the hash of the recovered bytes
    // (the envelope's own `commit` is only a convenience copy; trust the signed
    // top-level value).
    if (fingerprintsCommit(body.fingerprints) !== body.fingerprint_commit) {
      throw schemaError(400, "fingerprint_commit does not match fingerprints", "fingerprint_commit_mismatch");
    }
  }

  // registered_urls (optional): 0 to 16 published URLs, index 0 = canonical.
  // Provided entries bind to the signature, so they must already be canonical
  // (clients canonicalize before signing; query params stay, e.g. watch?v=).
  if (body.registered_urls != null) validateRegisteredUrls(body.registered_urls);

  // parent_url (optional): where a response-type content lives, e.g. a comment's
  // parent post. Canonical-form only, never checked for exclusivity: many
  // contents legitimately point at the same parent.
  if (body.parent_url != null) validateCanonicalUrl(body.parent_url, "parent_url");

  // extras.email (optional): marks an email registration, whose text stays
  // out of the AI origin classifier and the text indexes.
  _validateEmailExtras(body.extras);

  // authors[] shape — ≥1 entry, each carrying a tip://id/... string —
  // checked here so we can confidently DAG-look-up every author below.
  if (!Array.isArray(body.authors) || body.authors.length === 0) {
    throw schemaError(400, "authors[] must have at least one entry", "authors_required");
  }
  for (const a of body.authors) {
    if (!a || typeof a !== "object" || typeof a.tip_id !== "string" || !a.tip_id.startsWith("tip://id/")) {
      throw schemaError(400, "authors[].tip_id must be a tip://id/... string", "authors_tip_id_invalid");
    }
  }

  // DAG presence — signer + every author. resolveSigner throws 412/403;
  // _checkAuthorsRegistered throws 412 on any off-DAG author.
  resolveSigner(body.signer_tip_id, deps.dag);
  _checkAuthorsRegistered(body.authors, deps.dag);
  const now = typeof deps.now === "number" ? deps.now : nowMs();
  _checkAuthorRoster(body.signer_tip_id, body.authors, deps.dag, now, deps);
  _checkExtraRoles(body.authors.map(_normalizeAuthor), now, deps);
}

/**
 * Normalise a single author entry to the 5 spec keys with defaults for
 * the optional ones, plus `extra_roles` when present. Strips any other
 * fields the client tried to slip in.
 */
function _normalizeAuthor(a) {
  if (!a || typeof a !== "object") {
    throw schemaError(400, "authors[] entry must be an object", "authors_entry_invalid");
  }
  if (typeof a.tip_id !== "string" || !a.tip_id.startsWith("tip://id/")) {
    throw schemaError(400, "authors[].tip_id must be a tip://id/... string", "authors_tip_id_invalid");
  }
  const out = {
    key_mode: typeof a.key_mode === "string" ? a.key_mode : "attribution",
    role: typeof a.role === "string" ? a.role : "contributor",
    signed: !!a.signed,
    tip_id: a.tip_id,
    tip_id_type: typeof a.tip_id_type === "string" ? a.tip_id_type : "personal",
  };
  // Strip rule: bound only when present, so a single-role entry signs
  // byte-identical to before this field existed.
  if (a.extra_roles != null) {
    if (!Array.isArray(a.extra_roles) || !a.extra_roles.every((r) => typeof r === "string")) {
      throw schemaError(400, "authors[].extra_roles must be an array of role names", "author_extra_roles_invalid");
    }
    out.extra_roles = [...a.extra_roles];
  }
  return out;
}

/**
 * Coerce `registered_urls` input to the canonical array form.
 * Order is significant — index 0 is the canonical / primary URL where
 * the content was originally published. The signed canonical-JSON
 * preserves array order, so the canonical-URL-at-index-0 convention is
 * cryptographically enforceable, not just a docs-level rule.
 *
 * Accepts:
 *   - undefined / null  → []
 *   - string[]          → as-is, order preserved
 * Rejects anything else.
 */
function _normalizeRegisteredUrls(input) {
  if (input == null) return [];
  if (!Array.isArray(input)) {
    throw schemaError(400, "registered_urls must be an array of strings", "registered_urls_invalid");
  }
  for (const u of input) {
    if (typeof u !== "string") {
      throw schemaError(400, "registered_urls entries must be strings", "registered_urls_invalid");
    }
  }
  return input;
}

/**
 * Coerce `extras` input to a plain object. Spec rule: must be an object
 * (not null, not array). Empty maps to {} so the canonical payload
 * always has the field present.
 */
function _normalizeExtras(input) {
  if (input == null) return {};
  if (typeof input !== "object" || Array.isArray(input)) {
    throw schemaError(400, "extras must be an object (use {} for empty)", "extras_invalid");
  }
  return input;
}

// Each seal is a client-side commitment, 64 lowercase hex: recipients (To and
// Cc), from (the sender's address), all (To, Cc and Bcc with a secret only
// the sender holds, so Bcc stays private) and attachments (the files' bytes,
// hashed on the sender's device). The node never sees an address or a file.
const EMAIL_SEALS = ["recipients", "from", "all", "attachments"];
const EMAIL_EXTRAS_KEYS = new Set(["v", ...EMAIL_SEALS]);

/**
 * True when the signed extras mark an email registration
 * (`extras.email` is a plain object). Call after validateRequest, which
 * has already checked the marker's shape.
 */
function isEmailExtras(extras) {
  const e = extras && typeof extras === "object" ? extras.email : undefined;
  return !!e && typeof e === "object" && !Array.isArray(e);
}

/**
 * An email registered by its hash alone: no text, the client's content_hash
 * (the signature covers it). The node never sees the email; a reader proves
 * a copy by hashing it.
 */
function isHashOnlyEmail(body) {
  return !!body && !body.content && body.content_hash !== undefined && isEmailExtras(body.extras);
}

function _validateHashOnlyEmail(body) {
  const invalid = (what) => schemaError(400, `hash-only email ${what}`, "email_hash_only_invalid");
  if (typeof body.content_hash !== "string" || !/^[0-9a-f]{64}$/.test(body.content_hash)) {
    throw invalid("needs content_hash as a 64-char lowercase hex string");
  }
  if (body.media !== undefined || body.media_canonical_hash != null) throw invalid("cannot carry media");
  if (body.fingerprints !== undefined || body.fingerprint_commit !== undefined) throw invalid("cannot carry fingerprints");
  if (body.content_type_hint != null && body.content_type_hint !== "text") throw invalid("can only be text");
  // New path, so no compat window: refused here before the commit rule's activation.
  if ((Array.isArray(body.registered_urls) && body.registered_urls.length > 0) || body.parent_url) {
    throw schemaError(400, "An email registration is private and cannot carry registered_urls or parent_url", "email_no_links");
  }
}

/**
 * Shape of the email marker: `{ v: 1 }` plus any of the optional seals
 * `recipients`, `from`, `all` and `attachments`, each the client's commitment
 * (64 lowercase hex; the node never sees an address or a file). recipients
 * covers To and Cc, from the sender's address, all To, Cc and Bcc with a
 * secret only the sender holds (2.9.3), attachments the files (2.9.4). API
 * time only: _normalizeExtras also runs on consensus replay, and a check there
 * would refuse txs that older nodes committed.
 */
function _validateEmailExtras(extras) {
  if (!extras || typeof extras !== "object" || Array.isArray(extras)) return;
  if (!Object.prototype.hasOwnProperty.call(extras, "email")) return;
  const e = extras.email;
  const invalid = (what) => schemaError(400, `extras.email ${what}`, "extras_email_invalid");
  if (!e || typeof e !== "object" || Array.isArray(e)) {
    throw invalid(`must be an object like { v: 1 } or { v: 1, ${EMAIL_SEALS.join(", ")} }`);
  }
  const unknown = Object.keys(e).filter((k) => !EMAIL_EXTRAS_KEYS.has(k));
  if (unknown.length) throw invalid(`has unknown keys: ${unknown.join(", ")} (allowed: v, ${EMAIL_SEALS.join(", ")})`);
  if (e.v !== 1) throw invalid("v must be the integer 1");
  for (const k of EMAIL_SEALS) {
    if (e[k] !== undefined && (typeof e[k] !== "string" || !/^[0-9a-f]{64}$/.test(e[k]))) {
      throw invalid(`${k} must be a 64-char lowercase hex string`);
    }
  }
}

/**
 * Build the canonical 9-field signed payload from a client-supplied
 * input. Default-fills the optional fields, normalises types, picks
 * exactly the 9 keys (reject-on-extra at the top level). Throws on
 * shape failures so the caller can surface the error before signing
 * or verifying.
 *
 * `contentHashFull` may be passed explicitly (sign-time at the
 * service layer: the SERVER recomputes content_hash from the actual
 * content bytes — never trusts the client's value) OR read from
 * `input.content_hash` (verify-time: the authoritative content_hash
 * was already mirrored onto tx.data at commit; the unified dispatcher
 * calls this with a single arg).
 *
 * @param {Object} input            client body or tx.data
 * @param {string} [contentHashFull]  authoritative content hash;
 *                                    defaults to input.content_hash
 * @returns {Object} the canonical 9-field payload
 */
function buildSigningPayload(input, contentHashFull) {
  if (!input || typeof input !== "object") {
    throw schemaError(400, "input must be an object", "input_invalid");
  }
  const ch = contentHashFull == null ? input.content_hash : contentHashFull;
  if (typeof ch !== "string" || !/^[0-9a-f]{64}$/.test(ch)) {
    throw schemaError(400, "content_hash must be a 64-char lowercase hex string", "content_hash_invalid");
  }

  // Required fields (no defaults). Reject early so signing never
  // produces a payload missing required-fields data.
  const signerTipId = input.signer_tip_id;
  if (typeof signerTipId !== "string" || !signerTipId.startsWith("tip://id/")) {
    throw schemaError(400, "signer_tip_id is required", "signer_tip_id_required");
  }
  const originCode = typeof input.origin_code === "string" ? input.origin_code.toUpperCase() : "";
  if (!ORIGIN_CODES.includes(originCode)) {
    throw schemaError(400, `origin_code must be one of ${ORIGIN_CODES.join(", ")}`, "origin_code_invalid");
  }

  // authors[] must have ≥1 entry per spec.
  if (!Array.isArray(input.authors) || input.authors.length === 0) {
    throw schemaError(400, "authors[] must have at least one entry", "authors_required");
  }
  const authors = input.authors.map(_normalizeAuthor);

  // attribution_mode defaults to SELF. Locked to the canonical enum
  // (SELF / EMPLOYED / HOSTED) — non-listed values reject so the
  // signed payload always carries a known mode.
  const attributionMode = input.attribution_mode == null
    ? ATTRIBUTION_MODES.SELF
    : input.attribution_mode;
  if (!ATTRIBUTION_MODE_VALUES.includes(attributionMode)) {
    throw schemaError(
      400,
      `attribution_mode must be one of ${ATTRIBUTION_MODE_VALUES.join(", ")}`,
      "attribution_mode_invalid",
    );
  }

  const payload = {
    attribution_mode: attributionMode,
    authors,
    cna_version: CURRENT_CNA_VERSION,
    content_hash: ch,
    extras: _normalizeExtras(input.extras),
    origin_code: originCode,
    registered_urls: _normalizeRegisteredUrls(input.registered_urls),
    signer_tip_id: signerTipId,
  };

  // Optional perceptual fingerprint commitment. Strip-rule (signing-versioning
  // policy): bound into the signed payload ONLY when present, so content with
  // no fingerprint signs byte-identical to before this field existed (existing
  // signatures + golden vectors unchanged). canonicalJson sorts keys, so the
  // field slots in deterministically regardless of insertion order.
  if (input.fingerprint_commit != null) {
    if (typeof input.fingerprint_commit !== "string" || !/^[0-9a-f]{64}$/.test(input.fingerprint_commit)) {
      throw schemaError(400, "fingerprint_commit must be a 64-char lowercase hex string", "fingerprint_commit_invalid");
    }
    payload.fingerprint_commit = input.fingerprint_commit;
  }

  // Optional parent context (comment -> post, reply -> comment). Strip-rule:
  // bound only when present, so content without it signs byte-identical to
  // before this field existed. Never exclusivity-checked: many contents
  // legitimately share one parent.
  if (input.parent_url != null) {
    validateCanonicalUrl(input.parent_url, "parent_url");
    payload.parent_url = input.parent_url;
  }

  return payload;
}

/**
 * Sign helper for clients (and tests). Same primitive as signBody —
 * pulled into the schema module so callers don't reach into
 * shared/crypto for it.
 */
function sign(payload, privateKeyHex, opts) {
  return signPayload(payload, privateKeyHex, opts);
}

/**
 * Pure signature verifier — given a canonical payload, signature,
 * and public key, returns boolean. Doesn't do any DAG lookup or
 * schema-shape validation; that's the caller's job (or use verifyTx
 * for the full server-side entry).
 */
function verifySignature(payload, signatureHex, publicKeyHex) {
  return verifyPayload(payload, signatureHex, publicKeyHex);
}

/**
 * Server-side high-level entry. Used by content-service (API time)
 * after content-hash recomputation and by commit-handler (consensus
 * replay) on every committed REGISTER_CONTENT tx.
 *
 *   1. Validate cna version matches
 *   2. Look up signer's identity on the DAG (no fallback per spec)
 *   3. Refuse if revoked
 *   4. Rebuild canonical payload from tx.data + the authoritative
 *      content_hash
 *   5. Verify ML-DSA-65 signature against DAG public key
 *
 * Returns { ok: true } on success, or
 * { ok: false, status, error, code } on any failure.
 */
/**
 * Resolve the signer's identity on the DAG and reject if missing or
 * revoked. Throws structured errors so the API layer can surface them
 * with the right HTTP status. Used by both API-time register and
 * consensus-replay verifyTx — single home for the "is this signer
 * authorised?" check.
 *
 * @param {string} signerTipId   the canonical signer TIP-ID
 * @param {Object} dag           dag adapter (getIdentity, isRevoked)
 * @returns {Object}             the identity record (has .public_key)
 */
function resolveSigner(signerTipId, dag) {
  const identity = dag.getIdentity(signerTipId);
  if (!identity) {
    throw schemaError(412, "Signer TIP-ID not registered on DAG", "signer_not_registered");
  }
  if (typeof dag.isRevoked === "function" && dag.isRevoked(signerTipId)) {
    throw schemaError(403, "Signer TIP-ID is revoked", "signer_revoked");
  }
  return identity;
}

function verifyTx(tx, dag) {
  const d = tx.data || {};

  // Accept any whitelisted version — old committed txs (signed under
  // a previous version) must keep verifying forever for replay
  // correctness. New submissions are gated to CURRENT_CNA_VERSION at API time.
  if (d.cna_version && !SUPPORTED_CNA_VERSIONS.includes(d.cna_version)) {
    return { ok: false, status: 422, error: `Unsupported cna_version: ${d.cna_version}`, code: "cna_unsupported" };
  }
  if (typeof d.signature !== "string") {
    return { ok: false, status: 400, error: "signature missing on tx", code: "signature_missing" };
  }
  if (!d.signer_tip_id) {
    return { ok: false, status: 400, error: "signer_tip_id missing", code: "signer_tip_id_missing" };
  }
  // Bound the mch before ANY write and before the ML-DSA verify: the column is
  // varchar(64), and an overlong value commits to memory then fails the DB
  // insert, fail-stopping every node. Cheap string test, so it runs first and
  // a gossiped tx cannot skip it the way it skips validateRequest.
  try {
    assertBounded(d.media_canonical_hash, MCH_SPEC);
  } catch (err) {
    return { ok: false, status: 400, error: err.error, code: err.code };
  }

  let identity;
  let payload;
  try {
    identity = resolveSigner(d.signer_tip_id, dag);
    payload = buildSigningPayload(d, d.content_hash);
    _checkAuthorsRegistered(payload.authors, dag);
  } catch (err) {
    if (err && err.status) return { ok: false, status: err.status, error: err.error, code: err.code };
    throw err;
  }

  if (!verifySignature(payload, d.signature, identity.public_key)) {
    return { ok: false, status: 403, error: "Content signature verification failed", code: "signature_invalid" };
  }

  // media[] integrity — the signature commits to content_hash (which
  // folds in media_canonical_hash via CNA-MIX-1), but media[] itself is
  // unsigned tx metadata. Re-derive the mch from media[] so a proposing
  // node can't attach refs that don't match what the client hashed.
  if (Array.isArray(d.media) && d.media.length > 0) {
    // The mch concatenates media_ids with no separator, which is only injective
    // because every id is exactly 64 hex. validateRequest enforces that on the
    // API path; a gossiped tx never passes through it, so re-check here or a
    // proposing node could re-split the same concatenation (32+96 for 64+64)
    // into refs the author never signed.
    for (let i = 0; i < d.media.length; i++) {
      const m = d.media[i];
      if (!m || typeof m.media_id !== "string" || !/^[0-9a-f]{64}$/.test(m.media_id)) {
        return {
          ok: false, status: 400,
          error: `media[${i}].media_id must be 64-char lowercase hex`,
          code: "media_id_invalid",
        };
      }
    }
    if (mediaCanonicalHash(d.media) !== d.media_canonical_hash) {
      return {
        ok: false, status: 400,
        error: "media[] does not match media_canonical_hash",
        code: "media_canonical_hash_mismatch",
      };
    }
  }

  // Perceptual fingerprints: the bulky `fingerprints` envelope is NOT carried
  // on the tx (only the signed 32-byte fingerprint_commit is, verified via the
  // signature above when present). The blob is validated + commit-checked at the
  // API node (validateRequest) and ingested off-DAG there. So there's nothing
  // to re-derive here. Cross-node distribution (replicate the off-DAG rows,
  // verified against this on-chain commit) is a separate, future path.

  return { ok: true };
}

/**
 * Derive the canonical media hash from an ordered media[] array. Both
 * client and server compute this from the SAME formula so signature
 * verification stays deterministic.
 *
 *   media_canonical_hash = shake256(media[0].media_id + media[1].media_id + …)
 *
 * Order matters — preserves role positions (e.g. cover image first, then
 * gallery). Returns null when media[] is empty/missing — caller treats
 * "no media" as "no media_canonical_hash" (text-only content path).
 */
function mediaCanonicalHash(media) {
  if (!Array.isArray(media) || media.length === 0) return null;
  return shake256(media.map(m => m.media_id).join(""));
}

// ── Perceptual fingerprints envelope (advisory, off-DAG) ────────────────────
// The client packs per-component fingerprints into a versioned envelope
// { profile, count, commit, encoding, data } and binds it into the signed
// payload via the top-level fingerprint_commit. The commit is taken over the
// EXACT bytes of the recovered `data` (NOT a re-serialization), because JS and
// Python disagree on float/key formatting, so we hash the received bytes
// verbatim, never JSON.stringify a parsed object. See docs/NODE_FINGERPRINT_CONTRACT.md.

// Recover the raw fingerprints bytes the client committed over. Returns a
// Buffer; throws a structured error on a bad envelope / undecodable data.
function _recoverFingerprintBytes(fingerprints) {
  if (!fingerprints || typeof fingerprints !== "object" || Array.isArray(fingerprints)) {
    throw schemaError(400, "fingerprints must be an object", "fingerprints_invalid");
  }
  const { encoding, data } = fingerprints;
  if (typeof data !== "string") {
    throw schemaError(400, "fingerprints.data must be a string", "fingerprints_data_invalid");
  }
  if (!PERCEPTUAL_FINGERPRINTS_ENCODINGS.has(encoding)) {
    throw schemaError(400, "fingerprints.encoding must be gzip+base64 or identity", "fingerprints_encoding_invalid");
  }
  if (encoding === "identity") return Buffer.from(data, "utf8");
  try {
    return zlib.gunzipSync(Buffer.from(data, "base64"));
  } catch {
    throw schemaError(400, "fingerprints.data failed gzip+base64 decode", "fingerprints_decode_failed");
  }
}

// The commitment that binds the envelope into the signed payload: SHAKE-256 of
// the recovered bytes, hashed verbatim (matches the client's
// shake256(serialized_items)). Same role media_canonical_hash plays for media[].
function fingerprintsCommit(fingerprints) {
  return shake256(_recoverFingerprintBytes(fingerprints));
}

// Recover + parse the ordered items[] for ingest. Each item is one content
// component { kind, role, index?, exact?, perceptual }; `perceptual` is the
// verbatim tip-content-fingerprint output the index keys off. Throws on a
// malformed envelope / non-array payload.
function parseFingerprintItems(fingerprints) {
  const bytes = _recoverFingerprintBytes(fingerprints);
  let items;
  try {
    items = JSON.parse(bytes.toString("utf8"));
  } catch {
    throw schemaError(400, "fingerprints payload is not valid JSON", "fingerprints_payload_invalid");
  }
  if (!Array.isArray(items)) {
    throw schemaError(400, "fingerprints payload must be a JSON array of items", "fingerprints_items_invalid");
  }
  return items;
}

// Envelope-shape + decoded-item validation (advisory; deep per-modality fields
// are validated by the ingest layer). Throws a structured schemaError. Returns
// the parsed items so the caller doesn't decode twice.
function _validateFingerprintsEnvelope(fingerprints, { registeredUrls = null } = {}) {
  if (!fingerprints || typeof fingerprints !== "object" || Array.isArray(fingerprints)) {
    throw schemaError(400, "fingerprints must be an object", "fingerprints_invalid");
  }
  if (fingerprints.profile !== PERCEPTUAL_FINGERPRINTS_PROFILE) {
    throw schemaError(400, `fingerprints.profile must be ${PERCEPTUAL_FINGERPRINTS_PROFILE}`, "fingerprints_profile_invalid");
  }
  const items = parseFingerprintItems(fingerprints); // also validates encoding/decode/JSON-array
  if (items.length === 0) {
    throw schemaError(400, "fingerprints must carry at least one item", "fingerprints_empty");
  }
  if (items.length > PERCEPTUAL_FINGERPRINT_MAX_COMPONENTS) {
    throw schemaError(400, `fingerprints exceeds max ${PERCEPTUAL_FINGERPRINT_MAX_COMPONENTS} items`, "fingerprints_too_many");
  }
  for (let i = 0; i < items.length; i++) {
    const it = items[i];
    if (!it || typeof it !== "object" || Array.isArray(it)) {
      throw schemaError(400, `fingerprints item ${i} must be an object`, "fingerprint_item_invalid");
    }
    const p = it.perceptual;
    if (!p || typeof p !== "object" || Array.isArray(p)) {
      throw schemaError(400, `fingerprints item ${i} missing perceptual object`, "fingerprint_perceptual_invalid");
    }
    if (!PERCEPTUAL_FINGERPRINT_KIND_VALUES.has(p.kind)) {
      throw schemaError(400, `fingerprints item ${i} kind must be one of ${PERCEPTUAL_FINGERPRINT_KINDS.join("/")}`, "fingerprint_kind_invalid");
    }
    // A reject item (the package couldn't fingerprint this component) is a
    // legitimate, non-indexable placeholder — accept it (ingest skips it). It
    // carries no profile, so don't require one.
    if (p.tier === "reject") continue;
    if (typeof p.profile !== "string" || p.profile.length === 0) {
      throw schemaError(400, `fingerprints item ${i} perceptual.profile must be a non-empty string`, "fingerprint_profile_invalid");
    }
    // A wrong-length MinHash would be indexed and then throw in every lookup it is a candidate for.
    if (p.kind === "text" && p.tier === "char" && !_isMinhash(p.minhash)) {
      throw schemaError(400, `fingerprints item ${i} text minhash must be ${TEXT_LSH.MINHASH_K} unsigned 32-bit integers`, "fingerprint_text_invalid");
    }
    if (p.kind === "document") _validateDocumentItem(p, i);
    if (p.kind === "web-page") _validateWebPageItem(p, i, registeredUrls);
  }
  return items;
}

const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function _docInvalid(i, what) {
  return schemaError(400, `fingerprints item ${i} (document): ${what}`, "fingerprint_document_invalid");
}

function _isCount(v, max) {
  return Number.isSafeInteger(v) && v >= 0 && v <= max;
}

function _isHex(v, bytes) {
  return typeof v === "string" && v.length === bytes * 2 && /^[0-9a-f]+$/.test(v);
}

function _base64Bytes(v) {
  return typeof v === "string" && BASE64_RE.test(v) ? Buffer.byteLength(v, "base64") : -1;
}

// Shape and bounds of a cf-doc-1 item. Ingest derives index keys from these
// fields, so an item out of shape is refused rather than partly indexed.
function _validateDocumentItem(p, i) {
  const D = DOCUMENT_FINGERPRINT;
  if (p.profile !== D.PROFILE) {
    throw schemaError(400, `fingerprints item ${i} document profile must be ${D.PROFILE}`, "fingerprint_document_profile_unsupported");
  }
  if (Buffer.byteLength(JSON.stringify(p)) > D.MAX_ITEM_BYTES) {
    throw schemaError(400, `fingerprints item ${i} document fingerprint exceeds ${D.MAX_ITEM_BYTES} bytes`, "fingerprint_document_too_large");
  }
  if (!D.FORMATS.includes(p.format)) throw _docInvalid(i, "format is not a supported document format");
  if (!_isHex(p.text_hash, 32)) throw _docInvalid(i, "text_hash must be 64 lowercase hex characters");
  _validateDocumentText(p.text, i);
  const hasUnits = p.unit !== null;
  if (hasUnits && !D.UNITS.includes(p.unit)) throw _docInvalid(i, "unit must be page, slide, sheet, item or null");
  if (!_isCount(p.units_covered, D.MAX_UNITS)) throw _docInvalid(i, `units_covered must be 0 to ${D.MAX_UNITS}`);
  if (!Number.isSafeInteger(p.unit_count) || p.unit_count < p.units_covered) throw _docInvalid(i, "unit_count must be an integer of at least units_covered");
  if (!_isCount(p.chars_covered, D.MAX_CHARS)) throw _docInvalid(i, `chars_covered must be 0 to ${D.MAX_CHARS}`);
  if (typeof p.truncated !== "boolean" || typeof p.images_truncated !== "boolean") throw _docInvalid(i, "truncated and images_truncated must be booleans");
  if (p.ocr != null || p.meaning != null) throw _docInvalid(i, "ocr and meaning must be null");
  const isUnit = (v) => (hasUnits ? Number.isSafeInteger(v) && v >= 1 && v <= p.units_covered : v === null);

  if (!Array.isArray(p.chunks) || p.chunks.length > D.MAX_CHUNKS) throw _docInvalid(i, `chunks must be an array of at most ${D.MAX_CHUNKS}`);
  for (const c of p.chunks) {
    if (!c || !_isHex(c.h, D.CHUNK_HASH_BYTES) || !Number.isSafeInteger(c.n) || c.n < 1 || c.n > D.MAX_CHARS || !isUnit(c.at)) {
      throw _docInvalid(i, "each chunk must be { h, n, at } within bounds");
    }
  }

  const ps = p.passages;
  if (!ps || ps.k !== D.PASSAGE_K || ps.w !== D.PASSAGE_W || !Number.isSafeInteger(ps.count) || ps.count < 0
    || _base64Bytes(ps.h) !== ps.count * D.PASSAGE_HASH_BYTES) {
    throw _docInvalid(i, `passages must be { k: ${D.PASSAGE_K}, w: ${D.PASSAGE_W}, count, h } with count hashes in h`);
  }
  // Winnowing keeps at most one sample per k-character window of the covered text.
  if (ps.count > Math.max(0, p.chars_covered - D.PASSAGE_K + 1)) throw _docInvalid(i, "passages.count is more than chars_covered allows");
  if (hasUnits) {
    if (!Array.isArray(ps.at) || ps.at.length > p.units_covered) throw _docInvalid(i, "passages.at must list the units");
    let prev = -1;
    for (const e of ps.at) {
      if (!Array.isArray(e) || e.length !== 2 || !isUnit(e[0]) || !Number.isSafeInteger(e[1]) || e[1] <= prev || e[1] >= ps.count) {
        throw _docInvalid(i, "passages.at entries must be [unit, first sample] in sample order");
      }
      prev = e[1];
    }
  } else if (ps.at !== undefined) {
    throw _docInvalid(i, "passages.at must be absent without units");
  }

  const unitHashBytes = hasUnits ? _base64Bytes(p.unit_hashes) : null;
  if (hasUnits ? unitHashBytes !== p.units_covered * D.UNIT_HASH_BYTES : p.unit_hashes !== null) {
    throw _docInvalid(i, "unit_hashes must hold one hash per covered unit, or be null without units");
  }

  if (!Array.isArray(p.images) || p.images.length > D.MAX_PICTURES) throw _docInvalid(i, `images must be an array of at most ${D.MAX_PICTURES}`);
  for (const im of p.images) {
    if (!im || !_isHex(im.pdq, 32) || !_isCount(im.quality, 100) || !isUnit(im.at)) {
      throw _docInvalid(i, "each image must be { at, pdq, quality } within bounds");
    }
  }
  if (p.textless_pages !== undefined) {
    if (!Array.isArray(p.textless_pages) || p.textless_pages.length > p.units_covered) {
      throw _docInvalid(i, "textless_pages must be an array of at most units_covered pages");
    }
    for (const tp of p.textless_pages) {
      const drawn = tp && _isHex(tp.pdq, 32) && _isCount(tp.quality, 100);
      const undrawn = tp && tp.pdq === null && tp.quality === null;
      if (!tp || !hasUnits || !isUnit(tp.at) || !D.TEXTLESS_REASONS.includes(tp.reason) || !(drawn || undrawn)) {
        throw _docInvalid(i, "each textless page must be { at, reason, pdq, quality } within bounds");
      }
    }
  }
}

// A document's own text fingerprint feeds the shared text bands, so it must be a
// real cf-text-3 fingerprint: MinHash of K uint32 values, or the micro-tier exact hash.
function _isTextFingerprint(t) {
  return !!t && typeof t === "object" && t.kind === "text" && t.profile === DOCUMENT_FINGERPRINT.TEXT_PROFILE && (
    t.tier === "char" ? _isMinhash(t.minhash) : t.tier === "micro" && _isHex(t.exact, 32));
}

function _validateDocumentText(t, i) {
  if (t !== null && !_isTextFingerprint(t)) throw _docInvalid(i, `text must be null or a ${DOCUMENT_FINGERPRINT.TEXT_PROFILE} fingerprint`);
}

// A page's text is fingerprinted at whatever tier the library gives: char (MinHash),
// micro (a short text, exact hash) or reject (mostly digits or symbols, no MinHash).
function _isWebPageText(t) {
  if (t === null || _isTextFingerprint(t)) return true;
  return !!t && typeof t === "object" && t.kind === "text" && t.profile === DOCUMENT_FINGERPRINT.TEXT_PROFILE && t.tier === "reject" && t.minhash === undefined;
}

function _webInvalid(i, what) {
  return schemaError(400, `fingerprints item ${i} (web-page): ${what}`, "fingerprint_web_page_invalid");
}

// A signed page's keys and text are indexed as that page's, so the item must name one
// of the URLs this record signs; otherwise a record could carry another site's page.
function _validateWebPageItem(p, i, registeredUrls) {
  const W = WEB_PAGE_FINGERPRINT;
  if (p.profile !== W.PROFILE) {
    throw schemaError(400, `fingerprints item ${i} web-page profile must be ${W.PROFILE}`, "fingerprint_web_page_profile_unsupported");
  }
  let canonical = null;
  try { canonical = typeof p.url === "string" && /^https?:\/\//.test(p.url) ? web.canonicalUrl(p.url) : null; } catch { canonical = null; }
  if (canonical === null || canonical !== p.url) throw _webInvalid(i, "url must be an http(s) URL in web.canonicalUrl form");
  const signed = new Set();
  for (const u of Array.isArray(registeredUrls) ? registeredUrls : []) {
    try { if (typeof u === "string") signed.add(web.canonicalUrl(u)); } catch { /* registered_urls is validated on its own */ }
  }
  if (!signed.has(p.url)) {
    throw schemaError(400, `fingerprints item ${i} (web-page): url must be one of the record's registered_urls`, "fingerprint_web_page_url_not_registered");
  }
  if (!_isHex(p.text_hash, 32) || !_isHex(p.page_hash, 32)) throw _webInvalid(i, "text_hash and page_hash must be 64 lowercase hex characters");
  if (p.template_hash !== null && !_isHex(p.template_hash, 32)) throw _webInvalid(i, "template_hash must be null or 64 lowercase hex characters");
  if (!_isWebPageText(p.text)) throw _webInvalid(i, `text must be a ${DOCUMENT_FINGERPRINT.TEXT_PROFILE} fingerprint (char, micro or reject) or null`);
  const keys = p.paragraph_keys;
  if (!Array.isArray(keys) || keys.length > W.MAX_PARAGRAPH_KEYS || !keys.every((k) => typeof k === "string" && W.KEY_PATTERN.test(k)) || new Set(keys).size !== keys.length) {
    throw _webInvalid(i, `paragraph_keys must be at most ${W.MAX_PARAGRAPH_KEYS} distinct keys of 12 lowercase hex characters`);
  }
}

function _isMinhash(m) {
  return Array.isArray(m) && m.length === TEXT_LSH.MINHASH_K && m.every((v) => Number.isInteger(v) && v >= 0 && v <= 0xffffffff);
}

module.exports = {
  TX_TYPE,
  CURRENT_CNA_VERSION,
  SUPPORTED_CNA_VERSIONS,
  AUTHOR_KEYS,
  ORIGIN_CODES,
  validateRequest,
  validateRegisteredUrls,
  validateCanonicalUrl,
  resolveSigner,
  isEmailExtras,
  isHashOnlyEmail,
  buildSigningPayload,
  mediaCanonicalHash,
  fingerprintsCommit,
  parseFingerprintItems,
  validateDocumentItem: _validateDocumentItem,
  isMinhash: _isMinhash,
  sign,
  verifySignature,
  verifyTx,
  verifyAuthors,
  // GH #51 — unified signature contract
  SIGNATURE_SCOPE: SIGNATURE_SCOPE_VALUE,
  SIGNED_BY,
  SUBJECT_TIP_ID_FIELD,
  // Re-export for tests / debug:
  canonicalJson,
  payloadHashHex,
};
