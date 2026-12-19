/**
 * Consent records: issue, bind to a content record, and check.
 *
 * Two records, both signed by a person's own TIP-ID key:
 *
 *   consent    "I agree to this exact content, from this publisher, made
 *              in this way."
 *   objection  "This content shows me and I did not agree."
 *
 * The envelope, canonical JSON, digest and signature follow
 * examples/agentic-provenance/SPEC.md sections 1 and 2, using TIP's own
 * shared/crypto.js. Nothing here changes the node, the DAG, the transaction
 * format or consensus: a record is put on TIP by registering its id as the
 * text of an ordinary content record (as seal_anchor.py does), and is
 * withdrawn by retracting that record.
 *
 * License: TIPCL-1.0 (see LICENSE.txt at the repository root).
 */

"use strict";

const path = require("path");

const ROOT = path.resolve(__dirname, "..", "..");
const tip = require(path.join(ROOT, "shared", "crypto"));

const SCHEMA = "tip-consent/v1";
const SIG_ALG = "ML-DSA-65";
const HASH_ALG = "SHAKE-256";

const COVERS = Object.freeze(["face", "voice", "name", "performance"]);
const MAKING = Object.freeze(["recorded", "edited", "synthetic"]);
const REASONS = Object.freeze(["not_me", "no_consent", "withdrawn"]);

// What kind of depiction counts for each origin code of the content.
const MAKING_FOR_ORIGIN = Object.freeze({
  OH: Object.freeze(["recorded"]),
  AA: Object.freeze(["edited", "synthetic"]),
  MX: Object.freeze(["edited", "synthetic"]),
  AG: Object.freeze(["synthetic"]),
});

const MAX_RECORDS = 8;
// A record travels inside `extras` as text (its canonical JSON), not as an
// object. The node's API rewrites timestamp-named fields in responses
// (node/src/middleware/timestamp-format.js turns `issued_at` into an ISO
// string), which would change a signed body on the way back out. Text is
// returned byte for byte.
const MAX_RECORD_CHARS = 16384;

const HEX64 = /^[0-9a-f]{64}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const TIP_ID = /^tip:\/\/id\/[A-Z]{2}-[0-9a-f]{16}$/;
const CTID = /^tip:\/\/c\/(OH|AA|AG|MX)-[0-9a-f]{14}-[0-9a-f]{4}$/;

const CONSENT_KEYS = ["schema", "type", "sig_alg", "hash_alg", "subject", "content_hash", "publisher",
  "covers", "making", "issued_at", "not_after", "nonce"];
const OBJECTION_KEYS = ["schema", "type", "sig_alg", "hash_alg", "subject", "content_hash", "ctid",
  "covers", "reason", "issued_at", "nonce"];

// ─── Records ────────────────────────────────────────────────────────────────

/** Record id: SHAKE-256 of the canonical JSON of the body, 64 hex. */
function recordId(record) {
  return tip.shake256(tip.canonicalJson(record.body));
}

function _sign(body, privateKey, opts) {
  return { body, sig: tip.mldsaSign(recordId({ body }), privateKey, opts) };
}

function _isSafeTime(v) {
  return Number.isSafeInteger(v) && v > 0;
}

function _coversProblem(covers) {
  if (!Array.isArray(covers) || covers.length === 0) return "covers must list at least one item";
  if (new Set(covers).size !== covers.length) return "covers has a repeated item";
  const unknown = covers.filter((c) => !COVERS.includes(c));
  if (unknown.length) return `covers has unknown items: ${unknown.join(", ")}`;
  return null;
}

/**
 * Why a record's body is not a well-formed consent or objection, or null.
 * Unknown keys are refused, so a field cannot be slipped in unnoticed.
 */
function shapeProblem(record) {
  if (!record || typeof record !== "object" || !record.body || typeof record.body !== "object") {
    return "record must be { body, sig }";
  }
  if (typeof record.sig !== "string" || !/^[0-9a-f]+$/.test(record.sig)) return "sig must be lowercase hex";
  const b = record.body;
  if (b.schema !== SCHEMA) return `schema must be ${SCHEMA}`;
  if (b.sig_alg !== SIG_ALG || b.hash_alg !== HASH_ALG) return "algorithm labels must be ML-DSA-65 and SHAKE-256";
  if (b.type !== "consent" && b.type !== "objection") return "type must be consent or objection";
  const allowed = b.type === "consent" ? CONSENT_KEYS : OBJECTION_KEYS;
  const unknown = Object.keys(b).filter((k) => !allowed.includes(k));
  if (unknown.length) return `unknown fields: ${unknown.join(", ")}`;
  if (typeof b.subject !== "string" || !TIP_ID.test(b.subject)) return "subject must be a TIP-ID";
  if (typeof b.content_hash !== "string" || !HEX64.test(b.content_hash)) return "content_hash must be 64 lowercase hex";
  const cov = _coversProblem(b.covers);
  if (cov) return cov;
  if (!_isSafeTime(b.issued_at)) return "issued_at must be a time in milliseconds";
  if (typeof b.nonce !== "string" || !HEX32.test(b.nonce)) return "nonce must be 32 lowercase hex";
  if (b.type === "consent") {
    if (typeof b.publisher !== "string" || !TIP_ID.test(b.publisher)) return "publisher must be a TIP-ID";
    if (!MAKING.includes(b.making)) return `making must be one of ${MAKING.join(", ")}`;
    if (b.not_after !== undefined && (!_isSafeTime(b.not_after) || b.not_after <= b.issued_at)) {
      return "not_after must be a time after issued_at";
    }
  } else {
    if (!REASONS.includes(b.reason)) return `reason must be one of ${REASONS.join(", ")}`;
    if (b.ctid !== undefined && (typeof b.ctid !== "string" || !CTID.test(b.ctid))) return "ctid must be a CTID";
  }
  return null;
}

/**
 * The person shown signs a consent for one exact piece of content.
 * `opts.deterministic` makes the signature repeatable (test vectors only).
 */
function issueConsent({ subject, privateKey, contentHash, publisher, covers, making, issuedAt, notAfter, nonce }, opts = {}) {
  const body = {
    schema: SCHEMA, type: "consent", sig_alg: SIG_ALG, hash_alg: HASH_ALG,
    subject, content_hash: contentHash, publisher, covers, making,
    issued_at: issuedAt, nonce: nonce || tip.randomHex(16),
  };
  if (notAfter !== undefined && notAfter !== null) body.not_after = notAfter;
  const record = _sign(body, privateKey, opts);
  const problem = shapeProblem(record);
  if (problem) throw new Error(`consent not issued: ${problem}`);
  return record;
}

/** A person signs an objection to a piece of content. */
function issueObjection({ subject, privateKey, contentHash, ctid, covers, reason, issuedAt, nonce }, opts = {}) {
  const body = {
    schema: SCHEMA, type: "objection", sig_alg: SIG_ALG, hash_alg: HASH_ALG,
    subject, content_hash: contentHash, covers, reason,
    issued_at: issuedAt, nonce: nonce || tip.randomHex(16),
  };
  if (ctid !== undefined && ctid !== null) body.ctid = ctid;
  const record = _sign(body, privateKey, opts);
  const problem = shapeProblem(record);
  if (problem) throw new Error(`objection not issued: ${problem}`);
  return record;
}

/** True when `record.sig` is the subject's signature over the record id. */
function verifySignature(record, publicKeyHex) {
  try {
    return tip.mldsaVerify(recordId(record), record.sig, publicKeyHex) === true;
  } catch {
    return false;
  }
}

function makingFitsOrigin(making, originCode) {
  const ok = MAKING_FOR_ORIGIN[originCode];
  return !!ok && ok.includes(making);
}

// ─── Putting a record on TIP ────────────────────────────────────────────────

/** The text registered on TIP for a record: its record id. */
function anchorText(record) {
  return recordId(record);
}

/** The content hash the anchor's content record must carry. */
function anchorContentHash(record) {
  return tip.shake256(tip.tipNormalize(anchorText(record)));
}

/**
 * The `extras` entry a publisher signs into their content record.
 * `entries` is [{ record, anchor }] where anchor is the CTID of the content
 * record the subject registered for that consent. Each record is carried as
 * the canonical JSON text of { body, sig } (see MAX_RECORD_CHARS above).
 */
function consentExtras(entries) {
  if (!Array.isArray(entries) || entries.length === 0 || entries.length > MAX_RECORDS) {
    throw new Error(`consent extras need 1 to ${MAX_RECORDS} records`);
  }
  return {
    consent: {
      v: 1,
      records: entries.map(({ record, anchor }) => ({ record: tip.canonicalJson(record), anchor })),
    },
  };
}

/** Read one entry of a consent block back into { record, anchor }, or null. */
function parseEntry(entry) {
  if (!entry || typeof entry !== "object" || typeof entry.record !== "string") return null;
  if (entry.record.length > MAX_RECORD_CHARS) return null;
  try {
    return { record: JSON.parse(entry.record), anchor: entry.anchor };
  } catch {
    return null;
  }
}

// ─── Checking ───────────────────────────────────────────────────────────────

function _keyAt(keys, atMs) {
  return (keys || []).find((k) => k.valid_from_ts <= atMs && (k.valid_to_ts === null || k.valid_to_ts === undefined || atMs < k.valid_to_ts)) || null;
}

/**
 * Checks shared by consent and objection: the record is well formed, the
 * subject is a personal identity in good standing, the subject put the record
 * on TIP themselves, and the signature is by the key the subject held then.
 *
 * Returns { ok: true, anchorRecord } or { ok: false, result, reason }.
 */
async function _checkSubjectRecord(node, record, anchor, expectedType) {
  const problem = shapeProblem(record);
  if (problem) return { ok: false, result: "invalid", reason: `malformed record: ${problem}` };
  if (record.body.type !== expectedType) {
    return { ok: false, result: "invalid", reason: `record is a ${record.body.type}, not a ${expectedType}` };
  }
  const subject = record.body.subject;

  if (typeof anchor !== "string" || !CTID.test(anchor)) {
    return { ok: false, result: "invalid", reason: "anchor must be a CTID" };
  }
  const anchorRecord = await node.content(anchor);
  if (!anchorRecord) {
    return { ok: false, result: "invalid", reason: "anchor not found: the subject has not put this record on TIP" };
  }
  if (anchorRecord.signer_tip_id !== subject) {
    return { ok: false, result: "invalid", reason: "anchor was not registered by the subject" };
  }
  if (anchorRecord.content_hash !== anchorContentHash(record)) {
    return { ok: false, result: "invalid", reason: "anchor is for a different record" };
  }

  const anchoredAt = Date.parse(anchorRecord.registered_at);
  if (!Number.isFinite(anchoredAt)) {
    return { ok: false, result: "invalid", reason: "anchor has no registration time" };
  }
  const key = _keyAt(await node.keys(subject), anchoredAt);
  if (!key) return { ok: false, result: "invalid", reason: "subject had no active key when the anchor was registered" };
  if (!verifySignature(record, key.public_key)) {
    return { ok: false, result: "invalid", reason: "signature is not by the subject's key" };
  }

  const identity = await node.identity(subject);
  if (!identity) return { ok: false, result: "invalid", reason: "subject is not a registered identity" };
  if ((identity.tip_id_type || "personal") !== "personal") {
    return { ok: false, result: "invalid", reason: "subject is not a personal identity" };
  }
  if (identity.status !== "active") {
    return { ok: false, result: "invalid", reason: `subject identity is ${identity.status}` };
  }
  return { ok: true, anchorRecord, anchoredAt };
}

/**
 * Check one consent against the content record that carries it.
 * Returns { subject, result, reason?, covers?, making?, anchor }.
 * result: consented | withdrawn | expired | invalid
 */
async function checkConsent(node, content, entry, now) {
  const record = entry && entry.record;
  const anchor = entry && entry.anchor;
  const subject = record && record.body ? record.body.subject : null;
  const out = (result, reason) => ({ subject, result, ...(reason ? { reason } : {}), anchor: anchor || null });

  const base = await _checkSubjectRecord(node, record, anchor, "consent");
  if (!base.ok) return out(base.result, base.reason);
  const b = record.body;

  if (b.content_hash !== content.content_hash) return out("invalid", "consent is for different content");
  if (b.publisher !== content.signer_tip_id) return out("invalid", "consent is for a different publisher");
  if (!makingFitsOrigin(b.making, content.origin_code)) {
    return out("invalid", `consent covers a ${b.making} depiction, the content is declared ${content.origin_code}`);
  }
  if (base.anchorRecord.status === "retracted") return out("withdrawn", "the subject withdrew this consent");
  if (b.not_after !== undefined && now > b.not_after) return out("expired", "not_after has passed");
  return { subject, result: "consented", covers: b.covers, making: b.making, anchor };
}

/**
 * Check one objection against a content record.
 * Returns { subject, result, reason, covers?, anchor } with result
 * objected | withdrawn | invalid. For an objection, `reason` on `objected`
 * is the objector's own reason (not_me, no_consent, withdrawn).
 */
async function checkObjection(node, content, entry) {
  const record = entry && entry.record;
  const anchor = entry && entry.anchor;
  const subject = record && record.body ? record.body.subject : null;
  const out = (result, reason) => ({ subject, result, reason, anchor: anchor || null });

  const base = await _checkSubjectRecord(node, record, anchor, "objection");
  if (!base.ok) return out(base.result, base.reason);
  const b = record.body;

  if (b.content_hash !== content.content_hash) return out("invalid", "objection is to different content");
  if (b.ctid !== undefined && b.ctid !== content.ctid) return out("invalid", "objection names a different content record");
  if (base.anchorRecord.status === "retracted") return out("withdrawn", "the objector withdrew this objection");
  return { subject, result: "objected", reason: b.reason, covers: b.covers, anchor };
}

/**
 * Check a content record: every consent it carries, plus any objections the
 * caller has collected for it.
 *
 * `node` is a TIP client with content(ctid), keys(tipId), identity(tipId)
 * (see tip_client.js). `objections` is [{ record, anchor }].
 *
 * Returns { ctid, origin_code, summary, people: [...], objections: [...] }.
 * summary: objected | consented | not_consented | no_statement
 *   objected       at least one valid objection stands
 *   consented      every consent carried by the record stands
 *   not_consented  the record carries a consent that does not stand
 *   no_statement   the record carries no consent and nobody has objected
 */
async function checkContent(node, ctid, { now = Date.now(), objections = [] } = {}) {
  const content = await node.content(ctid);
  if (!content) throw new Error(`content record not found: ${ctid}`);

  const block = content.extras && typeof content.extras === "object" ? content.extras.consent : undefined;
  const people = [];
  if (block !== undefined) {
    const entries = block && block.v === 1 && Array.isArray(block.records) ? block.records : null;
    if (!entries || entries.length === 0 || entries.length > MAX_RECORDS) {
      people.push({ subject: null, result: "invalid", reason: "malformed consent block", anchor: null });
    } else {
      for (const raw of entries) {
        const entry = parseEntry(raw);
        if (!entry) people.push({ subject: null, result: "invalid", reason: "malformed consent entry", anchor: null });
        else people.push(await checkConsent(node, content, entry, now));
      }
    }
  }

  const objected = [];
  for (const entry of objections) objected.push(await checkObjection(node, content, entry));

  let summary;
  if (objected.some((o) => o.result === "objected")) summary = "objected";
  else if (people.length === 0) summary = "no_statement";
  else if (people.every((p) => p.result === "consented")) summary = "consented";
  else summary = "not_consented";

  return { ctid: content.ctid, origin_code: content.origin_code, summary, people, objections: objected };
}

module.exports = {
  SCHEMA, COVERS, MAKING, REASONS, MAKING_FOR_ORIGIN, MAX_RECORDS,
  recordId, shapeProblem, issueConsent, issueObjection, verifySignature, makingFitsOrigin,
  anchorText, anchorContentHash, consentExtras, parseEntry,
  checkConsent, checkObjection, checkContent,
};
