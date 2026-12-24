/**
 * @file tip-protocol/shared/constants.js
 * @description Protocol-wide constants for TIP v2.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * @author    Dinesh Mendhe <chairman@theailab.org>
 */

"use strict";

// ─── Origin codes ─────────────────────────────────────────────────────────────
const ORIGIN = Object.freeze({
  OH: "OH", // Original Human
  AA: "AA", // AI-Assisted
  AG: "AG", // AI-Generated
  MX: "MX", // Mixed/Composite
});

const ORIGIN_LABELS = Object.freeze({
  OH: "Original Human",
  AA: "AI-Assisted",
  AG: "AI-Generated",
  MX: "Mixed / Composite",
});

// What backs a record's origin: open to the AI scan and disputes, or only the
// signer's own word (an email, which nobody else can see or check).
const ORIGIN_BASIS = Object.freeze({
  OPEN_TO_REVIEW: "open_to_review",
  SELF_DECLARED: "self_declared",
});

// ─── Jury votes ─────────────────────────────────────────────────────────────
const VOTE = Object.freeze({
  MATCH: "MATCH",
  MISMATCH: "MISMATCH",
  ABSTAIN: "ABSTAIN",
});
const JURY_VOTES = Object.freeze([VOTE.MATCH, VOTE.MISMATCH, VOTE.ABSTAIN]);

// ─── Verdicts ───────────────────────────────────────────────────────────────
const VERDICT = Object.freeze({
  UPHELD: "UPHELD",
  DISMISSED: "DISMISSED",
  CONSERVATIVE_LABEL: "CONSERVATIVE_LABEL",
  NO_QUORUM: "NO_QUORUM",
});

// ─── Content statuses ───────────────────────────────────────────────────────
const CONTENT_STATUS = Object.freeze({
  REGISTERED: "registered",
  VERIFIED: "verified",
  PENDING_REVIEW: "pending_review",
  DISPUTED: "disputed",
  RETRACTED: "retracted",
  // Async prescan: content has been registered but the classifier
  // verdict hasn't landed yet. Flips to REGISTERED or PENDING_REVIEW
  // when PRESCAN_COMPLETED applies. Downstream consumers (h=48 reviewer
  // trigger, grace windows, disputes) gate on prescan_status='completed'
  // and don't act on PENDING_PRESCAN rows.
  PENDING_PRESCAN: "pending_prescan",
});

// ─── Classifier client (outbound HTTP) ─────────────────────────────────────
// Per-call ceilings for the prescan worker's classifier HTTP calls. Same
// on every node — they affect operational timing, not consensus output.
// Text-only cold start (ollama) is ~33s; file-bearing cold start (ONNX
// vision) is ~118s — both warm to a few seconds.
const CLASSIFIER_CLIENT = Object.freeze({
  TEXT_TIMEOUT_MS: 60_000,
  FILE_TIMEOUT_MS: 180_000,
});

// ─── Media quota client (outbound HTTP) ────────────────────────────────────
// Node-local timing for the optional monthly media allowance check. A
// remembered answer outlives neither its month nor LAST_KNOWN_TTL_MS, so an
// outage can never refuse an upload on a stale zero.
const MEDIA_QUOTA_CLIENT = Object.freeze({
  TIMEOUT_MS: 3000,
  RECORD_RETRY_MS: Object.freeze([2000, 10000, 60000]),
  LAST_KNOWN_MAX: 5000,
  LAST_KNOWN_TTL_MS: 60 * 60 * 1000,
});

// Pre-scans the classifier runs as a job (202): the worker polls on a backoff
// schedule and a signed callback wakes it early. The wait ends at the network's
// fail-open deadline, never at a duration guessed from file size. Media links
// for a job must outlive a queued job.
const PRESCAN_JOB = Object.freeze({
  POLL_FIRST_MS: 60_000,
  POLL_MIN_MS: 30_000,
  POLL_MAX_MS: 5 * 60_000,
  POLL_STEPS_MS: Object.freeze([60_000, 120_000, 240_000]),
  POLL_JITTER: 0.1,
  BUDGET_MARGIN_MS: 120_000,
  MEDIA_URL_TTL_SEC: 3_600,
});

// How long content may sit unscanned before any node commits the neutral
// verdict. Node policy, not consensus: the timing is not validated when the
// verdict applies, so a longer wait cannot fork the chain and the fleet's
// effective window is the shortest one running. In code (not genesis) until
// PROTOCOL_PARAM_UPDATE ships; changing genesis on a live chain is not an option.
const PRESCAN_FAIL_OPEN_AFTER_MS = 2 * 60 * 60_000;

// Points a voluntary retraction takes off the author's score: 10, down from the genesis 50. In code (not genesis) until
// PROTOCOL_PARAM_UPDATE ships; changing genesis on a live chain is not an
// option, so genesis keeps -50 as the founding record and GET /v1/constants
// reports this value instead. No activation epoch is needed: the node that
// takes a retraction freezes the delta into the paired SCORE_UPDATE, and
// commit applies that frozen delta without re-deriving it, so nodes on
// different versions cannot fork. Retractions already committed keep the -50
// they were recorded with.
const RETRACTION_PENALTY = Object.freeze({
  DELTA: -10,
  GENESIS_PATH: "penalties.retraction",
});

// Joiner-side DoS guards for downloading a snapshot from a peer (#94). Local
// operational caps (NOT consensus state, NOT genesis): each node protects its
// own memory + liveness, so a divergent value can't fork the chain. Sized
// generously vs any legitimate snapshot so they trip only on a hostile/buggy
// peer. The byte cap stops a flood (heap exhaustion); the overall deadline
// stops a hang or slow-trickle (node stuck in `syncing`, holding the
// install-once guard). Long-term scale fix is a streaming length-prefix parser
// (deferred, see snapshot-handler).
const SNAPSHOT_DOWNLOAD = Object.freeze({
  // Snapshot size is unknowable in advance, so no total byte/time cap: a STALL
  // timeout resets on every byte and installed frame, tripping only on a genuine
  // hang. MAX_BYTES stays as a last-resort flood guard.
  MAX_BYTES: 16 * 1024 * 1024 * 1024,  // 16 GB last-resort flood guard (not a normal-operation cap)
  STALL_MS: 60_000,                     // abort only after 60s with zero download/install progress
});

// Server-side bound on reading one SnapshotRequest (node-local DoS guard,
// like SNAPSHOT_DOWNLOAD on the receiving side , divergent values cannot
// fork the chain). Requests are ~100 bytes; 64KB is generous headroom.
const SNAPSHOT_REQUEST = Object.freeze({
  MAX_BYTES: 64 * 1024,
  MAX_MS: 5000,
});

// Sender-side snapshot bookkeeping. The pin bound is a leak guard for a joiner
// that vanished mid-transfer (~10KB/round), never the working limit.
const SNAPSHOT_SERVE = Object.freeze({
  CERT_PIN_MAX_MS: 2 * 60 * 60_000,
  // "sent" = handed to the kernel; the tail drains at the serve's own rate.
  INFLIGHT_BOUND_BYTES: 16 * 1024 * 1024,   // Linux tcp_wmem autotuning maximum
  DRAIN_GRACE_MIN_MS: 30_000,
  DRAIN_GRACE_MAX_MS: 15 * 60_000,
  MAX_MS: 60 * 60_000,   // backstop: a serve always frees its single slot
});

// A peer behind a bloated link pings us in bunches (49s gaps seen at 1mbit).
const HEARTBEAT_INBOUND_SILENCE_MS = 120_000;

// A commit-rule decision that throws is retried every round; one log line per interval.
const DECIDER_ERROR_LOG_INTERVAL_MS = 60_000;

// A stored certificate this many rounds below ours is not forwarded again: an author's
// resend of a recent one still helps a peer that missed it; older copies are backlog.
const GOSSIP_STALE_CERT_ROUNDS = 50;

// #132: 1-byte kind tag as each frame's first body byte routes frames as they
// stream. Doubles as a format discriminator (a raw-protobuf frame starts 0x08),
// so a version-mixed pair fails cleanly; a mismatch cannot fork the chain.
const SNAPSHOT_FRAME_KIND = Object.freeze({
  HEADER: 0x01,
  STATE: 0x02,
  TX: 0x03,
  COMMIT: 0x04,
  ROTATION: 0x05,
  CERT: 0x06,
  RP: 0x07,
  PHASE_END: 0x08,
  END: 0x09,
});

// Rows per DB transaction during a streaming install; each batch's flush is
// awaited before reading more frames, bounding peak memory instead of buffering
// the whole response.
const SNAPSHOT_INSTALL_BATCH_ROWS = 2000;

// Rows per multi-row INSERT when the install flushes a table buffer: ~100x fewer
// round-trips than per-row (a WAN-served snapshot finishes instead of timing out),
// kept well under Postgres's ~65535 bind-parameter cap.
const SNAPSHOT_BULK_CHUNK_ROWS = 500;

// Rows per chunk of a bulk perceptual insert. 500 is SQLite's compound-SELECT
// term limit (knex compiles multi-row upserts as UNION ALL) and sits far under
// Postgres's 65535 bind-parameter cap. A long audio clip's landmark set
// (~45k rows) as one statement failed whole and fail-stopped the node
// (incident 2026-08-25).
const BULK_INSERT_CHUNK_ROWS = 500;

// Cadence of the state-root integrity self-check (reference walk vs incremental
// SMT, halt on divergence). Local-only, cannot fork the chain, hence not genesis;
// throttled because the walk is O(state).
const STATE_ROOT_INTEGRITY_CHECK_MS = 60_000;

// Local (non-genesis) scheduling cap on txs per batch, bounding the one
// synchronous commit task. Verify is pooled at every arrival path (gossip,
// cert import, boot-restored mempool, 2026-07-12); the certificate byte
// budget self-limits content txs near this count anyway.
const BATCH_TX_SOFT_CAP = 250;

// Install crash marker in consensus_meta: set at the install's first row,
// cleared on verified go-live or by resolveStaleInstallMarker. Still
// in_progress at boot means mixed state: keep it and re-enter syncing.
const SNAPSHOT_INSTALL_MARKER_KEY = "snapshot_install_state";

// ─── Prescan tiers ──────────────────────────────────────────────────────────
// Vocabulary enum for the 4-tier categorical model. Threshold values that
// decide which probability falls into which tier live in genesis under
// `prescan.tier_thresholds` (accessed via PRESCAN_TIER_THRESHOLDS from
// shared/protocol-constants.js) — same pattern as the existing
// PRESCAN_THRESHOLDS legacy field.
const PRESCAN_TIERS = Object.freeze({
  LOW: "low",
  ELEVATED: "elevated",
  HIGH: "high",
  CRITICAL: "critical",
});

const PRESCAN_TIER_VALUES = Object.freeze([
  PRESCAN_TIERS.LOW,
  PRESCAN_TIERS.ELEVATED,
  PRESCAN_TIERS.HIGH,
  PRESCAN_TIERS.CRITICAL,
]);

// Short, neutral one-liner returned in the registration response per tier.
// Intended as a fallback for *non-UI consumers* (CLI, plugin authors,
// third-party integrations) — the rich post-registration warning copy
// belongs to the FE, which composes it from the structured `prescan`
// descriptor returned alongside this field (tier, probability,
// decision_window_ends_at, actions_available, etc.). See
// my-notes/POST_REGISTRATION_FLOW.md for the FE-owned copy contract.
const PRESCAN_NOTES = Object.freeze({
  [PRESCAN_TIERS.LOW]: null,
  [PRESCAN_TIERS.ELEVATED]: "AI-pattern signals detected; updating the origin within the decision window has zero penalty.",
  [PRESCAN_TIERS.HIGH]: "AI flagged this content at HIGH confidence. Either keep your declaration (an independent reviewer will examine it after the decision window) or update the origin in-window at zero penalty.",
  [PRESCAN_TIERS.CRITICAL]: "AI flagged this content at VERY HIGH confidence. Either keep your declaration (an independent reviewer will examine it after the decision window) or update the origin in-window at zero penalty. Reviewer-confirmed AI involvement carries a significant penalty.",
});

// Confidence-label enum returned in the structured `prescan` descriptor.
// Aliases the tier with the more human-readable "very_high" for CRITICAL.
// Stable contract — FE keys its i18n strings off these values.
const CONFIDENCE_LABELS = Object.freeze({
  [PRESCAN_TIERS.LOW]: "low",
  [PRESCAN_TIERS.ELEVATED]: "elevated",
  [PRESCAN_TIERS.HIGH]: "high",
  [PRESCAN_TIERS.CRITICAL]: "very_high",
});

// Allowed values in `prescan.actions_available`. The FE decides which
// buttons to render based on what the backend says is permitted for
// this tier + state. Backend-owned source of truth so a future protocol
// change (e.g., removing "retract" at a certain tier) propagates without
// a coordinated FE deploy.
const PRESCAN_ACTIONS = Object.freeze({
  KEEP: "keep",
  CHANGE_ORIGIN: "change_origin",
  RETRACT: "retract",
});

// Allowed values in `prescan.consequence_if_confirmed`. Drives the
// severity badge on the FE.
const PRESCAN_CONSEQUENCES = Object.freeze({
  NONE: "none",
  PENALTY: "penalty",
  SIGNIFICANT_PENALTY: "significant_penalty",
});

// Allowed values in `prescan.next_step_if_kept`. Tells the FE what
// happens when the creator does nothing during the decision window.
const PRESCAN_NEXT_STEPS = Object.freeze({
  NONE: "none",
  INDEPENDENT_REVIEWER_AT_WINDOW_END: "independent_reviewer_at_window_end",
});

// ─── Prescan-review state ──────────────────────────────────────────────────
// Lifecycle states for a `prescan_reviews` row. State machine:
//
//   triggered → (creator self-corrects via UPDATE_ORIGIN)    → closed_self_correct
//   triggered → reviewer DISMISSES (AI's flag was wrong)     → closed_dismissed
//   triggered → reviewer CONFIRMS (AI's flag was right)      → confirmed
//   confirmed → (creator accepts correction privately)       → closed_accepted_private
//   confirmed → (24h elapses without creator action)         → escalated_to_dispute
//   triggered → assigned reviewer recuses                    → recused
//   triggered → a review desk member claims the case         → claimed_over
const PRESCAN_REVIEW_STATES = Object.freeze({
  TRIGGERED: "triggered",                              // reviewer assigned, awaiting decision
  CLOSED_SELF_CORRECT: "closed_self_correct",          // creator updated origin within window
  CLOSED_DISMISSED: "closed_dismissed",                // reviewer said "AI's flag was wrong"
  CONFIRMED: "confirmed",                              // reviewer said "AI's flag was right"; creator decision window open
  CLOSED_ACCEPTED_PRIVATE: "closed_accepted_private",  // creator accepted correction privately
  ESCALATED_TO_DISPUTE: "escalated_to_dispute",        // auto-escalated to CONTENT_DISPUTED after creator window
  RECUSED: "recused",                                  // reviewer recused; reassigned (terminal for this review_id slot)
  CLAIMED_OVER: "claimed_over",                        // a desk member took the case; the claimer's slot replaces it
  CLOSED_NO_DECISION: "closed_no_decision",            // no reviewer decided by the no-show cap; no penalty, no dispute
});

const PRESCAN_REVIEW_STATE_VALUES = Object.freeze(Object.values(PRESCAN_REVIEW_STATES));

// Machine-set recusal reasons on PRESCAN_REVIEW_RECUSED. SLA_EXPIRED marks
// node-signed auto-recusals (reviewer went silent past AUTO_RECUSE_AGE_MS) —
// the no-show signal that reviewer-selection's availability gate counts.
// Reviewer-written manual recusal notes are free text and never match it.
const RECUSAL_REASONS = Object.freeze({
  SLA_EXPIRED: "sla_expired",
});

// ─── Dispute reasons ────────────────────────────────────────────────────────
// Protocol vocabulary — enum of accepted values for the `reason` field on a
// CONTENT_DISPUTED tx. Adding a reason is a code change (new verdict path,
// signature fields, eligibility rules, score effects), so this lives with
// other code-level enums, not in genesis tunables. Today only origin
// disputes are wired; the (declared_origin, claimed_origin) pair plus the
// eligibility matrix in business-rules.canDispute carries the
// classification.
const DISPUTE_REASON = Object.freeze({
  ORIGIN_MISMATCH: "origin_mismatch",
  // Node-filed only: a confirmed review's creator decision window ran out.
  CREATOR_WINDOW_EXPIRED: "creator_decision_window_expired",
});
// The reasons a person may file a dispute under.
const DISPUTE_REASONS = Object.freeze([DISPUTE_REASON.ORIGIN_MISMATCH]);

// ─── Canonical signing schema versions ────────────────────────────────────────
// One entry per signing schema in node/src/signing/. Bump on any
// schema change (field added/removed/renamed); commit-handler dispatches
// on the version found in tx.data so older committed txs keep verifying
// under their original schema (replay correctness). Spec docs:
// docs/CONTENT_SIGNING.md (CNA-2.2 → REGISTER_CONTENT).
// Canonical Content Normalization Algorithm versions, per tx type that
// signs content. Each entry carries:
//   - `versions` — every CNA version ever released for this tx type.
//     Verification accepts any value in this array so historical txs
//     (signed under earlier CNA versions) keep verifying forever
//     (replay correctness / chain integrity).
//   - `current`  — the CNA version new submissions are signed under.
//     The canonical-payload builder forces this string into the signed
//     payload's `cna` field; clients can't pick a different one.
//
// CNA defines the algorithm that turns raw content bytes into the
// canonical bytes hashed into `content_hash`. Implementation lives
// in `shared/crypto.js#tipNormalize`. See docs/CONTENT_SIGNING.md.
const CNA_VERSIONS = Object.freeze({
  REGISTER_CONTENT: Object.freeze({
    versions: Object.freeze(["CNA-2.2"]),
    current: "CNA-2.2",
  }),
});

// Per-author entry in CNA-2.2 `authors[]` has exactly these 5 keys.
// Reject-on-extra is enforced at canonical-builder time so client
// junk never gets bound to the signature.
const CNA22_AUTHOR_KEYS = Object.freeze([
  "key_mode", "role", "signed", "tip_id", "tip_id_type",
]);
// Spec MAX_AUTHORS_PER_POST. Enforced behind ORG_MEMBERS.ACTIVATION_MS (a new
// commit-time reject rule), never inside the signed-payload builder.
const MAX_AUTHORS_PER_POST = 10;

// Canonical `attribution_mode` values per docs/CONTENT_SIGNING.md §2.
// Locks the enum so any non-listed value is rejected at canonical-builder
// time. Default is SELF for the personal/self-publishing case.
//   - SELF      signer IS the author (most personal-creator submissions)
//   - EMPLOYED  signer is publishing on behalf of one or more authors
//               under an employer/agency relationship (e.g. newsroom)
//   - HOSTED    signer is a platform / host publishing third-party
//               content the platform itself doesn't claim authorship of
const ATTRIBUTION_MODES = Object.freeze({
  SELF: "self",
  EMPLOYED: "employed",
  HOSTED: "hosted",
});
const ATTRIBUTION_MODE_VALUES = Object.freeze(Object.values(ATTRIBUTION_MODES));

// Perceptual fingerprint (off-DAG advisory near-duplicate index). The client
// attaches a `fingerprints` envelope to REGISTER_CONTENT (one item per content
// component: the text body + each media item, in order) plus a
// `fingerprint_commit` that binds the otherwise-unsigned blob into the signed
// payload. The commit is shake256 of the VERBATIM serialised item bytes (the
// envelope's recovered `data`), hashed as received. It is NOT a re-serialisation
// or canonical-JSON of a parsed object: JS and Python disagree on float/key
// formatting, so client and server must hash the exact same bytes. See the
// envelope shape below and NODE_FINGERPRINT_CONTRACT.md. These are the modality
// kinds the index recognises and the per-content component cap.
const PERCEPTUAL_FINGERPRINT_KINDS = Object.freeze(["text", "image", "video", "audio", "document", "web-page"]);
const PERCEPTUAL_FINGERPRINT_KIND_VALUES = Object.freeze(new Set(PERCEPTUAL_FINGERPRINT_KINDS));
const PERCEPTUAL_FINGERPRINT_MAX_COMPONENTS = 256;
// The client packs the per-component fingerprints into a versioned envelope
// (profile cf-fingerprints-1): { profile, count, commit, encoding, data }. data
// is the (gzip+base64 or identity) serialised items[] the commit is taken over.
const PERCEPTUAL_FINGERPRINTS_PROFILE = "cf-fingerprints-1";
const PERCEPTUAL_FINGERPRINTS_ENCODINGS = Object.freeze(new Set(["gzip+base64", "identity"]));

// A signed page's web-page item (tip-content-fingerprint web.pageFingerprint): the
// fields of that page's line in a snapshot pack, so both share one passage index.
const WEB_PAGE_FINGERPRINT = Object.freeze({
  PROFILE: "cf-web-2",
  KEY_PATTERN: /^[0-9a-f]{12}$/,   // a paragraph key: 6 bytes in hex, as web.paragraphKeys gives it
  MAX_PARAGRAPH_KEYS: 10000,
});

// Bounds a cf-doc-1 document item must meet: the library's own limits for that
// profile (a test pins them to the vendored library), plus a cap on the item.
const DOCUMENT_FINGERPRINT = Object.freeze({
  PROFILE: "cf-doc-1",
  MAX_ITEM_BYTES: 1.5 * 1024 * 1024,
  MAX_UNITS: 2000,
  MAX_CHARS: 8000000,
  MAX_CHUNKS: 8000,
  MAX_PICTURES: 200,
  PASSAGE_K: 50,
  PASSAGE_W: 200,
  PASSAGE_HASH_BYTES: 6,
  CHUNK_HASH_BYTES: 8,
  UNIT_HASH_BYTES: 8,
  TEXT_PROFILE: "cf-text-3",
  FORMATS: Object.freeze(["pdf", "doc", "docx", "pptx", "xlsx", "odt", "odp", "ods", "epub", "rtf"]),
  UNITS: Object.freeze(["page", "slide", "sheet", "item"]),
  TEXTLESS_REASONS: Object.freeze(["no-text", "rejected", "scrambled", "ocr-layer"]),
});

// Plan page limits for documents. A page or slide unit
// counts itself; any other document counts one page per CHARS_PER_PAGE
// characters (perceptual/document-pages.js, same vectors as the VP). The
// billing service decides the limit per TIP-ID; upload-init accepts a declared
// doc_pages from 1 to MAX_DECLARED.
const DOCUMENT_PAGES = Object.freeze({
  CHARS_PER_PAGE: 1800,
  MAX_DECLARED: 1000000,
});

// Document near-duplicate lookup. Passage keys held by more than MAX_KEY_OWNERS
// owners are skipped when finding candidates (speed only: they weigh almost
// nothing); at most MAX_CANDIDATES documents are compared per lookup, and the
// IMAGE_HITS nearest picture or page matches are looked at.
// READ_CHUNK_ROWS keys per query: Postgres estimates a passage key far too common and
// turns a longer list into a full scan of document_passage (5 s at 8 M rows, vs ms by index).
const DOCUMENT_MATCH = Object.freeze({
  MAX_KEY_OWNERS: 500,
  MAX_CANDIDATES: 25,
  IMAGE_PROBES: 32,
  IMAGE_HITS: 64,
  READ_CHUNK_ROWS: 500,
});

// Locked .tip.json key file export: the VP app's "tip-key-export-v2" download.
// Byte layout and KDF parameters must stay identical on both sides or a file
// written here will not import there (and vice versa).
// v2 is locked with a date. v3 uses the same layout, locked with a 12-word
// recovery phrase instead.
const KEY_FILE_EXPORT = Object.freeze({
  VERSION: "tip-key-export-v2",
  PHRASE_VERSION: "tip-key-export-v3",
  PHRASE_LOCK: "recovery-phrase",
  ALGORITHM: "AES-256-GCM-PBKDF2-200k",
  SIG_ALGORITHM: "ML-DSA-65",
  PBKDF2_ITERATIONS: 200_000,
  PBKDF2_DIGEST: "sha256",
  SALT_BYTES: 16,
  IV_BYTES: 12,
  KEY_BYTES: 32,
});

// Canonical `tip_id_type` values — the kind of TIP-ID an identity is.
// Locked enum; rejected at REGISTER_IDENTITY validation time and at
// REGISTER_CONTENT author cross-check time.
//   - PERSONAL      individual human (default for personal creators)
//   - ORGANIZATION  an org / outlet / platform — required to claim a
//                   domain binding, sign content on behalf of authors,
//                   etc. VP attests at REGISTER_IDENTITY time; the
//                   registrant can't self-claim.
const TIP_ID_TYPES = Object.freeze({
  PERSONAL: "personal",
  ORGANIZATION: "organization",
});
const TIP_ID_TYPE_VALUES = Object.freeze(Object.values(TIP_ID_TYPES));

// ISO 3166-1 alpha-2 (249 officially assigned) plus XK, the user-assigned code
// in common use for Kosovo. Identity region is held to this set at registration.
const ISO_3166_ALPHA2 = new Set((
  "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ " +
  "CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET " +
  "FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU " +
  "ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY " +
  "MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM " +
  "PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ " +
  "TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW XK"
).split(" "));

// US state and territory codes accepted inside a namespaced state number (US-<ST>-<number>).
const US_STATE_CODES = new Set((
  "AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ " +
  "NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY DC PR GU VI AS MP"
).split(" "));

// Lab-issued org ID, for an organization with no registry number yet. The VP
// issues and records it; only the dedup hash derived from it reaches the chain.
// Display form TIPORG-<CC>-<12 random>-<2 check digits>, ISO 7064 MOD 97-10.
const LAB_ORG_ID = Object.freeze({
  PREFIX: "TIPORG",
  RANDOM_CHARS: 12,
  ALPHABET: "0123456789ABCDEFGHJKMNPQRSTVWXYZ",
});

// What an organization's dedup hash rests on. Absent on an org means REGISTRY.
const ORG_ID_BASIS = Object.freeze({
  LAB_ISSUED: "lab_issued",
  REGISTRY: "registry",
});
// Commit-rule change: lab_issued orgs, attaching a registry number later, and
// canonical-only dedup hashes (a leading zero hashed the same but dodged the dedup check).
const LAB_ISSUED_ORGS = Object.freeze({
  ACTIVATION_MS: 1796835600000, // 2026-12-09 17:00:00 UTC
});
// BN254 scalar field order: a dedup hash is a field element below it.
const BN254_SCALAR_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

// ─── Domain binding ──────────────────────────────────────────────────────────
// Org-only claim of "TIP-ID X operates publishing surface at <domain>".
// Two-step flow: user-signed claim → node-verified DNS/HTTP proof → DAG tx
// (BIND_DOMAIN) signed by the verifying node. Spec: my-notes/DOMAIN_VERIFICATION.md.
const DOMAIN_BINDING_STATUS = Object.freeze({
  PENDING: "pending_verification",  // claim recorded, awaiting node verify
  VERIFIED: "verified",                // node observed proof and committed to DAG
  VERIFICATION_FAILED: "verification_failed",     // last re-check failed (record kept for audit)
  UNVERIFIED: "unverified",              // no claim or binding exists
});
const DOMAIN_BINDING_STATUS_VALUES = Object.freeze(Object.values(DOMAIN_BINDING_STATUS));

const DOMAIN_VERIFICATION_METHODS = Object.freeze({
  HTTP: "http",   // GET https://<domain>/.well-known/tip-protocol.json
  DNS: "dns",    // TXT _tip-protocol.<domain> contains "tip-id=<tip_id>"
  AUTO: "auto",   // try HTTP, fall back to DNS
});
const DOMAIN_VERIFICATION_METHOD_VALUES = Object.freeze(Object.values(DOMAIN_VERIFICATION_METHODS));

// DNS host prefix for the TXT record (case-insensitive). Substring match for
// `tip-id=<tip_id>` is performed against every TXT value at this hostname,
// so additional keys can coexist (`v=tip1; tip-id=...; verified=true`).
const DOMAIN_DNS_TXT_PREFIX = "_tip-protocol";

// HTTP well-known path served by the publisher; must return JSON with at
// least { domain, tip_id, public_key } — the node matches both fields
// against the claim and the DAG identity record.
const DOMAIN_WELL_KNOWN_PATH = "/.well-known/tip-protocol.json";

// How long a pending domain claim (POST /v1/domain/register) is honoured
// before /verify rejects it as stale. 7 days gives an operator a generous
// window to publish the DNS / well-known record without forcing a fresh
// canonical signing round.
const DOMAIN_PENDING_CLAIM_TTL_MS = 7 * 24 * 60 * 60 * 1000;

// Canonical reasons an UNBIND_DOMAIN tx may carry. Locked enum — rejected
// at schema-build time so the signed payload always carries a known value.
const DOMAIN_UNBIND_REASONS = Object.freeze({
  OWNER_REVOKED: "owner_revoked",      // claimant TIP-ID emitted a voluntary revoke
  TIP_ID_REVOKED: "tip_id_revoked",     // claimant TIP-ID was revoked (cascade)
  VERIFICATION_LOST: "verification_lost",  // re-verify failed past the grace window
  ADMIN_ACTION: "admin_action",       // governance-driven removal
});
const DOMAIN_UNBIND_REASON_VALUES = Object.freeze(Object.values(DOMAIN_UNBIND_REASONS));

// ─── Domain binding renewal (v2 prep slots) ──────────────────────────────────
// Canonical state already carries `expires_at` and `consecutive_failures`
// per binding so the adaptive-expiry renewal feature can land as a pure
// code-add (new RENEW_DOMAIN tx + scheduler) without a second schema
// migration. Until v2 ships, every binding is set to {expires_at =
// verified_at + DOMAIN_HEALTHY_EXPIRY_MS, consecutive_failures = 0} at
// BIND_DOMAIN commit time. Read paths surface `expires_at` so consumers
// can already apply their own freshness policy.
const DOMAIN_HEALTHY_EXPIRY_MS = 30 * 24 * 60 * 60 * 1000;  // 30 days — refreshed on successful renewal
const DOMAIN_RETRY_EXPIRY_MS = 1 * 24 * 60 * 60 * 1000;   // 1 day — refreshed on transient failure
const DOMAIN_MAX_FAILURES = 5;                          // consecutive failures → binding flips to unverified
const DOMAIN_RENEWAL_WINDOW_MS = 60 * 60 * 1000;             // 1 hour — scheduler look-ahead
const DOMAIN_SCHEDULER_INTERVAL_MS = 10 * 60 * 1000;            // 10 min — scheduler tick cadence

// ─── Protocol-tunable constants (VERIFY_CAPS, DISPUTE, JURY, APPEAL, etc.) ──
// These now live in shared/protocol-constants.js, loaded from the genesis block.
// Import them from there: const { JURY, DISPUTE } = require("./protocol-constants");

// ─── Interest taxonomy ──────────────────────────────────────────────────────
// Curated vocabulary users select from on their profile (UPDATE_PROFILE.interests).
//
//   - Seeded with INITIAL_INTERESTS_SEED at first boot (every honest node
//     starts with the identical list — same code, same constant).
//   - Extended at runtime via INTEREST_REGISTERED txs, VP-attested (matches
//     VP_REGISTERED / NODE_REGISTERED governance pattern). New interests
//     can be added without a code release.
//   - Slug uniqueness enforced at commit (interests_registry PK on slug);
//     semantic-dupe prevention is off-chain federation policy (VP UI warns
//     about similar slugs before signing).
const INTEREST_SLUG_REGEX = /^[a-z][a-z0-9-]{1,38}[a-z0-9]$/;   // 3–40 chars, lowercase + digits + hyphens, starts with letter, no trailing hyphen
const INTEREST_LABEL_MAX_LEN = 80;
const MAX_INTERESTS_PER_PROFILE = 10;   // ceiling on tx.data.interests array length

// Closed category enum. Taxonomy at this level is far more stable than
// individual interests, so locking the category vocabulary in code is
// acceptable — adding a new top-level category is a code release. Adding
// a new interest UNDER an existing category is dynamic via
// INTEREST_REGISTERED. Used by validators (reject unknown category) and
// by the FE to group the checkbox list visually.
const INTEREST_CATEGORIES = Object.freeze({
  TECH: "tech",
  SCIENCE: "science",
  HUMANITIES: "humanities",
  ARTS: "arts",
  BUSINESS: "business",
  LIFESTYLE: "lifestyle",
});
const INTEREST_CATEGORY_VALUES = Object.freeze(new Set(Object.values(INTEREST_CATEGORIES)));

// ─── Platform-link (social account linking) ─────────────────────────────────
// Used by schemas/link-platform.validateRequest + schemas/unlink-platform.
// Adding a new platform here lets users link it without any other code
// change; handle extraction also needs a regex entry in
// services/bio-fetcher.EXTRACTORS.
const PLATFORM_MAX_LENGTH = 50;

// Server-side replay-attack window. The user's signed claim's claimed_at
// must be within this many ms of the API node's nowMs() — older claims
// are rejected at validateRequest.
const CLAIM_MAX_AGE_MS = 15 * 60 * 1000;

const ALLOWED_PLATFORMS = Object.freeze({
  twitter: [/^https?:\/\/(www\.)?(twitter|x)\.com\/[^/?#]/i],
  x: [/^https?:\/\/(www\.)?(twitter|x)\.com\/[^/?#]/i],
  linkedin: [/^https?:\/\/(www\.)?linkedin\.com\/in\/[^/?#]/i],
  youtube: [
    /^https?:\/\/(www\.)?youtube\.com\/@[^/?#]/i,
    /^https?:\/\/(www\.)?youtube\.com\/c\/[^/?#]/i,
    /^https?:\/\/(www\.)?youtube\.com\/channel\/[^/?#]/i,
  ],
  facebook: [/^https?:\/\/(www\.)?facebook\.com\/[^/?#]/i],
  instagram: [/^https?:\/\/(www\.)?instagram\.com\/[^/?#]/i],
  reddit: [/^https?:\/\/(www\.)?reddit\.com\/u(?:ser)?\/[^/?#]/i],
  github: [/^https?:\/\/(www\.)?github\.com\/[^/?#]/i],
  medium: [
    /^https?:\/\/(www\.)?medium\.com\/@[^/?#]/i,
    /^https?:\/\/[^.]+\.medium\.com/i,
  ],
  soundcloud: [/^https?:\/\/(www\.)?soundcloud\.com\/[^/?#]/i],
  tiktok: [/^https?:\/\/(www\.)?tiktok\.com\/@[^/?#]/i],
  spotify: [/^https?:\/\/open\.spotify\.com\/[^/?#]/i],
  substack: [/^https?:\/\/[^.]+\.substack\.com/i],
  devto: [/^https?:\/\/(www\.)?dev\.to\/[^/?#]/i],
  bluesky: [/^https?:\/\/bsky\.app\/profile\/[^/?#]/i],
  threads: [/^https?:\/\/(www\.)?threads\.net\/@[^/?#]/i],
  mastodon: [/^https?:\/\/[^/]+\/@[^/?#]/i],
  // Rooverse — human-only social platform served from web.rooverse.app.
  // OIDC/login-gated (no static bio to scrape), so linking is OAuth-only
  // (see OAUTH_REQUIRED_PLATFORMS) and intentionally has NO bio-fetcher
  // EXTRACTOR entry — the handle comes from the VP OAuth attestation, not a
  // scraped bio. The public profile path is not fixed, so match the host
  // plus any non-empty first path segment.
  rooverse: [/^https?:\/\/(www\.|web\.)?rooverse\.app\/[^/?#]/i],
});

// Platforms that render bios with JavaScript or are login-gated — static
// HTML scraping cannot verify ownership. Linking these requires a VP
// OAuth proof on the link request (vp_oauth_signature + vp_id).
const OAUTH_REQUIRED_PLATFORMS = Object.freeze(new Set([
  "twitter", "x", "instagram", "tiktok", "threads", "facebook", "linkedin", "youtube",
  "rooverse",
]));

// Non-public address space (loopback, RFC1918, CGNAT, link-local/IMDS,
// multicast/reserved, plus v4-embedding IPv6 transition prefixes). Outbound
// profile fetches must never connect here (SSRF guard).
const PRIVATE_NETWORK_CIDRS = Object.freeze([
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.0.0/24",
  "192.0.2.0/24",
  "192.168.0.0/16",
  "198.18.0.0/15",
  "198.51.100.0/24",
  "203.0.113.0/24",
  "224.0.0.0/3",
  "::/128",
  "::1/128",
  // v4-mapped (::ffff:0:0/96) is intentionally absent: net.BlockList models
  // every IPv4 as v4-mapped, so listing it would block ALL v4. Consumers must
  // unwrap v4-mapped addresses and re-check the embedded IPv4 instead.
  "64:ff9b::/96",
  "100::/64",
  "2001::/32",
  "2001:db8::/32",
  "2002::/16",
  "fc00::/7",
  "fe80::/10",
  "ff00::/8",
]);

const INITIAL_INTERESTS_SEED = Object.freeze([
  // Tech
  { slug: "ai-ml", label: "AI & Machine Learning", category: "tech" },
  { slug: "web-dev", label: "Web Development", category: "tech" },
  { slug: "devops", label: "DevOps & Infrastructure", category: "tech" },
  { slug: "crypto-blockchain", label: "Crypto & Blockchain", category: "tech" },
  { slug: "cybersecurity", label: "Cybersecurity", category: "tech" },
  { slug: "data-science", label: "Data Science", category: "tech" },
  // Science
  { slug: "climate", label: "Climate Science", category: "science" },
  { slug: "biology", label: "Biology & Life Sciences", category: "science" },
  { slug: "physics", label: "Physics & Cosmology", category: "science" },
  { slug: "chemistry", label: "Chemistry", category: "science" },
  { slug: "neuroscience", label: "Neuroscience", category: "science" },
  { slug: "space-exploration", label: "Space Exploration", category: "science" },
  // Humanities
  { slug: "philosophy", label: "Philosophy", category: "humanities" },
  { slug: "history", label: "History", category: "humanities" },
  { slug: "psychology", label: "Psychology", category: "humanities" },
  { slug: "economics", label: "Economics", category: "humanities" },
  { slug: "politics", label: "Politics & Policy", category: "humanities" },
  // Arts
  { slug: "music", label: "Music", category: "arts" },
  { slug: "film", label: "Film & TV", category: "arts" },
  { slug: "literature", label: "Literature", category: "arts" },
  { slug: "visual-arts", label: "Visual Arts & Design", category: "arts" },
  { slug: "gaming", label: "Gaming", category: "arts" },
  // Business
  { slug: "startups", label: "Startups & Entrepreneurship", category: "business" },
  { slug: "investing", label: "Investing & Finance", category: "business" },
  { slug: "marketing", label: "Marketing & Branding", category: "business" },
  // Lifestyle
  { slug: "fitness-health", label: "Fitness & Health", category: "lifestyle" },
  { slug: "food-cooking", label: "Food & Cooking", category: "lifestyle" },
  { slug: "travel", label: "Travel", category: "lifestyle" },
  { slug: "sports", label: "Sports", category: "lifestyle" },
  { slug: "parenting", label: "Parenting & Family", category: "lifestyle" },
]);

// ─── Transaction types ────────────────────────────────────────────────────────
const TX_TYPES = Object.freeze({
  // Identity
  REGISTER_IDENTITY: "REGISTER_IDENTITY",
  UPDATE_DEVICE_BINDING: "UPDATE_DEVICE_BINDING",
  UPDATE_PROFILE: "UPDATE_PROFILE",
  LINK_PLATFORM: "LINK_PLATFORM",
  UNLINK_PLATFORM: "UNLINK_PLATFORM",
  // Organization roster. INVITED is org-signed, ADDED is signed by the
  // invited person (consent on both sides is on chain), REMOVED by either
  // party. Rows live in org_members (canonical); see schemas/_org-members.js.
  ORG_MEMBER_INVITED: "ORG_MEMBER_INVITED",
  ORG_MEMBER_INVITE_CANCELLED: "ORG_MEMBER_INVITE_CANCELLED",
  ORG_MEMBER_ADDED: "ORG_MEMBER_ADDED",
  ORG_MEMBER_REMOVED: "ORG_MEMBER_REMOVED",
  // The organization alone changes an active member's roster roles
  // (node 2.9.26, gated on ORG_MEMBER_ROLES_CHANGE.ACTIVATION_MS).
  ORG_MEMBER_ROLES_CHANGED: "ORG_MEMBER_ROLES_CHANGED",
  // A lab_issued org's real registry number, attached to the same TIP-ID.
  // VP-signed, org-cosigned; see schemas/org-registry-attached.js.
  ORG_REGISTRY_ATTACHED: "ORG_REGISTRY_ATTACHED",
  // GH #60 — key rotation + recovery. Both append a new entity_keys row
  // and close the prior active one atomically at commit. KEY_ROTATED is
  // signed by the OLD key (user proves possession); KEY_RECOVERY is
  // signed by an approving VP (user lost OLD key; VP attests recovery
  // after off-chain re-verification).
  KEY_ROTATED: "KEY_ROTATED",
  KEY_RECOVERY: "KEY_RECOVERY",
  // Prescan review pipeline — human reviewer auditing whether the AI
  // prescan's HIGH/CRITICAL flag was correct. Single-reviewer gate
  // between prescan flag and public CONTENT_DISPUTED. On DAG for
  // federation consistency; UI policy filters dismissed reviews from
  // public surfaces.
  PRESCAN_REVIEW_TRIGGERED: "PRESCAN_REVIEW_TRIGGERED",
  PRESCAN_REVIEW_DISMISSED: "PRESCAN_REVIEW_DISMISSED",
  PRESCAN_REVIEW_CONFIRMED: "PRESCAN_REVIEW_CONFIRMED",
  PRESCAN_REVIEW_RECUSED: "PRESCAN_REVIEW_RECUSED",
  PRESCAN_REVIEW_CLAIMED: "PRESCAN_REVIEW_CLAIMED",
  PRESCAN_REVIEW_CLOSED: "PRESCAN_REVIEW_CLOSED",
  // Async prescan: emitted by the worker on the assigned API node (or a
  // failover leader) once the classifier call returns. Carries the
  // probability/tier/modality breakdown for downstream consumers.
  PRESCAN_COMPLETED: "PRESCAN_COMPLETED",
  // Domain binding (org-only)
  BIND_DOMAIN: "BIND_DOMAIN",
  UNBIND_DOMAIN: "UNBIND_DOMAIN",
  // One owner-signed record per version of a whole protected site; rows live
  // in site_snapshots (canonical), chained per domain by seq.
  SITE_SNAPSHOT: "SITE_SNAPSHOT",
  // Content
  REGISTER_CONTENT: "REGISTER_CONTENT",
  UPDATE_ORIGIN: "UPDATE_ORIGIN",
  UPDATE_REGISTERED_URLS: "UPDATE_REGISTERED_URLS",
  CONTENT_RETRACTED: "CONTENT_RETRACTED",
  // Trust
  CONTENT_VERIFIED: "CONTENT_VERIFIED",
  CONTENT_DISPUTED: "CONTENT_DISPUTED",
  // Adjudication
  AI_CLASSIFIER_RESULT: "AI_CLASSIFIER_RESULT",
  JURY_SUMMONS: "JURY_SUMMONS",
  JURY_VOTE_COMMIT: "JURY_VOTE_COMMIT",
  JURY_VOTE_REVEAL: "JURY_VOTE_REVEAL",
  ADJUDICATION_RESULT: "ADJUDICATION_RESULT",
  APPEAL_FILED: "APPEAL_FILED",
  APPEAL_RESULT: "APPEAL_RESULT",
  SCORE_UPDATE: "SCORE_UPDATE",
  // Revocation
  REVOKE_VOLUNTARY: "REVOKE_VOLUNTARY",
  REVOKE_VP: "REVOKE_VP",
  REVOKE_DECEASED: "REVOKE_DECEASED",
  REVOKE_DEVICE: "REVOKE_DEVICE",
  // Governance
  VP_REGISTERED: "VP_REGISTERED",
  VP_SUSPENDED: "VP_SUSPENDED",
  NODE_REGISTERED: "NODE_REGISTERED",
  // Node self-service update of its public API base URL. Envelope-signed
  // by the node's own registered key — only the node itself can repoint
  // where peers redirect reviewers for its media bytes.
  NODE_ENDPOINT_UPDATED: "NODE_ENDPOINT_UPDATED",
  // Interest taxonomy — VP-attested registry entries. Each tx adds a
  // {slug, label} row to interests_registry. Users reference these slugs
  // in their UPDATE_PROFILE.interests selection. Genesis seeds the initial
  // taxonomy from INITIAL_INTERESTS_SEED below; later additions arrive
  // through this tx type.
  INTEREST_REGISTERED: "INTEREST_REGISTERED",
  // Consensus committee rotation (§4 + #34 chain-of-trust). Carries the
  // new committee's [{node_id, public_key}] records along with ≥2f+1
  // signatures from the PREVIOUS committee endorsing the transition.
  // Pubkeys travel inline so a snapshot-importing joiner can verify the
  // chain without trusting the peer-provided nodes table.
  COMMITTEE_ROTATION: "COMMITTEE_ROTATION",
});

// Frozen lookup set built once from TX_TYPES values. Used by validators and
// services that need O(1) "is this a known tx type?" checks (tx-validator,
// activity feed type filter, etc.) without each caller rebuilding the set.
const TX_TYPE_SET = Object.freeze(new Set(Object.values(TX_TYPES)));

// ─── Dispute timeline / episode constants ───────────────────────────────────
// Read-side projection helpers used by node/src/services/dispute-service.js
// to build the dispute case + timeline view. Pure data — no consensus role.

// Public dispute_id is the first DISPUTE_SHORT_ID_LEN hex chars of
// dispute_tx_id. 48 bits is well clear of collision risk for dispute volume,
// short enough for URLs and copy-paste. Lookup is a prefix scan; ambiguous
// prefixes return 409 so callers can extend.
const DISPUTE_SHORT_ID_LEN = 12;

// Tx types that belong to a dispute episode (everything except the
// CONTENT_DISPUTED root tx itself, which always anchors the episode).
// Order here is irrelevant — used as an enumeration set; sort order
// across an episode is governed by DISPUTE_EVENT_PRIORITY.
const DISPUTE_EPISODE_TX_TYPES = Object.freeze([
  TX_TYPES.AI_CLASSIFIER_RESULT,
  TX_TYPES.JURY_SUMMONS,
  TX_TYPES.JURY_VOTE_COMMIT,
  TX_TYPES.JURY_VOTE_REVEAL,
  TX_TYPES.ADJUDICATION_RESULT,
  TX_TYPES.APPEAL_FILED,
  TX_TYPES.APPEAL_RESULT,
]);

// Logical-event ordering used as a SECONDARY sort key in
// collectEpisodeEvents. Many events in a dispute episode are produced in
// the same atomic submitBatch (CONTENT_DISPUTED + AI_CLASSIFIER_RESULT +
// 7× JURY_SUMMONS, all built from `new Date().toISOString()` calls within
// microseconds), so they share an ISO timestamp at millisecond resolution.
// Sorting on timestamp alone tiebreaks via tx_id (a content hash with no
// semantic meaning), which can put "AI screening" above "Dispute filed"
// in the UI even though the dispute logically precedes its own classifier.
// This priority restores the human-meaningful order whenever timestamps
// collide. Pure data, no DAG state, no determinism risk.
const DISPUTE_EVENT_PRIORITY = Object.freeze({
  [TX_TYPES.CONTENT_DISPUTED]: 0,
  [TX_TYPES.AI_CLASSIFIER_RESULT]: 1,
  [TX_TYPES.JURY_SUMMONS]: 2,
  [TX_TYPES.JURY_VOTE_COMMIT]: 3,
  [TX_TYPES.JURY_VOTE_REVEAL]: 4,
  [TX_TYPES.ADJUDICATION_RESULT]: 5,
  [TX_TYPES.APPEAL_FILED]: 6,
  [TX_TYPES.APPEAL_RESULT]: 7,
  [TX_TYPES.PRESCAN_REVIEW_CLOSED]: 8,
});


// ─── Tx-rejection reason codes (#64 follow-up: no-loss invariant) ───────────
// Stable wire-format identifiers for why a tx that was admitted past the
// API layer didn't make it into dag.txs. Persisted into the
// `tx_rejections` table by every drop site between mempool admission and
// commit, surfaced via `GET /v1/dag/tx/:txId/outcome`. See dag.js
// `saveTxRejection`.
//
// Adding a new reason: keep the value snake_case and stable forever — old
// rows will outlive any rename. Removing one is a wire-compat break.
// Owner-chain stale-head retry cap: how many times the accepting node will
// rebuild prev + requeue a tx that lost the OWNER_HEAD_STALE race before giving
// up. Per-node local liveness bound (mempool is not consensus state).
const OWNER_HEAD_STALE_MAX_RETRIES = 8;

// Pending-head freshness bound for same-owner burst chaining: a sealed-but-
// uncommitted tx older than this stops being a chain base. Must exceed a deep
// lane's worst-case commit latency , expiry mid-flight makes the next seal a
// SIBLING and cascades (2026-07-12); a lost tx still unblocks via ghost rebuild.
const PENDING_OWNER_HEAD_TTL_MS = 180_000;

const TX_REJECTION_REASON = Object.freeze({
  // Site 1 — mempool admission (post-API, pre-batch)
  MEMPOOL_FULL: "mempool_full",
  MEMPOOL_MISSING_TX_ID: "missing_tx_id",
  // Site 2 — mempool TTL eviction
  MEMPOOL_TTL_EXPIRED: "mempool_ttl_expired",
  // Site 3 — consensus-layer drops (narwhal handleIncomingBatch)
  BATCH_BEYOND_HORIZON: "batch_beyond_horizon",
  BATCH_SIG_INVALID: "batch_sig_invalid",
  BATCH_AUTHOR_UNREGISTERED: "batch_author_unregistered",
  BATCH_EQUIVOCATION: "batch_equivocation",
  BATCH_DECODE_FAILED: "batch_decode_failed",
  // A tx sealed into this node's own certificate that no committed anchor ever
  // reached: the certificate is being pruned and the tx was never committed or
  // rejected. Recorded only then, when it can no longer commit.
  SEALED_NEVER_COMMITTED: "sealed_never_committed",
  // Site 4 — commit-handler revalidation (business-rules check at commit time)
  // Owner-chain prev[0] no longer matches the owner's committed head , a
  // concurrent same-owner tx committed first. The accepting node rebuilds prev
  // and requeues (bounded); invisible to the client.
  OWNER_HEAD_STALE: "owner_head_stale",
  IDENTITY_ALREADY_REGISTERED: "identity_already_registered",
  CONTENT_ALREADY_REGISTERED: "content_already_registered",
  DOMAIN_ALREADY_CLAIMED: "domain_already_claimed",
  VERIFIER_NOT_AUTHORIZED: "verifier_not_authorized",
  CLEAN_RECORD_VIOLATION: "clean_record_violation",
  // Registration-credit SCORE_UPDATE that would exceed the per-day / per-month /
  // lifetime cap (a burst raced past the emitter's stale headroom read).
  REG_CREDIT_CAP_REACHED: "reg_credit_cap_reached",
  REVALIDATION_FAILED: "revalidation_failed",
  // Signer (or cosigner) key already retired by a rotation / recovery when the
  // round certified; see KEY_RETIREMENT_GRACE_MS.
  SIGNER_KEY_RETIRED: "signer_key_retired",
  // SITE_SNAPSHOT whose prev/seq no longer extends the domain's latest snapshot
  // (another snapshot committed first); the owner signs the next one again.
  SITE_SNAPSHOT_STALE: "site_snapshot_stale",
  // SITE_SNAPSHOT witness from an inactive VP, or a malformed witness.
  SITE_SNAPSHOT_WITNESS_INVALID: "site_snapshot_witness_invalid",
  // Site 5 — generic fallback for unexpected drops; always logs detail.
  TX_DECODE_FAILED: "tx_decode_failed",
});

// ─── Media size limits (node-local; TIP_MAX_*_BYTES env overrides) ───────────
// Operator storage policy, not protocol: media bytes live only on the receiving
// node and never enter consensus, so nodes may differ. Genesis content_limits
// stays the founding record until a PROTOCOL_PARAM_UPDATE tx exists.
const MEDIA_LIMITS = Object.freeze({
  max_video_bytes: 15 * 1024 * 1024 * 1024,  // 15 GiB
  max_image_bytes: 1024 * 1024 * 1024,       // 1 GiB
  max_audio_bytes: 1024 * 1024 * 1024,       // 1 GiB
  max_document_bytes: 1024 * 1024 * 1024,    // 1 GiB
  max_text_bytes: 10 * 1024 * 1024,          // 10 MB
});

// Document types accepted as media, each recognised from its own bytes
// (media-upload.detectMime), never from the client's claim. Not scanned by
// the classifier yet; the prescan records them as not scanned.
const DOCUMENT_MIMES = Object.freeze({
  PDF: "application/pdf",
  RTF: "application/rtf",
  DOCX: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  PPTX: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
  XLSX: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  ODT: "application/vnd.oasis.opendocument.text",
  ODP: "application/vnd.oasis.opendocument.presentation",
  ODS: "application/vnd.oasis.opendocument.spreadsheet",
  EPUB: "application/epub+zip",
});
const DOCUMENT_MIME_VALUES = Object.freeze(Object.values(DOCUMENT_MIMES));
// Provider label on a document's media_results entry (probability null) and
// on the verdict of a post with nothing else to scan.
const PRESCAN_DOCUMENT_NOT_SCANNED = "document_not_scanned";
// Bytes kept from each end of an upload for type detection: a ZIP's first
// entry sits at the start, its full member list (central directory) at the end.
const MEDIA_SNIFF_HEAD_BYTES = 64 * 1024;
const MEDIA_SNIFF_TAIL_BYTES = 1024 * 1024;

// S3 rejects a single CopyObject over 5 GB; a bigger staged object is promoted
// with a server-side multipart copy in S3_COPY_PART_BYTES ranges.
const S3_SINGLE_COPY_MAX_BYTES = 5 * 1024 * 1024 * 1024;
const S3_COPY_PART_BYTES = 1024 * 1024 * 1024;
const S3_COPY_CONCURRENCY = 4;

// Chunked upload finalize (re-hash from S3 + promote) outlives a proxied HTTP
// round-trip for large files: complete() answers within SYNC_WAIT or returns
// 202 and the client polls status() until the persisted outcome appears.
const UPLOAD_SESSION_STATE = Object.freeze({
  UPLOADING: "uploading",
  FINALIZING: "finalizing",
  COMPLETE: "complete",
  FAILED: "failed",
});
// Consumer network gear (VPNs, AV proxies, NATs) resets a response-less request
// at ~30 s; a small file still finalizes inside this window in one round trip.
const CHUNKED_COMPLETE_SYNC_WAIT_MS = 8_000;
const CHUNKED_STATUS_POLL_MS = 5_000;
const CHUNKED_RESULT_TTL_MS = 60 * 60_000;     // finished session kept for pickup
// The re-hash streams the whole object; a body drop mid-way (minutes for
// multi-GB) is re-read from the start rather than failing the upload.
const CHUNKED_REHASH_ATTEMPTS = 3;
const CHUNKED_REHASH_RETRY_MS = 2_000;

// Multipart parts: S3 bounds a part to [5 MiB, 5 GiB] and an upload to 10,000
// parts; the last part number is reserved for the ETag probe below.
const UPLOAD_PART_MIN_BYTES = 5 * 1024 * 1024;
const UPLOAD_PART_MAX_BYTES = 5 * 1024 * 1024 * 1024;
const UPLOAD_PART_MAX_COUNT = 9_999;
const UPLOAD_PART_LEGACY_BYTES = 10 * 1024 * 1024;  // sessions persisted before part_size
// Adaptive sizing aims at ~TARGET parts between FLOOR and CAP. The cap bounds
// what a failed part re-sends and what a browser holds in flight.
const UPLOAD_PART_ADAPTIVE_TARGET = 100;
const UPLOAD_PART_ADAPTIVE_FLOOR_BYTES = 8 * 1024 * 1024;
const UPLOAD_PART_ADAPTIVE_CAP_BYTES = 32 * 1024 * 1024;
// Whether a part's ETag is its MD5 depends on the bucket's encryption (not under
// SSE-KMS). Probed per session by uploading these bytes as the reserved part; the
// client never lists it in complete, so S3 discards it with the upload.
const UPLOAD_ETAG_PROBE_PART_NUMBER = 10_000;
const UPLOAD_ETAG_PROBE_TEXT = "tip-etag-probe-1";
// Part URLs must outlive a multi-hour upload; a leaked one can only overwrite a
// part, which complete's re-hash catches. GET presigns stay at the 300 s default.
const UPLOAD_PART_PRESIGN_TTL_SEC = 7_200;
// Opt-in per-part integrity: the client sends each part's CRC32 before the PUT,
// the URL is signed with it, and S3 rejects a part whose bytes differ (BadDigest).
// Once a multipart upload is checksum-typed S3 wants a checksum on every part and
// again at complete, so the mode is fixed per session at init.
const UPLOAD_CHECKSUM_CRC32 = "crc32";
const UPLOAD_PART_URL_BATCH_MAX = 64;

// ─── Score display modes (v2 FIX-06) ─────────────────────────────────────────
const SCORE_DISPLAY = Object.freeze({
  FULL_PUBLIC: "FULL_PUBLIC",
  TIER_ONLY: "TIER_ONLY",   // default
  VERIFIED_ONLY: "VERIFIED_ONLY",
});

// ─── Jurisdiction tiers (v2 FIX-08) ──────────────────────────────────────────
const JURISDICTION_TIERS = Object.freeze({
  GREEN: "green",
  AMBER: "amber",
  RED: "red",
});

// ─── HTTP headers ─────────────────────────────────────────────────────────────
const HTTP_HEADERS = Object.freeze({
  AUTHOR: "TIP-Author",
  CONTENT: "TIP-Content",
  ORIGIN: "TIP-Origin",
  TRUST_SCORE: "TIP-Trust-Score",
  SIGNATURE: "TIP-Signature",
  TIER: "TIP-Tier",
  VP_ID: "TIP-VP-ID",
});

// ─── API paths ────────────────────────────────────────────────────────────────
const API_PATHS = Object.freeze({
  HEALTH: "/health",
  // Identity
  IDENTITY_REGISTER: "/v1/identity/register",
  IDENTITY_RESOLVE: "/v1/identity/:tipId",
  IDENTITY_SCORE: "/v1/identity/:tipId/score",
  IDENTITY_HISTORY: "/v1/identity/:tipId/history",
  // Content
  CONTENT_REGISTER: "/v1/content/register",
  CONTENT_RESOLVE: "/v1/content/:ctid",
  CONTENT_VERIFY: "/v1/content/:ctid/verify",
  CONTENT_DISPUTE: "/v1/content/:ctid/dispute",
  // DAG
  DAG_TX: "/v1/dag/tx",
  DAG_TX_BY_ID: "/v1/dag/tx/:txId",
  DAG_TX_OUTCOME: "/v1/dag/tx/:txId/outcome",
  // Revocations
  REVOCATIONS: "/v1/revocations",
  // VP
  VP_REGISTER: "/v1/vp/register",
  VP_RESOLVE: "/v1/vp/:vpId",
  // Dedup (ZK proof — never returns hash)
  DEDUP_CHECK: "/v1/dedup/check",
  // State attestation (2f+1-signed root from latest commit)
  STATE_ROOT: "/v1/state-root",
  // Node
  NODE_INFO: "/v1/node/info",
  NODE_PEERS: "/v1/node/peers",
  NODE_SYNC: "/v1/node/sync",
});

// ─── Protocol metadata ────────────────────────────────────────────────────────
const PROTOCOL = Object.freeze({
  name: "Trust Identity Protocol",
  short: "TIP",
  // Bound into the hashed genesis payload: changing it changes genesis_hash and
  // every node fail-stops at boot. The node's own build version is separate
  // (config.nodeVersion / TIP_BUILD_VERSION).
  version: "2.0.0",
  specUrl: "https://theailab.org/trust-identity-protocol",
  license: "CC-BY-4.0",
  issuer: "The AI Lab Intelligence Unobscured, Inc.",
  issuerUrl: "https://theailab.org",
});

// GH #51 — crypto agility. Algorithm identifier for each key-bearing
// row (identities, nodes, verification_providers). Bound to the KEY
// rather than to each signature so:
//   - signatures stay compact (no per-sig overhead)
//   - no JWT-style "alg: none" downgrade attack possible
//   - future algorithm rotation = KEY_ROTATED tx replacing key + algorithm atomically
// Genesis bootstrap defaults every key to ML_DSA_65; new algorithms
// add a branch in verifyWithAlgorithm and a new constant here.
const SIGNATURE_ALGORITHM = Object.freeze({
  ML_DSA_65: "ml-dsa-65",
  // Future:
  // ML_DSA_87:                          "ml-dsa-87",                              // larger pq, stronger margin
  // SLH_DSA_128S:                       "slh-dsa-128s",                           // FIPS 205 stateless hash-based
  // HYBRID_ML_DSA_65_ECDSA_P256:        "hybrid-ml-dsa-65-ecdsa-p256",            // transition hybrid
});
const SIGNATURE_ALGORITHM_VALUES = Object.freeze(new Set(Object.values(SIGNATURE_ALGORITHM)));
const SIGNATURE_ALGORITHM_DEFAULT = SIGNATURE_ALGORITHM.ML_DSA_65;

// GH #51 — enum of tip_id-bearing field names on tx.data. Schemas
// whose SIGNED_BY = "subject" declare `SUBJECT_TIP_ID_FIELD` as one of
// these values so the signature dispatcher knows which field on
// tx.data carries the subject's tip_id. Centralised so the set is
// type-locked (no typos) and Python parity uses the same enum.
const TIP_ID_FIELDS = Object.freeze({
  TIP_ID: "tip_id",                       // most schemas (register-identity, update-profile, register-domain, ...)
  SIGNER_TIP_ID: "signer_tip_id",         // content-register (CNA-2.2 attributed publisher)
  REVIEWER_TIP_ID: "reviewer_tip_id",     // prescan-review-confirmed / dismissed / recused
  AUTHOR_TIP_ID: "author_tip_id",         // prescan-review-accept-correction / dispute, update-origin, content-retracted
  JUROR_TIP_ID: "juror_tip_id",           // jury vote commit / reveal
  APPELLANT_TIP_ID: "appellant_tip_id",   // appeal filed
  VERIFIER_TIP_ID: "verifier_tip_id",     // content-verified
  DISPUTER_TIP_ID: "disputer_tip_id",     // content-disputed (user-mode)
  ORG_TIP_ID: "org_tip_id",               // org-member-invited (the inviting organization)
  MEMBER_TIP_ID: "member_tip_id",         // org-member-added (the accepting person)
});
const TIP_ID_FIELD_VALUES = Object.freeze(new Set(Object.values(TIP_ID_FIELDS)));

// GH #51 — VP-id field discriminator. Same pattern as TIP_ID_FIELDS:
// VP-signed schemas declare WHICH field on tx.data carries the
// signing VP's vp_id, since the codebase has three usages today:
//   - "vp_id" for new registrations (REGISTER_IDENTITY)
//   - "approving_vp_id" for council-style attestations (VP_REGISTERED, NODE_REGISTERED)
//   - "issuing_vp_id" for revocations (REVOKE_*)
const VP_ID_FIELDS = Object.freeze({
  VP_ID: "vp_id",
  APPROVING_VP_ID: "approving_vp_id",
  ISSUING_VP_ID: "issuing_vp_id",
});
const VP_ID_FIELD_VALUES = Object.freeze(new Set(Object.values(VP_ID_FIELDS)));

// GH #51 — unified signature storage. The set of kinds that a schema's
// SIGNED_BY discriminator can take. Each kind tells `verifyTxSignature`
// how to resolve the signer's public key:
//   - "subject" → look up via schema.resolveSubject(tx, dag) (defaults
//                  to dag.getIdentity(tx.data.tip_id) when the schema
//                  doesn't override)
//   - "node"    → dag.getNode(tx.data.node_id).public_key
//   - "vp"      → dag.getVerificationProvider(tx.data.vp_id).public_key
//                  (covers both regular VP-signed txs and the founding-
//                   VP-signed ring identities at genesis — same lookup
//                   path, same trust model, just different context)
const SIGNED_BY_KIND = Object.freeze({
  SUBJECT: "subject",
  NODE: "node",
  VP: "vp",
});
const SIGNED_BY_KIND_VALUES = Object.freeze(new Set(Object.values(SIGNED_BY_KIND)));

// GH #51 — unified signature storage. The two scopes a schema can
// declare for its tx.signature:
//   - "envelope" → outer signature over canonicalTx(tx) (whole envelope:
//                   tx_type + data + timestamp + prev)
//   - "body"     → signature over a schema-declared subset of tx.data;
//                   typical for client-signed flows where the client
//                   computes the payload BEFORE the node adds chain
//                   metadata (timestamp, prev, tx_id)
const SIGNATURE_SCOPE = Object.freeze({
  ENVELOPE: "envelope",
  BODY: "body",
});
const SIGNATURE_SCOPE_VALUES = Object.freeze(new Set(Object.values(SIGNATURE_SCOPE)));

// Cap for the per-node locally-verified tx cache (consensus/index.js).
const LOCALLY_VERIFIED_TX_CACHE_CAP = 20000;

// Native ML-DSA verify fast-path (shared/crypto.js).
const NATIVE_MLDSA_KEY_CACHE_CAP = 2000;
const MLDSA65_PUBKEY_BYTES = 1952;
const MLDSA65_PRIVKEY_BYTES = 4032;

// Classifier fallback circuit breaker (services/classifier-local.js).
const CLASSIFIER_BREAK_AFTER = 3;
const CLASSIFIER_COOLDOWN_MS = 60000;

// GET /v1/stats/scoring recomputes an O(identities) aggregate; memoize it so
// repeated dashboard scrapes don't recompute on every hit.
const STATS_SCORING_CACHE_MS = 15000;

// Author reward for registering content: +1 per REGISTER_CONTENT, clamped by
// the smallest remaining headroom of per-day / per-month / lifetime-total (the
// content sub-score ceiling), so it can't be farmed. Delta is computed once at
// emission and frozen into the paired SCORE_UPDATE (reason `reg_credit:<ctid>`);
// reversed (`reg_credit_rev:<ctid>`) when a dispute is upheld against the author.
// Lives in code (not genesis) until PROTOCOL_PARAM_UPDATE governance ships;
// changing genesis on the live chain is not an option. ACTIVATION_MS gates the
// award on so the fleet turns it on together after all nodes are upgraded (set
// to a future epoch-ms at deploy; 0 = active immediately, e.g. for tests).
const REGISTER_CREDIT = Object.freeze({
  BASE: 1,
  PER_DAY: 3,
  PER_MONTH: 15,
  TOTAL: 350,
  ACTIVATION_MS: 1784522400000, // 2026-07-20 04:40:00 UTC mainnet activation
  // Commit-time cap is a new reject rule; a mixed fleet would fork, so gate it
  // on this epoch-ms. The default IS the mainnet epoch, so a new node needs no
  // env; TIP_REG_CREDIT_CAP_ACTIVATION_MS exists for networks with their own history.
  CAP_ENFORCE_ACTIVATION_MS: 1784836800000, // 2026-07-23 20:00:00 UTC mainnet activation

  AWARD_REASON_PREFIX: "reg_credit:",
  REVERSAL_REASON_PREFIX: "reg_credit_rev:",
  RESTORE_REASON_PREFIX: "reg_credit_restore:",
});

// Adjudication is personal-only: one person can incorporate many companies, so
// org votes/disputes scale with an attacker's budget. New commit-time reject
// rule, so gated on tx.timestamp to keep a mixed fleet from forking.
const ADJUDICATION_PERSONAL_ONLY_ACTIVATION_MS = 1786114800000; // 2026-08-07 15:00:00 UTC

// Website protection. From this instant (frozen tx.timestamp, so a mixed fleet
// cannot fork): a personal TIP-ID may bind a domain as well as an
// organization, a live binding stops any other signer registering that site's
// pages, and a binding past its expires_at no longer blocks a new owner.
const WEBSITE_PROTECTION_ACTIVATION_MS = 1793491200000; // 2026-11-01 00:00:00 UTC

// Owner takeover. From this instant a protected site's owner (or an active
// member of an owning organization) registering one of the site's pages
// takes the address over from a record by anyone else: that record keeps
// its CTID but loses the address. Same consensus discipline as above.
const URL_TAKEOVER_ACTIVATION_MS = 1794700800000; // 2026-11-15 00:00:00 UTC

// Domain release. From this instant (judged at max(tx.timestamp, certificate
// time)) UNBIND_DOMAIN commits only as the owner's signed release or after the
// owner's TIP-ID is revoked; before it the original node-only rule replays.
const DOMAIN_RELEASE_ACTIVATION_MS = 1794938400000; // 2026-11-17 18:00:00 UTC mainnet activation
const DOMAIN_RELEASE = Object.freeze({
  ACTION: "domain_release",
  MAX_AGE_MS: 15 * 60 * 1000,   // a release signature this old is refused
  SKEW_MS: 60 * 1000,           // and this far ahead (client clock skew)
});

// Site snapshots (SITE_SNAPSHOT). New commit rules, so judged at max(tx.timestamp,
// certificate time) against ACTIVATION_MS and the fleet upgrades first
// (TIP_SITE_SNAPSHOT_ACTIVATION_MS overrides it outside production only).
const SITE_SNAPSHOT = Object.freeze({
  ACTIVATION_MS: 1797292800000,          // 2026-12-15 00:00:00 UTC, provisional mainnet activation
  MIN_INTERVAL_MS: 10 * 60 * 1000,       // per domain, after the previous snapshot's tx time
  CAPTURE_SKEW_MS: 60 * 1000,            // captured_at may be this far ahead of the commit time
  MAX_PAGES: 1_000_000,                  // sanity ceiling only; what a node indexes is bounded by SITE_INGEST.MAX_PACK_BYTES
  // Optional signed field. A private snapshot's pack stays with the owner:
  // nodes keep the record but never fetch or index its pages.
  VISIBILITY: Object.freeze({ PRIVATE: "private" }),
  // For the operator's plan check only: a snapshot with no wacz_hash is "pages", one with an archive "capture".
  KIND: Object.freeze({ PAGES: "pages", CAPTURE: "capture" }),
  PROFILES: Object.freeze(["cf-web-1", "cf-web-2"]),
  HASH_PATTERN: /^[0-9a-f]{64}$/,        // SHAKE-256, 32 bytes, lowercase hex
  TX_ID_PATTERN: /^[0-9a-f]{64}$/,
  VP_ID_PATTERN: /^tip:\/\/vp\/[A-Za-z0-9._-]{1,128}$/,
  LIST_MAX: 100,
});

// A domain binding (or its renewal) applies once ceil(2n/3) of the committee have each
// checked the proof themselves; one node's BIND_DOMAIN is one attestation.
const DOMAIN_QUORUM = Object.freeze({
  ACTIVATION_MS: 1797292800000,          // 2026-12-15 00:00:00 UTC, provisional, with SITE_SNAPSHOT
  WINDOW_MS: 60 * 60 * 1000,             // attestations for one claim count together within this
  MAX_AHEAD_MS: 60 * 1000,               // verified_at may be this far ahead of the commit time
  RETRY_DELAYS_MS: Object.freeze([30 * 1000, 2 * 60 * 1000, 5 * 60 * 1000, 15 * 60 * 1000]),
  CONCURRENCY: 2,
  QUEUE_MAX: 1000,
  RECONCILE_MS: 10 * 60 * 1000,
});

// Off-DAG ingest of each committed snapshot's fingerprint pack (node-local,
// advisory, rebuildable). Packs come from TIP_SITE_ARCHIVE_URLS by pack_hash.
const SITE_INGEST = Object.freeze({
  PAGE_KEY_PREFIX: "site:",              // perceptual-index key: site:<snapshot tx_id>:<16 hex of SHAKE-256(url)>
  PASSAGE_PROFILE: "cf-web-1",           // document_passage profile for site paragraph keys
  MIN_SHARED_KEYS: 2,                    // distinct paragraph keys a page must share with a document to match
  MAX_PACK_BYTES: 64 * 1024 * 1024,      // downloaded (gzip) bytes; readPack caps the unpacked size
  FETCH_TIMEOUT_MS: 60 * 1000,
  RETRY_BASE_MS: 60 * 1000,              // doubles per failed attempt
  RETRY_MAX_MS: 6 * 60 * 60 * 1000,
  RECONCILE_MS: 10 * 60 * 1000,          // also picks up snapshots installed by state sync
  // A pack is unzipped, parsed and checked on a worker thread, never on the
  // consensus thread; pages come back in batches and are indexed in short slices.
  PACK_BATCH_PAGES: 50,
  SLICE_MS: 10,
  CHECK_TIMEOUT_MS: 5 * 60 * 1000,
  WORKER_HEAP_MB: 1024,                  // a pack past this fails on its own; the node is unaffected
  // Ingest writes share the node's one ordered persistence queue with consensus:
  // indexing adds a slice only while that queue is short and fresh, so commits wait
  // behind at most one slice and a slow disk never trips the 503 overload guard.
  MAX_QUEUED_WRITES: 2,
  MAX_OLDEST_WRITE_MS: 2000,
  WRITE_WAIT_MS: 25,
  // A slice is written once it holds this many rows (all tables), and after its
  // writes land the ingest rests as long as they took: at most half the disk.
  MAX_SLICE_ROWS: 1000,
  REUSE_LOOKBACK: 10,                    // earlier snapshots searched for one whose index rows can be reused
  // A page's index rows are stored and reused per part. The main text keeps the page key;
  // each picture and the extras get their own key, so one part can change or be pruned alone.
  PARTS: Object.freeze({ TEXT: "text", IMAGE: "image", EXTRAS: "extras" }),
  PART_SEPARATOR: "#",                   // <page key>#i<n> (n-th picture), <page key>#x (extras)
  IMAGE_PART: "i",
  EXTRAS_PART: "x",
  PROGRESS_MS: 2000,                     // an indexing snapshot's page count is saved at most this often
  // Per site, the newest snapshots kept in the index. An older one is pruned: its pages
  // and index rows go, except index rows a kept page still points at. Records stay.
  KEEP_SNAPSHOTS: 12,
  PRUNE_BATCH: 200,                      // page rows deleted per paced batch
  // A page's label is checked against its row in the newest earlier indexed version, so a
  // version waits for that one; past this (from its commit) it uses the newest done version.
  LABEL_BASE_WAIT_MS: 24 * 60 * 60 * 1000,
  PAGES_LIST_MAX: 500,                   // GET /v1/site/:domain/pages page size cap
  // failed: retried with backoff. mismatch: the pack named by pack_hash does not
  // match its record (header, pages, root, page labels), never retried; shown as not verified.
  // private: a private snapshot, never fetched. indexing: pack checked, pages being
  // indexed (pages = indexed so far); a restart resumes it. pruned: older than the
  // KEEP_SNAPSHOTS newest (pages = rows kept because newer pages still use them).
  STATES: Object.freeze({ PENDING: "pending", INDEXING: "indexing", DONE: "done", FAILED: "failed", MISMATCH: "mismatch", PRIVATE: "private", PRUNED: "pruned" }),
});

// Registered again. Copies of someone's content (same normalized
// content_hash, by an unconnected TIP-ID) registered from this instant tell
// the first author in their Inbox. Read side only, not consensus: nodes on
// either side of it never disagree about state, only about an Inbox item.
const REGISTERED_AGAIN_ACTIVATION_MS = 1793448000000; // 2026-10-31 12:00:00 UTC

// Domains where many people publish under one name. A binding on one of these
// (or its www.) never protects pages: one account must not lock everyone
// else's posts on the platform. A subdomain someone controls (alice.github.io)
// is its own site and is not on this list.
const SHARED_HOST_DOMAINS = Object.freeze([
  "x.com", "twitter.com", "t.co", "facebook.com", "fb.com", "fb.watch", "instagram.com",
  "linkedin.com", "lnkd.in", "youtube.com", "youtu.be", "tiktok.com", "threads.net", "threads.com",
  "reddit.com", "redd.it", "bsky.app", "truthsocial.com", "rooverse.app", "medium.com", "substack.com",
  "wordpress.com", "blogger.com", "blogspot.com", "ghost.io", "github.com", "github.io", "gitlab.com",
  "tumblr.com", "vimeo.com", "soundcloud.com", "spotify.com", "bandcamp.com", "discord.com", "discord.gg",
  "weibo.com", "weixin.qq.com", "qq.com", "beehiiv.com", "news.ycombinator.com", "scribd.com",
  "slideshare.net", "dev.to", "hashnode.com", "hashnode.dev", "pinterest.com", "pin.it", "mastodon.social",
  "t.me", "telegram.org", "whatsapp.com", "wa.me", "wix.com", "wixsite.com", "squarespace.com",
  "weebly.com", "netlify.app", "vercel.app", "pages.dev", "web.app", "firebaseapp.com", "herokuapp.com",
  "notion.site", "notion.so", "google.com", "sites.google.com", "docs.google.com", "drive.google.com",
  "dropbox.com", "icloud.com", "apple.com", "amazon.com", "quora.com", "patreon.com", "ko-fi.com",
  "linktr.ee", "kick.com", "twitch.tv", "flickr.com", "behance.net", "dribbble.com", "deviantart.com",
  "archive.org", "wikipedia.org", "theailab.org", "findtip.org",
]);

// Stage-1 review no-show cap. A flagged post whose assigned reviewers kept
// missing the SLA was reassigned every window with no end (48 rounds on one
// mainnet post). Once a post carries MAX_NO_SHOWS sla_expired recusals, the
// trigger emits a node-signed auto PRESCAN_REVIEW_CONFIRMED instead of another
// assignment; the creator's decision window and the existing escalation then
// close the case. New commit rule, so gated on the round's cert timestamp
// like the others (TIP_PRESCAN_REVIEW_CAP_ACTIVATION_MS on an isolated cluster).
// From CLOSE_ACTIVATION_MS the cap closes the review instead (PRESCAN_REVIEW_CLOSED,
// no penalty, no dispute), and the same tx closes a cap auto-confirm still in its
// creator window or stuck in its jury-less auto dispute.
const PRESCAN_REVIEW_CAP = Object.freeze({
  MAX_NO_SHOWS: 3,
  ACTIVATION_MS: 1793275200000, // 2026-10-29 12:00:00 UTC
  AUTO_DECISION_NOTE: "reviewer_pool_no_show",
  AUTO_SUGGESTED_ORIGIN: "AG",
  CLOSE_ACTIVATION_MS: 1797523680000, // 2026-12-17 16:08:00 UTC
});

// Review desk. Roster members of the genesis organization holding ROLE may
// take over an open review at once (PRESCAN_REVIEW_CLAIMED). Nobody assigns a
// reviewer to someone else, and no other org's roster grants this. Ships with
// the no-show cap, so it shares PRESCAN_REVIEW_CAP.ACTIVATION_MS.
const PRESCAN_REVIEW_DESK = Object.freeze({
  ROLE: "reviewer",
});

// Organization roster (org_members). An org invites a registered personal
// TIP-ID; the invite is usable for INVITE_TTL_MS after its tx.timestamp and
// never consumes a seat; acceptance does. Seats have two layers. Consensus
// enforces a fixed ceiling every node agrees on: LEGACY_MEMBER_LIMIT before
// SEATS_ACTIVATION_MS, MAX_MEMBER_LIMIT from then on (a commit-rule change, so
// it is epoch-gated like ACTIVATION_MS and the fleet upgrades first). Inside
// that ceiling an operator may sell seats: the node's API asks its billing
// service (services/seat-allowance-client.js) and admits invites and accepts
// only within the org's allowance, FREE_MEMBER_LIMIT when it has no plan or no
// billing service is configured.
// Open (unexpired, unaccepted) invites per org are capped at limit x
// OPEN_INVITE_MULTIPLIER so the table cannot be flooded. Lives in code (not
// genesis) like REGISTER_CREDIT. ACTIVATION_MS: the three tx types are new
// commit rules, so an un-upgraded node would fork on them; nodes reject them
// before this epoch-ms and the fleet upgrades first (TIP_ORG_MEMBERS_ACTIVATION_MS
// overrides it on an isolated cluster).
const ORG_MEMBERS = Object.freeze({
  FREE_MEMBER_LIMIT: 2,
  LEGACY_MEMBER_LIMIT: 1,
  MAX_MEMBER_LIMIT: 250,
  SEATS_ACTIVATION_MS: 1792425600000, // 2026-10-19 16:00:00 UTC
  // Second ceiling step: SEATS_V2_MAX_MEMBER_LIMIT from SEATS_V2_ACTIVATION_MS
  // (a commit-rule change like the first; operators still sell seats inside it).
  SEATS_V2_MAX_MEMBER_LIMIT: 25000,
  SEATS_V2_ACTIVATION_MS: 1796054400000, // 2026-11-30 16:00:00 UTC
  // Absolute invite caps on top of the multipliers below. At every ceiling up
  // to 250 they equal the multiplied values, so they only bind above it.
  MAX_OPEN_INVITES: 5000,
  MAX_INVITES_PER_DAY: 2500,
  OPEN_INVITE_MULTIPLIER: 3,
  // Invites an org may create per rolling 24 h, any status: limit x this.
  // Cancelling frees an open slot at once, so without it an org could grow
  // the table without bound through invite/cancel loops.
  INVITES_PER_DAY_MULTIPLIER: 10,
  // Commit-time freshness of the signed invited_at against tx.timestamp
  // (CLAIM_MAX_AGE_MS behind, this much ahead for client clock skew). A
  // committed invite's body signature is public, so without this a
  // cancelled invite could be resubmitted by anyone as a new tx.
  INVITE_CLAIM_SKEW_MS: 60 * 1000,
  INVITE_TTL_MS: 7 * 24 * 60 * 60 * 1000,
  ROLE_MAX_LENGTH: 64,
  ROLE_PATTERN: /^[a-z][a-z0-9_-]{0,63}$/,
  ACTIVATION_MS: 1791391800000, // 2026-10-07 16:50:00 UTC mainnet activation
});
// Roster roles are labels only (no permission is attached yet); locked so the
// chain never carries variants of the same word.
const ORG_MEMBER_ROLES = Object.freeze(["author", "editor", "contributor", "reviewer", "correspondent"]);
// A team member's further roles on the roster, next to `role`: optional
// signed `extra_roles` on ORG_MEMBER_INVITED, absent when there are none
// (strip rule, so a one-role invite signs and hashes as before). Each role
// appears once, in ORG_MEMBER_ROLES order, never repeating `role`. Before
// ACTIVATION_MS every node ignores the field exactly as nodes without this
// code do, so a mixed fleet agrees; from it the field is signed and stored.
const ORG_MEMBER_EXTRA_ROLES = Object.freeze({
  MAX: 4,
  ACTIVATION_MS: 1797192000000, // 2026-12-13 20:00:00 UTC mainnet activation
});
// The organization changes an active member's roles with ORG_MEMBER_ROLES_CHANGED,
// signed by the organization alone. New tx type, so a
// node without this code rejects it; before ACTIVATION_MS every node rejects
// it too, so a mixed fleet agrees until all nodes run 2.9.26.
const ORG_MEMBER_ROLES_CHANGE = Object.freeze({
  ACTIVATION_MS: 1797364800000, // 2026-12-15 20:00:00 UTC mainnet activation
});
// A person's further roles on one post, next to `role`: optional signed
// `authors[].extra_roles`, absent when there are none (strip rule). Each role
// appears once, in ORG_MEMBER_ROLES order. New commit rule, so epoch-gated.
const AUTHOR_EXTRA_ROLES = Object.freeze({
  MAX: 4,
  ACTIVATION_MS: 1795925700000, // 2026-11-29 04:15:00 UTC mainnet activation
});
// Signing keys resolve at tx.timestamp so history keeps verifying after a
// rotation or recovery, which would also let a retired key sign forever via a
// backdated tx. At commit the resolved key must not have been retired more
// than the grace before the round's certificate time (BFT median, identical
// on every node). Grace = mempool TTL + a round, the longest an honest tx
// signed just before a rotation can take to certify; every extra minute is a
// minute a stolen key still works after recovery. New reject rule, so gated.
const KEY_RETIREMENT_GRACE_MS = 6 * 60 * 1000;
const KEY_RETIREMENT_ACTIVATION_MS = 1791504000000; // 2026-10-09 00:00:00 UTC mainnet activation
// A rotation may be scheduled ahead but not parked years out: a thief holding
// the current key could otherwise keep its window open past the owner's
// recovery. API-enforced always; commit-enforced from the activation above.
const KEY_ROTATION_MAX_LEAD_MS = 24 * 60 * 60 * 1000;
// Restart back-fill: a certificate parked for a missing parent longer than
// BACKFILL_AFTER_MS makes the node pull certificates from a peer from just
// below the gap (the catch-up sync request), checked every BACKFILL_INTERVAL_MS.
const BACKFILL_AFTER_MS = 3000;
const BACKFILL_INTERVAL_MS = 5000;
// Deterministic commit (Phase 1): from this DAG round (a propose round) every
// node commits anchors by the same rule from the certificates alone (direct
// commit at V votes, earlier anchors through paths, oldest first), seals only
// on a quorum of previous-round parents, uses the committed rotation as the
// committee, and numbers anchors by wave. A round, not a time: rounds are
// carried in certificates, so every node crosses it at the same point. Set at
// release to a round reached after every node runs the release; never means off.
const DETERMINISTIC_COMMIT_ACTIVATION_ROUND = 32365237;   // mainnet: never before 2026-12-31 00:00 UTC, about 2027-01-01 08:30 UTC
// From the same round an acker signs a batch only if the batch's time is at most this far
// ahead of its own clock. No lower bound: a resent or late batch keeps its time, and anchor
// time never moves back.
const BATCH_TIME_MAX_AHEAD_MS = 5000;
// A node with TIP_API_ENDPOINT announces it on chain once it is ready, retrying
// until the chain shows it: first after a minute, doubling up to every 10 minutes.
const ENDPOINT_ANNOUNCE_RETRY_FIRST_MS = 60 * 1000;
const ENDPOINT_ANNOUNCE_RETRY_MAX_MS = 10 * 60 * 1000;
// Score changes must match the record that caused them. Before this instant
// (judged on the round's certificate time) mismatches are only counted.
const SCORE_CAUSE_CHECK_ACTIVATION_MS = 1797433200000; // 2026-12-16 15:00:00 UTC mainnet activation (was 2027-01-06, moved in 2.9.22)
// An email record's origin is never scanned and nobody else can see the email, so
// nothing public may hang off it: no links, no verify, no dispute. New reject rules.
const EMAIL_PRIVATE_ACTIVATION_MS = 1793963700000; // 2026-11-06 11:15:00 UTC mainnet activation
// A new email record must seal its sender, its recipients (recipients or all) and its
// attachments (an empty list too), and not be empty text: without them the receiver's
// badge cannot tell a replayed or re-sent copy from the original. New reject rule.
const EMAIL_SEALS_REQUIRED_ACTIVATION_MS = 1793966100000; // 2026-11-06 11:55:00 UTC mainnet activation
// A node may put a tx from its own sealed-but-never-committed certificate back in
// the mempool, so the same tx_id can then ride two certificates. From this time
// (judged on the anchor's BFT timestamp) commit-handler applies a tx_id at most
// once per anchor, and requeue starts only 10 minutes after it. Every node runs
// 2.9.7 before the activation. New commit rule.
const SEALED_REQUEUE_ACTIVATION_MS = 1794309600000; // 2026-11-10 11:20:00 UTC mainnet activation

const ORG_MEMBER_STATUS = Object.freeze({
  INVITED: "invited",
  CANCELLED: "cancelled",
  ACTIVE: "active",
  REMOVED: "removed",
});

// GET /v1/content?parent_url= read gating. parent_url is an unverified
// assertion (any content may claim any parent) and is never exclusivity-checked,
// so the lookup caps the scan, drops sub-VERIFIED authors, and returns one entry
// per author, which is the actual Sybil bound.
const PARENT_URL_LOOKUP = Object.freeze({
  SCAN_LIMIT: 500,
  MAX_RESULTS: 50,
  MIN_TIERS: Object.freeze(["VERIFIED", "TRUSTED", "HIGHLY_TRUSTED"]),
});

// POST /v1/content/by-urls: the records of up to MAX_URLS URLs in one store pass.
// MAX_ROWS bounds the answer; past it the client is told to send fewer URLs.
// A picture-hash chunk value (with its 1-bit neighbours) that more than MAX_CHUNK_ROWS stored codes
// hold is left out of an image lookup: flat backgrounds and logos make a few buckets hold most rows.
const IMAGE_MATCH = Object.freeze({ MAX_CHUNK_ROWS: 2000 });

// A busy node's 503 (persistence backpressure, full mempool) tells clients to resend after this.
const TX_BUSY_RETRY_AFTER_S = 5;

// Register-time fingerprint rows (a signed page writes one per paragraph key) go through one lane
// that waits while the node's write queue is busy; past MAX_WAIT_MS, or with MAX_PENDING
// registrations waiting, they are written anyway, so none is dropped.
const INDEX_LANE = Object.freeze({ MAX_WAIT_MS: 30_000, MAX_PENDING: 2000 });

const CONTENT_BY_URLS = Object.freeze({
  MAX_URLS: 100,
  MAX_ROWS: 1000,
});

// Fail-open PRESCAN_COMPLETED re-emission cooldown per ctid: a dropped
// fail-open leaves the content stuck, and re-emitting on every anchor turned
// recovery into a cluster-wide signing self-flood (2026-07-10).
const PRESCAN_FAIL_OPEN_REEMIT_COOLDOWN_MS = 5 * 60_000;
// Classifier per-file errors that no retry can change (over its size cap,
// unsupported type, blocked URL): the worker fails open at once instead of
// re-asking every retry interval until the backlog cap.
const PRESCAN_PERMANENT_MEDIA_ERRORS = Object.freeze(["file_too_large", "unsupported_mime", "download_blocked"]);

// Video near-dup matcher bounds. Unbounded, a 1.5k-frame register fired one
// candidate query per frame and ran millions of Hamming comparisons in one
// event-loop chunk, stalling the node for minutes (test cluster, 2026-08-31).
const VIDEO_MATCH_PROBE_FRAMES = 64;
const VIDEO_MATCH_MAX_CANDIDATES = 8;
const VIDEO_MATCH_SCORE_FRAMES = 384;
const VIDEO_MATCH_YIELD_ROWS = 64;

// Text near-dup LSH. Every node has built the b32r4 bands at ingest since the
// perceptual index shipped; any other scheme's bands are rebuilt from stored
// fingerprints in batches of REBUILD_BATCH_ROWS, yielding between batches. A
// failed rebuild retries from its cursor, backing off to REBUILD_RETRY_MAX_MS.
// MINHASH_K is the cf-text MinHash length; library 2.7 no longer enforces it.
const TEXT_LSH = Object.freeze({
  DEFAULT_SCHEME: "b32r4",
  MINHASH_K: 128,
  REBUILD_BATCH_ROWS: 500,
  READ_CHUNK_ROWS: 500,
  REBUILD_RETRY_MS: 30_000,
  REBUILD_RETRY_MAX_MS: 600_000,
  SHADOW_MAX_IN_FLIGHT: 1,
});

// A test registration swaps genesis-data/genesis.json, so scripts tell mainnet from
// the test network by the chain's genesis_hash, never by the checkout's file.
const MAINNET_GENESIS_HASH = "d4666ce12479a5bc3ce074f8cb71f18a81d0d8011bb0552fe55513a9aa9ad52c";

module.exports = {
  LOCALLY_VERIFIED_TX_CACHE_CAP,
  CLASSIFIER_BREAK_AFTER,
  CLASSIFIER_COOLDOWN_MS,
  STATS_SCORING_CACHE_MS,
  REGISTER_CREDIT,
  ADJUDICATION_PERSONAL_ONLY_ACTIVATION_MS,
  WEBSITE_PROTECTION_ACTIVATION_MS,
  URL_TAKEOVER_ACTIVATION_MS,
  DOMAIN_RELEASE_ACTIVATION_MS,
  DOMAIN_RELEASE,
  SITE_SNAPSHOT,
  SITE_INGEST,
  DOMAIN_QUORUM,
  REGISTERED_AGAIN_ACTIVATION_MS,
  SHARED_HOST_DOMAINS,
  PRESCAN_REVIEW_CAP,
  PRESCAN_REVIEW_DESK,
  ORG_MEMBERS,
  KEY_RETIREMENT_GRACE_MS,
  KEY_RETIREMENT_ACTIVATION_MS,
  SCORE_CAUSE_CHECK_ACTIVATION_MS,
  BACKFILL_AFTER_MS,
  BACKFILL_INTERVAL_MS,
  DETERMINISTIC_COMMIT_ACTIVATION_ROUND,
  BATCH_TIME_MAX_AHEAD_MS,
  ENDPOINT_ANNOUNCE_RETRY_FIRST_MS,
  ENDPOINT_ANNOUNCE_RETRY_MAX_MS,
  KEY_ROTATION_MAX_LEAD_MS,
  EMAIL_PRIVATE_ACTIVATION_MS,
  EMAIL_SEALS_REQUIRED_ACTIVATION_MS,
  SEALED_REQUEUE_ACTIVATION_MS,
  ORG_MEMBER_ROLES,
  ORG_MEMBER_EXTRA_ROLES,
  ORG_MEMBER_ROLES_CHANGE,
  AUTHOR_EXTRA_ROLES,
  ORG_MEMBER_STATUS,
  PARENT_URL_LOOKUP,
  CONTENT_BY_URLS,
  IMAGE_MATCH,
  TX_BUSY_RETRY_AFTER_S,
  INDEX_LANE,
  PRESCAN_FAIL_OPEN_REEMIT_COOLDOWN_MS,
  PRESCAN_PERMANENT_MEDIA_ERRORS,
  VIDEO_MATCH_PROBE_FRAMES,
  VIDEO_MATCH_MAX_CANDIDATES,
  VIDEO_MATCH_SCORE_FRAMES,
  VIDEO_MATCH_YIELD_ROWS,
  TEXT_LSH,
  MAINNET_GENESIS_HASH,
  NATIVE_MLDSA_KEY_CACHE_CAP,
  MLDSA65_PUBKEY_BYTES,
  MLDSA65_PRIVKEY_BYTES,
  BATCH_TX_SOFT_CAP,
  ORIGIN,
  ORIGIN_LABELS,
  ORIGIN_BASIS,
  VOTE,
  JURY_VOTES,
  VERDICT,
  CONTENT_STATUS,
  CLASSIFIER_CLIENT,
  MEDIA_QUOTA_CLIENT,
  SNAPSHOT_DOWNLOAD,
  SNAPSHOT_REQUEST,
  SNAPSHOT_SERVE,
  HEARTBEAT_INBOUND_SILENCE_MS,
  DECIDER_ERROR_LOG_INTERVAL_MS,
  GOSSIP_STALE_CERT_ROUNDS,
  SNAPSHOT_FRAME_KIND,
  SNAPSHOT_INSTALL_MARKER_KEY,
  SNAPSHOT_INSTALL_BATCH_ROWS,
  SNAPSHOT_BULK_CHUNK_ROWS,
  BULK_INSERT_CHUNK_ROWS,
  STATE_ROOT_INTEGRITY_CHECK_MS,
  PRESCAN_TIERS,
  PRESCAN_TIER_VALUES,
  PRESCAN_NOTES,
  CONFIDENCE_LABELS,
  PRESCAN_ACTIONS,
  PRESCAN_CONSEQUENCES,
  PRESCAN_NEXT_STEPS,
  PRESCAN_REVIEW_STATES,
  PRESCAN_REVIEW_STATE_VALUES,
  RECUSAL_REASONS,
  DISPUTE_REASON,
  DISPUTE_REASONS,
  CNA_VERSIONS,
  CNA22_AUTHOR_KEYS,
  MAX_AUTHORS_PER_POST,
  ATTRIBUTION_MODES,
  ATTRIBUTION_MODE_VALUES,
  PERCEPTUAL_FINGERPRINT_KINDS,
  PERCEPTUAL_FINGERPRINT_KIND_VALUES,
  PERCEPTUAL_FINGERPRINT_MAX_COMPONENTS,
  DOCUMENT_FINGERPRINT,
  WEB_PAGE_FINGERPRINT,
  DOCUMENT_PAGES,
  DOCUMENT_MATCH,
  PERCEPTUAL_FINGERPRINTS_PROFILE,
  PERCEPTUAL_FINGERPRINTS_ENCODINGS,
  KEY_FILE_EXPORT,
  TIP_ID_TYPES,
  TIP_ID_TYPE_VALUES,
  DOMAIN_BINDING_STATUS,
  DOMAIN_BINDING_STATUS_VALUES,
  DOMAIN_VERIFICATION_METHODS,
  DOMAIN_VERIFICATION_METHOD_VALUES,
  DOMAIN_DNS_TXT_PREFIX,
  DOMAIN_WELL_KNOWN_PATH,
  DOMAIN_PENDING_CLAIM_TTL_MS,
  DOMAIN_UNBIND_REASONS,
  DOMAIN_UNBIND_REASON_VALUES,
  DOMAIN_HEALTHY_EXPIRY_MS,
  DOMAIN_RETRY_EXPIRY_MS,
  DOMAIN_MAX_FAILURES,
  DOMAIN_RENEWAL_WINDOW_MS,
  DOMAIN_SCHEDULER_INTERVAL_MS,
  TX_TYPES,
  TX_TYPE_SET,
  DISPUTE_SHORT_ID_LEN,
  DISPUTE_EPISODE_TX_TYPES,
  DISPUTE_EVENT_PRIORITY,
  TX_REJECTION_REASON,
  OWNER_HEAD_STALE_MAX_RETRIES,
  PENDING_OWNER_HEAD_TTL_MS,
  SCORE_DISPLAY,
  JURISDICTION_TIERS,
  MEDIA_LIMITS,
  DOCUMENT_MIMES,
  DOCUMENT_MIME_VALUES,
  PRESCAN_DOCUMENT_NOT_SCANNED,
  MEDIA_SNIFF_HEAD_BYTES,
  MEDIA_SNIFF_TAIL_BYTES,
  S3_SINGLE_COPY_MAX_BYTES,
  S3_COPY_PART_BYTES,
  S3_COPY_CONCURRENCY,
  UPLOAD_SESSION_STATE,
  CHUNKED_COMPLETE_SYNC_WAIT_MS,
  CHUNKED_STATUS_POLL_MS,
  CHUNKED_RESULT_TTL_MS,
  CHUNKED_REHASH_ATTEMPTS,
  CHUNKED_REHASH_RETRY_MS,
  UPLOAD_PART_MIN_BYTES,
  UPLOAD_PART_MAX_BYTES,
  UPLOAD_PART_MAX_COUNT,
  UPLOAD_PART_LEGACY_BYTES,
  UPLOAD_PART_ADAPTIVE_TARGET,
  UPLOAD_PART_ADAPTIVE_FLOOR_BYTES,
  UPLOAD_PART_ADAPTIVE_CAP_BYTES,
  UPLOAD_ETAG_PROBE_PART_NUMBER,
  UPLOAD_ETAG_PROBE_TEXT,
  UPLOAD_PART_PRESIGN_TTL_SEC,
  UPLOAD_CHECKSUM_CRC32,
  UPLOAD_PART_URL_BATCH_MAX,
  HTTP_HEADERS,
  API_PATHS,
  PROTOCOL,
  SIGNED_BY_KIND,
  SIGNED_BY_KIND_VALUES,
  SIGNATURE_SCOPE,
  SIGNATURE_SCOPE_VALUES,
  SIGNATURE_ALGORITHM,
  SIGNATURE_ALGORITHM_VALUES,
  SIGNATURE_ALGORITHM_DEFAULT,
  TIP_ID_FIELDS,
  TIP_ID_FIELD_VALUES,
  VP_ID_FIELDS,
  VP_ID_FIELD_VALUES,
  INTEREST_SLUG_REGEX,
  INTEREST_LABEL_MAX_LEN,
  MAX_INTERESTS_PER_PROFILE,
  INTEREST_CATEGORIES,
  INTEREST_CATEGORY_VALUES,
  INITIAL_INTERESTS_SEED,
  PLATFORM_MAX_LENGTH,
  CLAIM_MAX_AGE_MS,
  ALLOWED_PLATFORMS,
  OAUTH_REQUIRED_PLATFORMS,
  PRIVATE_NETWORK_CIDRS,
  ISO_3166_ALPHA2,
  US_STATE_CODES,
  LAB_ORG_ID,
  ORG_ID_BASIS,
  LAB_ISSUED_ORGS,
  BN254_SCALAR_FIELD,
  PRESCAN_JOB,
  PRESCAN_FAIL_OPEN_AFTER_MS,
  RETRACTION_PENALTY,
};
