/**
 * @file @tip-protocol/node/src/services/chunked-upload-service.js
 * @description Large media upload via presigned S3 multipart (Phase 1).
 *
 * Flow:
 *   1. init     — verify the signer's MEDIA_UPLOAD signature, open an S3 multipart
 *                 to a TMP key, and hand back presigned UploadPart URLs.
 *   2. (client)   PUTs parts DIRECTLY to S3 in parallel (bypasses Cloudflare + node).
 *   3. complete — verify a signed completion challenge, assemble the multipart,
 *                 re-read the assembled bytes from S3 and recompute SHAKE-256,
 *                 verify it matches the signed content_hash, enforce the real MIME,
 *                 then promote tmp -> the content-addressed key.
 *
 * Security equals single-shot upload: the node re-hashes the actual S3 bytes and
 * only promotes to the final key on a match; unverified bytes live only at the tmp
 * key. No server-side streaming hasher, so S3 handles retries/out-of-order parts.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const crypto = require("crypto");
const { shake256Incremental, mldsaVerify } = require("../../../shared/crypto");
const { nowMs } = require("../../../shared/time");
const { schemaError } = require("../schemas/_common");
const mediaUploadSchema = require("../schemas/media-upload");
const { createMediaSniffer } = require("./media-sniff");
const {
  MEDIA_LIMITS, UPLOAD_SESSION_STATE, CHUNKED_COMPLETE_SYNC_WAIT_MS, CHUNKED_STATUS_POLL_MS, CHUNKED_RESULT_TTL_MS,
  CHUNKED_REHASH_ATTEMPTS, CHUNKED_REHASH_RETRY_MS,
  UPLOAD_PART_MIN_BYTES, UPLOAD_PART_MAX_BYTES, UPLOAD_PART_MAX_COUNT, UPLOAD_PART_LEGACY_BYTES,
  UPLOAD_PART_ADAPTIVE_TARGET, UPLOAD_PART_ADAPTIVE_FLOOR_BYTES, UPLOAD_PART_ADAPTIVE_CAP_BYTES,
  UPLOAD_ETAG_PROBE_PART_NUMBER, UPLOAD_ETAG_PROBE_TEXT, UPLOAD_CHECKSUM_CRC32, UPLOAD_PART_URL_BATCH_MAX,
  DOCUMENT_PAGES,
} = require("../../../shared/constants");

const DEFAULT_SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24h
const COMPLETE_DRIFT_MS = 5 * 60 * 1000;      // ±5min on the completion/abort timestamp
const UPLOAD_PASS_LABEL = "TIP_UPLOAD_PASS:v1";

function _resolvePassKey(secret) {
  if (Buffer.isBuffer(secret) && secret.length >= 16) return secret;
  if (typeof secret === "string" && secret.length > 0) {
    return crypto.createHash("sha256").update(`${UPLOAD_PASS_LABEL}:${secret}`).digest();
  }
  return crypto.randomBytes(32);
}

function _resolveSessionTtlMs() {
  const raw = parseInt(process.env.TIP_CHUNKED_UPLOAD_SESSION_TTL_MS || "", 10);
  return Number.isInteger(raw) && raw > 0 ? raw : DEFAULT_SESSION_TTL_MS;
}

function createChunkedUploadService({
  storage,
  dag,
  cryptoPoolRef = { current: null },
  log = console,
  partSize = null,      // optional fixed override; null => adaptive (default)
  sessionTtlMs = _resolveSessionTtlMs(),
  mediaLimits = MEDIA_LIMITS,
  completeSyncWaitMs = CHUNKED_COMPLETE_SYNC_WAIT_MS,
  rehashRetryMs = CHUNKED_REHASH_RETRY_MS,
  mediaQuota = null,    // optional media-quota-client; null or disabled => no allowance check
  uploadPassSecret = null,
}) {
  if (!storage) throw new Error("chunked-upload-service: storage required");
  if (!dag) throw new Error("chunked-upload-service: dag required");
  const passKey = _resolvePassKey(uploadPassSecret);

  function _passFor(session) {
    return crypto.createHmac("sha256", passKey)
      .update(`${UPLOAD_PASS_LABEL}:${session.session_id}:${session.signer_tip_id}:${session.content_hash}:${session.created_at}`)
      .digest("hex");
  }

  function _passMatches(session, pass) {
    if (typeof pass !== "string" || !/^[0-9a-f]{64}$/.test(pass)) return false;
    const want = Buffer.from(_passFor(session), "hex");
    return crypto.timingSafeEqual(want, Buffer.from(pass, "hex"));
  }

  async function _verifySignature({ challenge, signature, publicKey }) {
    const pool = cryptoPoolRef && cryptoPoolRef.current ? cryptoPoolRef.current : null;
    if (pool && typeof pool.verifyRaw === "function") {
      const ok = await pool.verifyRaw([{ message: challenge, signature, publicKey, algorithm: "ML-DSA-65" }]);
      if (ok) return true;
      // Worker said false — fall through to a sync verify to rule out pool bugs.
    }
    return mldsaVerify(challenge, signature, publicKey);
  }

  // Scale part size so the part COUNT stays ~ADAPTIVE_TARGET: bounds init cost
  // (one presigned URL per part) and keeps huge files under S3's part cap.
  // Client/config override wins, clamped to S3's per-part bounds.
  function _resolvePartSize(requested, size) {
    const override = (Number.isInteger(requested) && requested > 0) ? requested
      : (Number.isInteger(partSize) && partSize > 0) ? partSize : null;
    if (override != null) return Math.min(Math.max(override, UPLOAD_PART_MIN_BYTES), UPLOAD_PART_MAX_BYTES);
    const MB = 1024 * 1024;
    const raw = Math.ceil(size / UPLOAD_PART_ADAPTIVE_TARGET);
    const clamped = Math.min(Math.max(raw, UPLOAD_PART_ADAPTIVE_FLOOR_BYTES), UPLOAD_PART_ADAPTIVE_CAP_BYTES);
    return Math.ceil(clamped / MB) * MB; // round up to a whole MB
  }

  // entries: [{ part_number, checksum_crc32? }]; a checksum is signed into its URL.
  async function _presignParts(uploadId, key, entries) {
    const ttlSec = storage.partUrlTtlSec;
    const expiresAt = Number.isInteger(ttlSec) ? nowMs() + ttlSec * 1000 : null;
    const parts = [];
    for (const e of entries) {
      const url = await storage.presignUploadPart(uploadId, key, e.part_number, undefined, { checksumCrc32: e.checksum_crc32 });
      const out = { part_number: e.part_number, url };
      if (e.checksum_crc32) out.checksum_crc32 = e.checksum_crc32;
      if (expiresAt != null) out.url_expires_at = expiresAt;
      parts.push(out);
    }
    return parts;
  }

  function _partCount(session) {
    return Math.ceil(session.size / (session.completed_size || UPLOAD_PART_LEGACY_BYTES));
  }

  // Tri-state so a client never trusts a guess: null when the probe itself fails.
  async function _probePartEtagIsMd5(uploadId, key, checksum) {
    const body = Buffer.from(UPLOAD_ETAG_PROBE_TEXT, "utf8");
    try {
      const { etag } = await storage.uploadPart(uploadId, key, UPLOAD_ETAG_PROBE_PART_NUMBER, body, { checksum });
      const md5 = crypto.createHash("md5").update(body).digest("hex");
      return String(etag || "").replace(/"/g, "").toLowerCase() === md5;
    } catch (err) {
      log.warn?.(`chunked-upload etag probe failed for ${key}: ${err?.message || err}`);
      return null;
    }
  }

  // complete/abort require the session owner's fresh signature over
  // `${verb}:${sessionId}:${timestamp}:${signer_tip_id}` — the session_id alone is
  // not a bearer token for finalizing.
  async function _verifyOwnerAction(verb, sessionId, session, { signer_tip_id, signature, timestamp, upload_pass }) {
    if (signer_tip_id !== session.signer_tip_id) {
      throw schemaError(403, "Signer does not own this upload session", "signer_mismatch");
    }
    if (upload_pass !== undefined && upload_pass !== null) {
      if (_passMatches(session, upload_pass)) return;
      throw schemaError(403, "Upload pass does not match this upload session", "upload_pass_invalid");
    }
    if (!Number.isInteger(timestamp) || Math.abs(nowMs() - timestamp) > COMPLETE_DRIFT_MS) {
      throw schemaError(400, "timestamp missing or out of range", "timestamp_invalid");
    }
    const identity = dag.getIdentity(signer_tip_id);
    if (!identity) throw schemaError(404, "Signer identity not found", "identity_not_found");
    const challenge = `${verb}:${sessionId}:${timestamp}:${signer_tip_id}`;
    const ok = await _verifySignature({ challenge, signature, publicKey: identity.public_key });
    if (!ok) throw schemaError(403, "Signature verification failed", "signature_invalid");
  }

  async function init({
    mime, size, content_hash: contentHash, signer_tip_id: signerTipId,
    signature, timestamp, part_size: reqPartSize, checksum: reqChecksum, doc_pages: docPages,
  }) {
    if (!contentHash || !/^[0-9a-f]{64}$/.test(contentHash)) {
      throw schemaError(400, "content_hash must be 64-char lowercase hex", "content_hash_invalid");
    }
    if (!Number.isInteger(size) || size <= 0) {
      throw schemaError(400, "size must be a positive integer", "size_invalid");
    }
    // Optional: pages the client will fingerprint for a document. Absent for
    // an exact-hash-only upload and for clients that never send it.
    const hasDocPages = docPages !== undefined && docPages !== null;
    if (hasDocPages && !(Number.isSafeInteger(docPages) && docPages >= 1 && docPages <= DOCUMENT_PAGES.MAX_DECLARED)) {
      throw schemaError(400, `doc_pages must be an integer from 1 to ${DOCUMENT_PAGES.MAX_DECLARED}`, "doc_pages_invalid");
    }

    const sizeLimit = mediaUploadSchema.validateStreamRequest({
      mime, signer_tip_id: signerTipId, signature, timestamp,
    }, { dag, mediaLimits });
    if (size > sizeLimit) {
      throw schemaError(413, `File size ${size} exceeds ${sizeLimit} bytes`, "file_too_large");
    }

    const identity = dag.getIdentity(signerTipId);
    const challenge = mediaUploadSchema.buildChallenge({
      content_hash: contentHash, mime, timestamp, signer_tip_id: signerTipId,
    });
    const ok = await _verifySignature({ challenge, signature, publicKey: identity.public_key });
    if (!ok) throw schemaError(403, "Upload signature verification failed", "signature_invalid");

    if (storage.backend !== "s3") {
      throw schemaError(400, "Chunked upload requires s3 media backend", "backend_not_supported");
    }

    // Monthly media allowance (opt-in, see media-quota-client.js). Checked
    // with the declared size before any bytes move; the same file counts once
    // a month, so re-uploading it is always allowed.
    let quotaHeld = false;
    const quotaAskedAt = nowMs();
    if (mediaQuota && mediaQuota.enabled) {
      // tip_id_type lets the billing service apply the right monthly upload
      // count (personal or organization).
      const q = await mediaQuota.check({ tip_id: signerTipId, content_hash: contentHash, size,
        tip_id_type: identity.tip_id_type || "personal" });
      if (q && q.allowed === false) {
        // The billing service says why: a single file over the plan's limit
        // (413, like the node's own size cap) or a full month (402).
        if (q.reason === "file_too_large_for_plan") {
          throw schemaError(413,
            "This file is larger than the uploader's plan allows for a single file",
            "file_too_large_for_plan",
            { size, max_file_bytes: q.max_file_bytes });
        }
        if (q.reason === "monthly_file_limit_exceeded") {
          throw schemaError(429,
            "The uploader's TIP-ID has reached its monthly upload limit",
            "monthly_file_limit_exceeded",
            { files: q.files, files_limit: q.files_limit, resets_at: q.resets_at });
        }
        throw schemaError(402,
          "This upload would go over your monthly media processing allowance",
          "media_quota_exceeded",
          { size, used_bytes: q.used_bytes, allowance_bytes: q.allowance_bytes,
            remaining_bytes: q.remaining_bytes, pending_bytes: q.pending_bytes, resets_at: q.resets_at });
      }
      // An allowed answer from the service holds this file's size there until
      // it is recorded; anything that stops the upload now gives it back.
      quotaHeld = !!(q && q.allowed === true && !q.stale);

      // Plan page limit for a document. Without doc_pages the file can still
      // be registered by exact hash only, so nothing is asked.
      if (hasDocPages) {
        const d = await mediaQuota.checkDocPages({ tip_id: signerTipId, pages: docPages });
        if (d && d.allowed === false) {
          if (quotaHeld) _releaseQuota(signerTipId, contentHash, quotaAskedAt);
          throw schemaError(413,
            "This document has more pages than the uploader's plan fingerprints",
            "document_pages_exceed_plan",
            { pages: d.pages, max_pages: d.max_pages });
        }
      }
    }

    try {
    const checksum = mediaUploadSchema.validateChecksumMode(reqChecksum);
    const resolvedPartSize = _resolvePartSize(reqPartSize, size);
    const partCount = Math.ceil(size / resolvedPartSize);
    if (partCount > UPLOAD_PART_MAX_COUNT) {
      throw schemaError(413, `Too many parts (${partCount}); use a larger part_size`, "too_many_parts");
    }

    const sessionId = dag.generateUploadSessionId();
    const { upload_id: uploadId, key: tmpKey } = await storage.createMultipartUpload(sessionId, mime, contentHash, { checksum });
    const now = nowMs();
    const session = {
      session_id: sessionId,
      upload_id: uploadId,
      s3_key: tmpKey,
      content_hash: contentHash,
      mime,
      size,
      signer_tip_id: signerTipId,
      timestamp,
      signature,
      parts: [],
      completed_size: resolvedPartSize, // reuse: holds part_size (node-local, no schema change)
      checksum_algorithm: checksum,
      created_at: now,
      expires_at: now + sessionTtlMs,
    };
    await dag.createUploadSession(session);

    // Checksum mode mints no URLs here: each URL is signed with its part's CRC32,
    // which the client supplies in batches through mintPartUrls.
    const entries = checksum ? [] : Array.from({ length: partCount }, (_, i) => ({ part_number: i + 1 }));
    const [parts, partEtagIsMd5] = await Promise.all([
      _presignParts(uploadId, tmpKey, entries),
      _probePartEtagIsMd5(uploadId, tmpKey, checksum),
    ]);

    log.info?.(`chunked-upload init: ${signerTipId} session=${sessionId} size=${size} parts=${partCount} mime=${mime}${checksum ? ` checksum=${checksum}` : ""}`);
    return {
      session_id: sessionId,
      part_size: resolvedPartSize,
      part_count: partCount,
      part_etag_is_md5: partEtagIsMd5,
      checksum,
      parts,
      expires_at: session.expires_at,
      upload_pass: _passFor(session),
    };
    } catch (err) {
      if (quotaHeld) _releaseQuota(signerTipId, contentHash, quotaAskedAt);
      throw err;
    }
  }

  // The upload ended without a record (cancelled, failed, expired, or refused
  // after the size check): tell the billing service, so the room and any credits
  // it held come back at once. Best effort; never blocks or fails the caller.
  // startedAtMs is when this upload was allowed, so the service keeps the hold
  // of a newer upload of the same file.
  function _releaseQuota(tipId, contentHash, startedAtMs) {
    if (!mediaQuota || !mediaQuota.enabled || typeof mediaQuota.release !== "function") return;
    // Wrapped so even a release that throws at once can never replace the
    // caller's own error.
    Promise.resolve()
      .then(() => mediaQuota.release({ tip_id: tipId, content_hash: contentHash, started_at_ms: startedAtMs }))
      .catch(e => log.warn?.(`media-quota release failed: ${e.message}`));
  }

  const { UPLOADING, FINALIZING, COMPLETE, FAILED } = UPLOAD_SESSION_STATE;
  const _finalizing = new Map();  // session_id -> in-flight finalize promise
  const PENDING = Symbol("pending");

  // ListParts is only valid while the multipart is open; a finalized session
  // reports its persisted outcome instead.
  async function status(sessionId) {
    const session = await dag.getUploadSession(sessionId);
    if (!session) throw schemaError(404, "Upload session not found or expired", "session_not_found");
    const state = session.state || UPLOADING;
    if (state === COMPLETE) return { state, result: session.result, expires_at: session.expires_at };
    if (state === FAILED) return { state, error: session.result, expires_at: session.expires_at };
    if (state === FINALIZING) return { state, poll_after_ms: CHUNKED_STATUS_POLL_MS, expires_at: session.expires_at };
    const partCount = _partCount(session);
    const checksum = session.checksum_algorithm || null;
    const uploaded = await storage.listUploadedParts(session.upload_id, session.s3_key);
    const uploadedNums = uploaded.map(p => p.part_number)
      .filter(n => n !== UPLOAD_ETAG_PROBE_PART_NUMBER)
      .sort((a, b) => a - b);
    const have = new Set(uploadedNums);
    const missing = [];
    for (let n = 1; n <= partCount; n++) if (!have.has(n)) missing.push(n);
    // Checksum-mode URLs need each part's CRC32: minted via mintPartUrls instead.
    const parts = checksum ? [] : await _presignParts(session.upload_id, session.s3_key, missing.map(n => ({ part_number: n })));
    return {
      state,
      part_count: partCount,
      checksum,
      uploaded_parts: uploadedNums,
      missing_parts: missing,
      parts,
      expires_at: session.expires_at,
    };
  }

  // POST upload-status: URLs for a batch of parts. In checksum mode every entry
  // carries the part's CRC32 and the URL is signed with it, so S3 rejects a part
  // whose bytes differ; the client computes a part's CRC32 as it reads it.
  async function mintPartUrls(sessionId, parts) {
    const session = await dag.getUploadSession(sessionId);
    if (!session) throw schemaError(404, "Upload session not found or expired", "session_not_found");
    const state = session.state || UPLOADING;
    if (state !== UPLOADING) throw schemaError(409, `Upload session is ${state}`, "session_not_uploading");
    const checksum = session.checksum_algorithm || null;
    const entries = mediaUploadSchema.validatePartChecksums(parts, {
      partCount: _partCount(session), required: checksum === UPLOAD_CHECKSUM_CRC32, maxParts: UPLOAD_PART_URL_BATCH_MAX,
    });
    return {
      state,
      checksum,
      parts: await _presignParts(session.upload_id, session.s3_key, entries),
      expires_at: session.expires_at,
    };
  }

  async function complete(sessionId, { signer_tip_id, signature, timestamp, parts, upload_pass }) {
    const session = await dag.getUploadSession(sessionId);
    if (!session) throw schemaError(404, "Upload session not found or expired", "session_not_found");
    await _verifyOwnerAction("MEDIA_UPLOAD_COMPLETE", sessionId, session, { signer_tip_id, signature, timestamp, upload_pass });
    const state = session.state || UPLOADING;
    if (state === COMPLETE) return session.result;
    if (state === FAILED) throw _failureError(session.result);

    // One in-flight job per session: concurrent completes share it instead of
    // racing to assemble the same multipart.
    const job = _finalizing.get(sessionId) || _startFinalize(session, state === UPLOADING ? parts : null);
    return _awaitFinalize(job, sessionId);
  }

  function _normalizeParts(parts, checksum) {
    if (!Array.isArray(parts) || parts.length === 0) {
      throw schemaError(400, "parts (ETags) required to complete", "parts_required");
    }
    // A checksum-typed upload cannot complete without every part's CRC32 (S3
    // refuses), so the requirement is enforced here with a clear code.
    const required = checksum === UPLOAD_CHECKSUM_CRC32;
    // The probe part is never part of the object, even if a client echoes it back.
    const normParts = parts
      .map(p => ({ part_number: Number(p.part_number), etag: p.etag, checksum_crc32: p.checksum_crc32 }))
      .filter(p => Number.isInteger(p.part_number) && typeof p.etag === "string")
      .filter(p => p.part_number !== UPLOAD_ETAG_PROBE_PART_NUMBER)
      .map(p => {
        if (!required) return { part_number: p.part_number, etag: p.etag };
        if (typeof p.checksum_crc32 !== "string" || !mediaUploadSchema.CHECKSUM_CRC32_RE.test(p.checksum_crc32)) {
          throw schemaError(400, `checksum_crc32 required for part ${p.part_number}`, "checksum_required");
        }
        return p;
      })
      .sort((a, b) => a.part_number - b.part_number);
    if (normParts.length === 0) throw schemaError(400, "parts malformed", "parts_invalid");
    return normParts;
  }

  // Wait only as long as a proxied HTTP round-trip survives; past that the
  // client gets the 202 shape and polls status() for the persisted outcome.
  function _awaitFinalize(job, sessionId) {
    const pending = { state: FINALIZING, session_id: sessionId, poll_after_ms: CHUNKED_STATUS_POLL_MS };
    if (completeSyncWaitMs <= 0) return Promise.resolve(pending);
    let timer;
    const timeout = new Promise(resolve => {
      timer = setTimeout(() => resolve(PENDING), completeSyncWaitMs);
      if (typeof timer.unref === "function") timer.unref();
    });
    return Promise.race([job, timeout]).then(
      out => { clearTimeout(timer); return out === PENDING ? pending : out; },
      err => { clearTimeout(timer); throw err; },
    );
  }

  // parts != null: the session is still UPLOADING, so assemble the multipart
  // first and persist FINALIZING before any long work, so a crash from there
  // resumes instead of orphaning. An assemble failure leaves the session
  // UPLOADING (retryable); only verification failures are recorded as FAILED.
  function _startFinalize(session, parts) {
    const sessionId = session.session_id;
    const job = (async () => {
      let current = session;
      if (parts !== null) {
        const normParts = _normalizeParts(parts, session.checksum_algorithm);
        try {
          await storage.completeMultipartUpload(session.upload_id, session.s3_key, normParts);
        } catch (err) {
          throw schemaError(400, `Failed to assemble multipart: ${err.message}`, "assemble_failed");
        }
        // Fresh TTL: the row must outlive the re-hash, not just the upload.
        current = await dag.updateUploadSession(sessionId, {
          state: FINALIZING, parts: normParts, expires_at: nowMs() + sessionTtlMs,
        });
      }
      return _finalize(current || session);
    })();
    _finalizing.set(sessionId, job);
    // Outcome is persisted on the session; a rejection here is delivered to
    // whoever awaits the same promise, so an unobserved one is not a leak.
    job.catch(() => { }).finally(() => _finalizing.delete(sessionId));
    return job;
  }

  // Re-read the assembled object from S3 and hash it ourselves (never trust the
  // client's claimed hash), gate on the DETECTED type, promote. Streamed, so
  // memory stays flat for large files.
  async function _finalize(session) {
    const sessionId = session.session_id;
    try {
      let read;
      try {
        read = await _hashS3ObjectWithRetry(session.s3_key);
      } catch (err) {
        throw schemaError(400, `Failed to read assembled object: ${err.message}`, "assemble_failed");
      }
      const { hashHex, detectedMime, actualSize } = read;
      // Both mismatches return what the node measured: the tmp object is dropped
      // below, so this is the only evidence a client gets of what S3 assembled.
      if (actualSize !== session.size) {
        throw schemaError(400, `Assembled size ${actualSize} != declared ${session.size}`, "size_mismatch",
          { expected: session.size, actual: actualSize, computed: hashHex });
      }
      if (hashHex !== session.content_hash) {
        throw schemaError(400, "Hash mismatch: uploaded bytes do not match signed content_hash", "hash_mismatch",
          { expected: session.content_hash, computed: hashHex, size: actualSize });
      }
      // A disabled/unrecognized type has cap 0 and is rejected; else it's stored
      // under its true mime, never the declared one, so a mislabel can't dodge a cap.
      const cap = mediaUploadSchema.limitForDetectedMime(detectedMime, mediaLimits);
      if (actualSize > cap) {
        throw schemaError(415, `Detected type ${detectedMime || "unknown"} is disabled or exceeds its cap`, "mime_disabled");
      }
      const { media_id } = await storage.copyToFinal(session.s3_key, session.content_hash, detectedMime);
      const result = {
        media_id,
        content_hash: session.content_hash,
        computed_hash: hashHex,
        mime: detectedMime,
        size: actualSize,
        uploaded_at: nowMs(),
        signer_tip_id: session.signer_tip_id,
      };
      await dag.updateUploadSession(sessionId, { state: COMPLETE, result, expires_at: nowMs() + CHUNKED_RESULT_TTL_MS });
      log.info?.(`chunked-upload complete: ${session.signer_tip_id} session=${sessionId} media_id=${media_id} size=${actualSize} mime=${detectedMime}`);
      if (mediaQuota && mediaQuota.enabled) {
        // Verified bytes only. Not awaited: the client retries in the
        // background and never throws, so a slow billing service cannot hold
        // up or fail an upload that already succeeded.
        mediaQuota.record({ tip_id: session.signer_tip_id, content_hash: session.content_hash, size: actualSize, media_id })
          .catch(e => log.warn?.(`media-quota record failed: ${e.message}`));
      }
      return result;
    } catch (err) {
      const failure = { code: err.code || "finalize_failed", status: err.status || 500, message: err.error || err.message || String(err) };
      if (err.details && typeof err.details === "object") failure.details = err.details;
      try { await storage.deleteObjectByKey(session.s3_key); }
      catch (e) { log.warn?.(`chunked-upload drop-assembled failed: ${e.message}`); }
      await dag.updateUploadSession(sessionId, { state: FAILED, result: failure, expires_at: nowMs() + CHUNKED_RESULT_TTL_MS });
      _releaseQuota(session.signer_tip_id, session.content_hash, session.created_at);
      log.warn?.(`chunked-upload finalize failed: session=${sessionId} ${failure.code}: ${failure.message}`);
      throw _failureError(failure);
    }
  }

  function _failureError(failure) {
    return schemaError(failure.status || 500, failure.message, failure.code, failure.details);
  }

  // Finalize outlives the HTTP request, so a restart can leave sessions in
  // FINALIZING with the assembled object still at the tmp key: pick them up.
  async function resumeFinalizing() {
    const stuck = await dag.listUploadSessionsByState(FINALIZING);
    let resumed = 0;
    for (const session of stuck) {
      if (_finalizing.has(session.session_id)) continue;
      resumed += 1;
      // One at a time: each is a full re-hash of a possibly multi-GB object.
      await _startFinalize(session, null).catch(() => { });
    }
    return { resumed };
  }

  // The SDK retries the GetObject request, not a body that drops mid-stream.
  async function _hashS3ObjectWithRetry(key) {
    for (let attempt = 1; ; attempt++) {
      try {
        return await _hashS3Object(key);
      } catch (err) {
        if (attempt >= CHUNKED_REHASH_ATTEMPTS || err.name === "NoSuchKey") throw err;
        log.warn?.(`chunked-upload re-hash attempt ${attempt} failed for ${key}: ${err.message}; retrying`);
        await new Promise(r => setTimeout(r, rehashRetryMs * attempt));
      }
    }
  }

  // Stream the assembled tmp object from S3: SHAKE-256 over the whole thing plus
  // its first and last bytes for MIME sniffing, without buffering the file in RAM.
  async function _hashS3Object(key) {
    const { stream } = await storage.getObjectStream(key);
    const hasher = shake256Incremental(32);
    const sniffer = createMediaSniffer();
    let size = 0;
    for await (const chunk of stream) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      hasher.update(buf);
      size += buf.length;
      sniffer.push(buf);
    }
    const detectedMime = sniffer.headLength() >= 16
      ? mediaUploadSchema.detectMime(sniffer.head(), sniffer.tail())
      : "application/octet-stream";
    return { hashHex: hasher.digest("hex"), detectedMime, actualSize: size };
  }

  // Still in-progress (not completed): abort the multipart (drops the parts), and
  // best-effort delete any object in case it was completed elsewhere.
  async function _abortSession(session) {
    try { await storage.abortMultipartUpload(session.upload_id, session.s3_key); }
    catch (e) { log.warn?.(`chunked-upload abort failed: ${e.message}`); }
    try { await storage.deleteObjectByKey(session.s3_key); } catch { /* best effort */ }
    await dag.deleteUploadSession(session.session_id);
  }

  async function abort(sessionId, auth = {}) {
    const session = await dag.getUploadSession(sessionId);
    if (!session) return { aborted: false };
    await _verifyOwnerAction("MEDIA_UPLOAD_ABORT", sessionId, session, auth);
    const state = session.state || UPLOADING;
    if (state === FINALIZING) throw schemaError(409, "Upload is finalizing; poll upload-status", "finalizing");
    if (state === UPLOADING) {
      await _abortSession(session);
      _releaseQuota(session.signer_tip_id, session.content_hash, session.created_at);
    } else await dag.deleteUploadSession(sessionId);
    return { aborted: true };
  }

  // Expiry sweep: for every expired session still uploading, ABORT the S3
  // multipart (releasing the parts) BEFORE deleting the row; otherwise abandoned
  // multipart parts orphan in S3 and bill forever. A finalized session has no
  // open multipart, only a possible tmp object.
  async function cleanupExpired() {
    const before = nowMs();
    const expired = await dag.listExpiredUploadSessions(before);
    let removed = 0;
    for (const session of expired) {
      if ((session.state || UPLOADING) === UPLOADING) {
        try { await storage.abortMultipartUpload(session.upload_id, session.s3_key); }
        catch (e) { log.warn?.(`chunked-upload cleanup abort failed session=${session.session_id}: ${e.message}`); }
        _releaseQuota(session.signer_tip_id, session.content_hash, session.created_at);
      }
      try { await storage.deleteObjectByKey(session.s3_key); } catch { /* best effort */ }
      await dag.deleteUploadSession(session.session_id);
      removed += 1;
    }
    return { removed };
  }

  return { init, status, mintPartUrls, complete, abort, cleanupExpired, resumeFinalizing };
}

module.exports = { createChunkedUploadService };
