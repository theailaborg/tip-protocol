/**
 * @file @tip-protocol/node/src/consensus/certificate.js
 * @description Narwhal certificate and batch creation, hashing, signing, and validation.
 *
 * A Batch contains txs proposed by a single node in one round.
 * A Certificate wraps a Batch with 2/3+ acknowledgments from other nodes,
 * proving data availability. Certificates form a DAG via parent_hashes.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { nowMs } = require("../../../shared/time");

const { shake256, mldsaSign, mldsaVerify, computeTxId } = require("../../../shared/crypto");
const { getLogger } = require("../logger");
const { hexToBytes, countFields } = require("../network/proto");
const { valueProblem } = require("../lib/record-shape");
const { isPlain } = require("../lib/db-text");
const { bindingActiveAtRound, recordsBoundAtRound } = require("./deterministic-commit");

const log = getLogger("tip.certificate");

// ─── Batch ───────────────────────────────────────────────────────────────────

/**
 * From the deterministic-commit activation round R* (judged on the batch's
 * round) a batch carries the parent certificates its certificate will name,
 * and its hash covers them. An ack signs the batch hash, so one quorum of
 * acks validates exactly one parent set, and an acker that signs one batch
 * per (round, author) (votes_seen) can never help build two certificates
 * with different parents for one (round, author). Before R* nothing changes:
 * the hash input and the batch object are byte for byte main's.
 *
 * "R*" in this file is the binding round (deterministic-commit.js
 * bindingRound): R* itself unless TIP_DETERMINISTIC_COMMIT_BINDING_ROUND
 * sets a later one.
 */
function parentsBoundAt(round) {
  return bindingActiveAtRound(round);
}

function _txIdsOf(txs) {
  return (txs || []).filter(t => t && t.tx_id).map(t => t.tx_id).sort().join(",");
}

/** JSON with sorted keys, every key included. */
function _stable(v) {
  if (Array.isArray(v)) return `[${v.map(_stable).join(",")}]`;
  if (v && typeof v === "object") return `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${_stable(v[k])}`).join(",")}}`;
  return JSON.stringify(v);
}

/**
 * Digest of a batch's records as they travel (certificate-codec.js), every
 * field and their order: the author and every receiver get the same one, and
 * two batches with one hash carry the same records.
 */
function recordsDigest(txs) {
  return shake256(`records:${(txs || []).map(t => shake256(_stable([
    t.tx_id || "", t.tx_type || "", Number(t.timestamp) || 0, t.prev || [],
    JSON.parse(JSON.stringify(t.data || {})), hexToBytes(t.signature).toString("hex"),
  ]))).join(",")}`);
}

/** Digest of a parent set: order-free, duplicates kept (they are refused elsewhere). */
function parentsDigest(parentHashes) {
  return shake256(`parents:${[...(parentHashes || [])].sort().join(",")}`);
}

/**
 * The batch hash. Unbound (before R*): `batch:${round}:${author}:${txIds}`.
 * Bound (from R*): `batchp:${round}:${author}:${txIds}:${parentsDigest}:${createdAt}`;
 * the distinct prefix keeps the two inputs apart. From the records round (R* too
 * unless set later) `batchr:`, with the records' digest in place of their ids.
 */
function batchHashOf(round, authorNodeId, txs, parentHashes, bound = parentsBoundAt(round), createdAt, records = recordsBoundAtRound(round)) {
  if (!bound) return shake256(`batch:${round}:${authorNodeId}:${_txIdsOf(txs)}`);
  if (records) return shake256(`batchr:${round}:${authorNodeId}:${recordsDigest(txs)}:${parentsDigest(parentHashes)}:${createdAt}`);
  return shake256(`batchp:${round}:${authorNodeId}:${_txIdsOf(txs)}:${parentsDigest(parentHashes)}:${createdAt}`);
}

// From R* a certificate is named by its batch alone, whose hash covers the parents and the
// time: any quorum of acks proves the same certificate, never a second one.
function certHashOf(round, authorNodeId, batchHash) {
  return shake256(`certb:${round}:${authorNodeId}:${batchHash}`);
}

/**
 * Create a batch from pending txs for the current round.
 * @param {number} round           Current consensus round
 * @param {string} authorNodeId    This node's registered ID
 * @param {Array}  txs             Transactions from the mempool
 * @param {string} privateKey      Node's ML-DSA-65 private key (hex)
 * @param {string[]} [parentHashes]  From R*: the parents its certificate will
 *   name (required then, ignored before)
 * @param {number} [createdAt]  From R*: the batch's time (integer ms), which
 *   becomes its certificate's time
 * @returns {{ round, author_node_id, txs, hash, signature, parent_hashes?, created_at? }}
 */
function createBatch(round, authorNodeId, txs, privateKey, parentHashes, createdAt = nowMs()) {
  const batch = {
    round,
    author_node_id: authorNodeId,
    txs,
    hash: null,
    signature: null,
  };

  if (parentsBoundAt(round)) {
    if (!Array.isArray(parentHashes)) {
      throw new Error(`createBatch: round ${round} is at or past the activation, the batch must carry its parents`);
    }
    if (!Number.isSafeInteger(createdAt) || createdAt <= 0) {
      throw new Error(`createBatch: round ${round} batch time must be a positive integer ms, got ${createdAt}`);
    }
    batch.parent_hashes = [...parentHashes].sort();
    batch.created_at = createdAt;
    batch.hash = batchHashOf(round, authorNodeId, txs, batch.parent_hashes, true, createdAt);
  } else {
    // Hash: SHAKE-256(round + author + sorted tx_ids)
    batch.hash = batchHashOf(round, authorNodeId, txs, null, false);
  }

  // Sign the hash with node's private key
  batch.signature = mldsaSign(batch.hash, privateKey);

  return batch;
}

/**
 * Verify a batch's integrity and signature.
 * @param {Object} batch       The batch to verify
 * @param {string} publicKey   Author node's ML-DSA-65 public key from registry
 * @param {Object} [opts]
 * @param {string[]} [opts.parentHashes]  From R*: the parent set the hash must
 *   cover (a certificate's parent_hashes); default the batch's own.
 * @returns {{ valid: boolean, error?: string }}
 */
function verifyBatch(batch, publicKey, opts = {}) {
  const signed = () => mldsaVerify(batch.hash, batch.signature, publicKey);
  const unsigned = { valid: false, error: "Batch signature invalid" };
  // The digest of whole records costs more than the signature: only the
  // author's own batch gets that far.
  const whole = opts.records !== undefined ? opts.records === true : !!batch && recordsBoundAtRound(batch.round);
  if (whole && batch.hash && batch.signature && !signed()) return unsigned;
  const h = _verifyBatchHash(batch, opts);
  if (!h.valid) return h;
  return whole || signed() ? { valid: true } : unsigned;
}

/**
 * Why a record cannot be in a batch whose hash covers its records, or null.
 * The author asks it before cutting a batch, a receiver before the digest, so
 * the two never disagree about a record.
 */
function recordProblem(t) {
  if (!t || typeof t !== "object") return "is not an object";
  if (typeof t.tx_id !== "string" || !t.tx_id || typeof t.tx_type !== "string" || !t.tx_type) return "has no id or type";
  if (!isPlain(t.tx_id) || !isPlain(t.tx_type)) return "has an id or type that cannot be stored";
  // A sender always writes a data object; any other form would read as one in the digest.
  if (!t.data || typeof t.data !== "object" || Array.isArray(t.data)) return "has no data object";
  if (!Number.isSafeInteger(t.timestamp) || t.timestamp <= 0) return "has no valid time";
  if (t.prev && !(Array.isArray(t.prev) && t.prev.length <= PREV_MAX && t.prev.every(p => typeof p === "string" && isPlain(p)))) return "has no valid prev list";
  // It travels as bytes: text that is not whole hex would arrive as something else.
  if (t.signature != null && !(typeof t.signature === "string" && t.signature.length % 2 === 0 && /^[0-9a-f]*$/i.test(t.signature))) return "has no valid signature form";
  // Not the limits of a database column: those differ between releases, and this rule may not.
  return valueProblem(t);
}

// From the records round: what a batch may hold, counted as fields on the wire (a record has 7 at most besides its
// prev list). This node's own batches have 250 records. Every node must judge it alike, so it is not a setting.
const BATCH_FIELDS_MAX = 50000;
// Entries of a record's prev list: no node has ever written more than two.
const PREV_MAX = 16;
// Size of a batch's records once written as JSON again, which can be more than what arrived. A node stops filling its own
// at 100,000 less (mempool.js), which covers what decoding adds to a record; the acks fit between this and a certificate's
// 2 MB. A fixed number, not the genesis value: the worker threads that check certificates (lib/crypto-worker.js) have no genesis.
const BATCH_BYTES_MAX = 1_885_000;
// The same for a whole message, read before it is decoded: a batch within its limit, its acks and its parents pass.
const MESSAGE_FIELDS_MAX = 2 * BATCH_FIELDS_MAX;
// Rounds after the records round from which an older batch or certificate is held to it too.
const OLD_ROUNDS = 100;

/**
 * Why a batch or certificate is refused before it is decoded, or null.
 * @param {"Batch"|"Certificate"} typeName
 * @param {number} [currentRound]
 */
function messageProblem(typeName, data, currentRound = 0) {
  if (!data || data.length <= 2 * MESSAGE_FIELDS_MAX) return null;   // a field takes two bytes at least
  const old = recordsBoundAtRound(currentRound - OLD_ROUNDS);
  let n;
  try { n = countFields(typeName, data, old ? MESSAGE_FIELDS_MAX : Infinity); } catch (err) { return `cannot be read: ${err.message}`; }
  if (n.fields <= MESSAGE_FIELDS_MAX) return null;
  if (!old && !recordsBoundAtRound(n.first)) return null;
  return `holds more than ${MESSAGE_FIELDS_MAX} fields`;
}

function _verifyBatchHash(batch, { parentHashes, bound, createdAt, records } = {}) {
  if (!batch || !batch.hash || !batch.signature) {
    return { valid: false, error: "Batch missing hash or signature" };
  }
  const isBound = bound !== undefined ? bound === true : parentsBoundAt(batch.round);
  let expectedHash;
  if (isBound) {
    // An empty list does not travel (protobuf): absent means none.
    const parents = parentHashes !== undefined ? parentHashes : (batch.parent_hashes || []);
    if (!Array.isArray(parents)) return { valid: false, error: "Batch parents are not a list" };
    const t = createdAt !== undefined ? createdAt : batch.created_at;
    if (!Number.isSafeInteger(t) || t <= 0) return { valid: false, error: "Batch time must be a positive integer ms" };
    const whole = records !== undefined ? records === true : recordsBoundAtRound(batch.round);
    if (whole) {
      let fields = 0;
      let bytes = 0;
      for (const x of batch.txs || []) {
        const problem = recordProblem(x);
        if (problem) return { valid: false, error: `Batch record ${problem}` };
        fields += 7 + (x.prev || []).length;
        if (fields > BATCH_FIELDS_MAX) return { valid: false, error: "Batch holds too many records" };
        bytes += Buffer.byteLength(JSON.stringify(x));
        if (bytes > BATCH_BYTES_MAX) return { valid: false, error: "Batch records are too large" };
      }
    }
    try {
      expectedHash = batchHashOf(batch.round, batch.author_node_id, batch.txs, parents, true, t, whole);
    } catch (err) {
      return { valid: false, error: `Batch records cannot be read: ${err.message}` };
    }
  } else {
    expectedHash = batchHashOf(batch.round, batch.author_node_id, batch.txs, null, false);
  }
  if (expectedHash !== batch.hash) {
    log.warn(`Batch hash mismatch debug: expected: ${expectedHash.slice(0, 16)}, got: ${String(batch.hash).slice(0, 16)}, round ${batch.round}, author ${batch.author_node_id}${isBound ? ", parents bound" : ""}`);
    return { valid: false, error: "Batch hash mismatch" };
  }
  return { valid: true };
}

// ─── BatchAck ────────────────────────────────────────────────────────────────

/**
 * Build the canonical payload an acker signs.
 * `signed_at` is part of the signed scope so no relayer (including the cert
 * author) can alter the timestamp without invalidating the signature. This
 * is the BFT-Time pattern (Tendermint, Sui, Aptos).
 *
 * @param {string} batchHash
 * @param {string} ackerNodeId
 * @param {number} signedAt    Integer epoch ms (nowMs())
 * @returns {string}
 */
function _ackSignPayload(batchHash, ackerNodeId, signedAt) {
  return `ack:${batchHash}:${ackerNodeId}:${signedAt}`;
}

/**
 * Create an acknowledgment for a received batch.
 * @param {string} batchHash      Hash of the batch being acknowledged
 * @param {string} ackerNodeId    This node's registered ID
 * @param {number} signedAt       Acker's wall-clock at sign time (epoch ms)
 * @param {string} privateKey     This node's ML-DSA-65 private key (hex)
 * @returns {{ batch_hash, acker_node_id, signed_at, signature }}
 */
function createBatchAck(batchHash, ackerNodeId, signedAt, privateKey) {
  if (!Number.isInteger(signedAt) || signedAt <= 0) {
    throw new Error(`createBatchAck: signed_at must be a positive integer ms, got ${signedAt}`);
  }
  return {
    batch_hash: batchHash,
    acker_node_id: ackerNodeId,
    signed_at: signedAt,
    signature: mldsaSign(_ackSignPayload(batchHash, ackerNodeId, signedAt), privateKey),
  };
}

/**
 * Verify a batch acknowledgment.
 * @param {Object} ack         The acknowledgment ({batch_hash, acker_node_id, signed_at, signature})
 * @param {string} publicKey   Acker node's public key from registry
 * @returns {{ valid: boolean, error?: string }}
 */
function verifyBatchAck(ack, publicKey) {
  if (!ack || !ack.batch_hash || !ack.signature) {
    return { valid: false, error: "Ack missing batch_hash or signature" };
  }
  if (!Number.isInteger(ack.signed_at) || ack.signed_at <= 0) {
    return { valid: false, error: `Ack signed_at must be a positive integer ms, got ${ack.signed_at}` };
  }
  const payload = _ackSignPayload(ack.batch_hash, ack.acker_node_id, ack.signed_at);
  if (!mldsaVerify(payload, ack.signature, publicKey)) {
    return { valid: false, error: `Ack signature invalid from ${ack.acker_node_id}` };
  }
  return { valid: true };
}

// ─── BFT Time helpers ────────────────────────────────────────────────────────

/**
 * Median of a list of integers. Used to derive `cert.timestamp` from
 * `acks.signed_at`. Tolerates up to f outliers in 2f+1 inputs — a single
 * byzantine acker cannot move the median.
 *
 * Even-count case uses floor((mid_low + mid_high) / 2) so every node
 * computes the identical integer (no floating-point determinism risk).
 *
 * @param {number[]} values
 * @returns {number}
 */
function computeMedianTimestamp(values) {
  if (!Array.isArray(values) || values.length === 0) {
    throw new Error("computeMedianTimestamp: values must be a non-empty array");
  }
  for (const v of values) {
    if (!Number.isInteger(v) || v <= 0) {
      throw new Error(`computeMedianTimestamp: every value must be a positive integer ms, got ${v}`);
    }
  }
  const sorted = [...values].sort((a, b) => a - b);
  const mid = sorted.length >> 1;
  if (sorted.length % 2 === 0) {
    return Math.floor((sorted[mid - 1] + sorted[mid]) / 2);
  }
  return sorted[mid];
}

// ─── Certificate ─────────────────────────────────────────────────────────────

/**
 * Create a certificate from a batch and its acknowledgments.
 * @param {number} round            Current round
 * @param {string} authorNodeId     This node's registered ID
 * @param {Object} batch            The batch (already signed)
 * @param {Array}  acknowledgments  BatchAck objects (2/3+ of nodes)
 * @param {Array}  parentHashes     Hashes of parent certificates from round - 1
 * @param {string} privateKey       Node's ML-DSA-65 private key (hex)
 * @returns {Object} Certificate
 */
function createCertificate(round, authorNodeId, batch, acknowledgments, parentHashes, privateKey) {
  // From R* the certificate names exactly the parents and the time its batch hash
  // covers: the acks signed those and no others.
  if (parentsBoundAt(round)) {
    if (batchHashOf(round, authorNodeId, batch.txs, parentHashes, true, batch.created_at) !== batch.hash) {
      throw new Error(`createCertificate: round ${round} parents or time differ from the ones the batch signed`);
    }
    // The certificate carries the parents and the time once; its batch travels
    // without them, the same object on the author and on every receiver.
    const { parent_hashes: _bound, created_at: createdAt, ...bare } = batch;
    const cert = {
      round,
      author_node_id: authorNodeId,
      batch: bare,
      acknowledgments,
      parent_hashes: parentHashes,
      timestamp: createdAt,
      hash: certHashOf(round, authorNodeId, bare.hash),
      signature: null,
    };
    cert.signature = mldsaSign(cert.hash, privateKey);
    return cert;
  }
  // BFT Time — `cert.timestamp` is the median of acker wall-clocks at sign
  // time. Pure deterministic compute from the acks themselves, so any
  // receiver can recompute and verify it. No bump for monotonicity here —
  // cross-round monotonicity is enforced at Bullshark anchor commit, where
  // prev_anchor.timestamp is available from the never-GC'd `commits` table.
  const timestamp = computeMedianTimestamp(acknowledgments.map(a => a.signed_at));

  const cert = {
    round,
    author_node_id: authorNodeId,
    batch,
    acknowledgments,
    parent_hashes: parentHashes,
    timestamp,
    hash: null,
    signature: null,
  };

  // Hash input includes `timestamp` so any tampering invalidates cert.hash
  // and is caught by every receiver before they trust the timestamp.
  const sortedParents = [...parentHashes].sort().join(",");
  const sortedAckers = acknowledgments.map(a => a.acker_node_id).sort().join(",");
  cert.hash = shake256(`cert:${round}:${authorNodeId}:${batch.hash}:${sortedParents}:${sortedAckers}:${timestamp}`);

  // Sign the certificate hash
  cert.signature = mldsaSign(cert.hash, privateKey);

  return cert;
}

/**
 * Verify a certificate's integrity, signature, and acknowledgments.
 * @param {Object}   cert          The certificate
 * @param {Function} getNodeKey    (nodeId) => publicKey from registry
 * @param {number}   quorum        Minimum acks required (2/3 of total nodes)
 * @param {Object}   [opts]
 * @param {boolean}  [opts.batchVerified]  The batch signature was already
 *   checked by this node on arrival; recompute the batch hash but skip the
 *   second signature check.
 * @param {boolean} [opts.recordsBound]  The batch hash covers the records whole
 *   (default judged on the certificate's round).
 * @param {string[]} [opts.committee]  The committee of the certificate's
 *   round: every acker must be in it (set from the binding round).
 * @returns {{ valid: boolean, error?: string }}
 */
function verifyCertificate(cert, getNodeKey, quorum, { batchVerified = false, parentsBound, recordsBound, committee } = {}) {
  if (!cert || !cert.hash || !cert.signature || !cert.batch) {
    return { valid: false, error: "Certificate missing required fields" };
  }
  if (!Number.isInteger(cert.timestamp) || cert.timestamp <= 0) {
    return { valid: false, error: `Certificate timestamp must be a positive integer ms, got ${cert.timestamp}` };
  }

  const bound = parentsBound !== undefined ? parentsBound === true : parentsBoundAt(cert.round);
  if (bound) {
    if (certHashOf(cert.round, cert.author_node_id, cert.batch.hash) !== cert.hash) {
      return { valid: false, error: "Certificate hash mismatch" };
    }
  } else {
    // Verify certificate hash (includes timestamp: tampering with the
    // timestamp invalidates the hash and gets caught here before any
    // downstream code trusts it).
    const sortedParents = [...(cert.parent_hashes || [])].sort().join(",");
    const sortedAckers = (cert.acknowledgments || []).map(a => a.acker_node_id).sort().join(",");
    const expectedHash = shake256(
      `cert:${cert.round}:${cert.author_node_id}:${cert.batch.hash}:${sortedParents}:${sortedAckers}:${cert.timestamp}`
    );
    if (expectedHash !== cert.hash) {
      log.warn(`Cert hash mismatch debug: expected ${expectedHash.slice(0, 16)}, got ${cert.hash.slice(0, 16)}`);
      log.warn(`  input: "cert:${cert.round}:${cert.author_node_id}:${cert.batch?.hash}:${sortedParents}:${sortedAckers}:${cert.timestamp}"`);
      return { valid: false, error: "Certificate hash mismatch" };
    }
  }

  // Verify author signature
  const authorKey = getNodeKey(cert.author_node_id);
  if (!authorKey) {
    return { valid: false, error: `Author ${cert.author_node_id} not in node registry` };
  }
  if (!mldsaVerify(cert.hash, cert.signature, authorKey)) {
    return { valid: false, error: "Certificate signature invalid" };
  }

  // From R* the batch hash covers the parent set and the time, recomputed here
  // from the certificate's own parent_hashes and timestamp: a certificate whose
  // parents or time differ from the ones its acks signed fails the batch hash.
  // The round and author of the batch must be the certificate's (the bound
  // rule is judged on them). Before R* the batch hash is main's whatever round
  // the batch claims.
  let hashOpts = { bound: false };
  if (bound) {
    if (cert.batch.round !== cert.round || cert.batch.author_node_id !== cert.author_node_id) {
      return { valid: false, error: "Batch round or author differs from the certificate's" };
    }
    const ph = cert.parent_hashes || [];
    if (new Set(ph).size !== ph.length) return { valid: false, error: "Certificate names a parent twice" };
    hashOpts = { parentHashes: ph, bound: true, createdAt: cert.timestamp, records: recordsBound };
  }

  // Verify batch (signature skipped only when this node already checked this
  // exact batch on arrival; the hash is always recomputed).
  const batchResult = batchVerified ? _verifyBatchHash(cert.batch, hashOpts) : verifyBatch(cert.batch, authorKey, hashOpts);
  if (!batchResult.valid) {
    return { valid: false, error: `Batch invalid: ${batchResult.error}` };
  }

  // Verify acknowledgments
  const acks = cert.acknowledgments || [];
  if (acks.length < quorum) {
    return { valid: false, error: `Insufficient acks: ${acks.length} < ${quorum}` };
  }

  // Sealing already keeps only committee acks; counting an outsider's would let two
  // certificates for one round and author each reach a quorum from disjoint signers.
  const members = Array.isArray(committee) ? new Set(committee) : null;
  const seenAckers = new Set();
  for (const ack of acks) {
    if (seenAckers.has(ack.acker_node_id)) {
      return { valid: false, error: `Duplicate ack from ${ack.acker_node_id}` };
    }
    seenAckers.add(ack.acker_node_id);
    if (members && !members.has(ack.acker_node_id)) {
      return { valid: false, error: `Acker ${ack.acker_node_id} is not in the round ${cert.round} committee` };
    }

    const ackerKey = getNodeKey(ack.acker_node_id);
    if (!ackerKey) {
      return { valid: false, error: `Acker ${ack.acker_node_id} not in node registry` };
    }
    const ackResult = verifyBatchAck(ack, ackerKey);
    if (!ackResult.valid) {
      return { valid: false, error: ackResult.error };
    }
    if (ack.batch_hash !== cert.batch.hash) {
      return { valid: false, error: `Ack batch_hash mismatch from ${ack.acker_node_id}` };
    }
  }

  // BFT Time — recompute median(acks.signed_at) and require equality with
  // cert.timestamp. The cert author cannot fabricate a timestamp; it must
  // be the deterministic median of the signed_at values that are
  // cryptographically bound to each acker's signature (via the ack hash
  // payload). One byzantine acker is tolerated (median rejects outliers);
  // f byzantine ackers cannot move the median past the honest middle.
  const expectedTimestamp = bound ? cert.timestamp : computeMedianTimestamp(acks.map(a => a.signed_at));
  if (cert.timestamp !== expectedTimestamp) {
    return {
      valid: false,
      error: `Certificate timestamp mismatch — expected median ${expectedTimestamp}, got ${cert.timestamp}`,
    };
  }

  return { valid: true };
}

/**
 * BFT quorum = ceil(2n/3): the smallest quorum that forces any two quorums to
 * overlap in an honest node (2q - n >= f+1). It's the ">2/3 of voting power" rule
 * of Sui/Tendermint/HotStuff (they use floor(2n/3)+1, equal except one stricter at
 * n divisible by 3). NOT 2f+1 — that only equals this at n=3f+1 and is unsafe
 * otherwise (n=5 it gives 3, which forks under one byzantine node). Single source
 * of truth — every caller MUST use this, never a hand-rolled formula.
 * @param {number} nodeCount  Committee size (n)
 * @returns {number}
 */
function computeQuorum(nodeCount) {
  return Math.ceil((2 * nodeCount) / 3);
}

/**
 * Smallest distinct-disagreer count at which we conclude we are the
 * byzantine minority and must halt our own consensus loop.
 *
 * Formal BFT: with at most f = floor((n-1)/3) byzantine peers, f+1
 * disagreers includes ≥1 honest peer — so we are the wrong one. Below
 * f+1, we can't tell who's wrong (could be us, could be them); the
 * per-peer ack-filter handles individual disagreers without halting.
 *
 * Floor of 2 for small federations (n=3): formal f+1 there is 1, but
 * a single disagreer carries no signal in a 3-node committee. We need
 * both other peers (= 2) to be certain we're wrong. For n>=4 the formal
 * f+1 is already >=2 so the floor is redundant — those values are
 * unchanged. For n<=1 there's nothing to compare against, so we return
 * Infinity (the threshold is never reached → halt never fires).
 *
 * Single source of truth — both anti-entropy and any future BFT-aware
 * caller MUST use this function instead of recomputing the formula.
 *
 * @param {number} committeeSize  Total committee members (n)
 * @returns {number}  threshold; Infinity if n<=1
 */
function bftHaltThreshold(committeeSize) {
  const n = Number(committeeSize) || 0;
  if (n <= 1) return Infinity;
  return Math.max(Math.floor((n - 1) / 3) + 1, 2);
}

module.exports = {
  parentsBoundAt,
  parentsDigest,
  batchHashOf,
  certHashOf,
  recordProblem,
  messageProblem,
  BATCH_BYTES_MAX,
  createBatch,
  verifyBatch,
  createBatchAck,
  verifyBatchAck,
  computeMedianTimestamp,
  createCertificate,
  verifyCertificate,
  computeQuorum,
  bftHaltThreshold,
};
