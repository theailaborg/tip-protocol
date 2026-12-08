"use strict";

// Checks a fingerprint pack against its signed SITE_SNAPSHOT record. Pure and
// synchronous: the node runs it on the pack worker thread, tests call it directly.

const web = require("tip-content-fingerprint/src/web");
const { shake256, canonicalJson } = require("../../../shared/crypto");
const { ORIGIN_LABELS } = require("../../../shared/constants");

const LABEL_CODES = Object.keys(ORIGIN_LABELS);
const MIXED = "MX";

function packError(message, code, permanent = false) {
  const e = new Error(message);
  e.code = code;
  e.permanent = permanent;
  return e;
}

/**
 * Header, page count and Merkle root of pack bytes whose hash is already
 * known to match. Returns the leaf pages. A pack with the right hash but the
 * wrong content can never be fixed by a retry, so those failures are permanent.
 */
function checkPackBody(record, bytes) {
  let pack;
  try {
    pack = web.readPack(bytes);
  } catch (err) {
    throw packError(`unreadable pack: ${err.message}`, "pack_unreadable", true);
  }
  const { header, pages } = pack;
  if (header.domain !== record.domain || header.seq !== record.seq) {
    throw packError(`pack is for ${header.domain} seq ${header.seq}, not ${record.domain} seq ${record.seq}`, "pack_header_mismatch", true);
  }
  if (header.web_profile !== record.profile) {
    throw packError(`pack was made under ${header.web_profile}, the record signs ${record.profile}`, "pack_header_mismatch", true);
  }
  const leaves = pages.filter((p) => !p.skipped);
  if (leaves.length !== record.page_count) {
    throw packError(`pack has ${leaves.length} pages, the record ${record.page_count}`, "pack_root_mismatch", true);
  }
  // Over every leaf line, off-site ones included: the owner signed all of them.
  // packRoot also refuses a URL that appears twice.
  let root;
  try {
    root = web.packRoot(pages);
  } catch (err) {
    throw packError(`pack pages do not form a tree: ${err.message}`, "pack_root_mismatch", true);
  }
  if (root !== record.root) throw packError("pack pages do not give the record's root", "pack_root_mismatch", true);
  if (isLabeledPack(leaves)) {
    for (const p of leaves) {
      if (p.origin_code != null && !LABEL_CODES.includes(p.origin_code)) {
        throw packError(`page ${p.url} has origin_code ${JSON.stringify(p.origin_code)}`, "pack_label_invalid", true);
      }
    }
    const signed = record.origin_code ?? null;
    const derived = siteLabelOf(leaves.map((p) => p.origin_code ?? null)).record;
    if (signed !== derived) {
      throw packError(`the record signs origin_code ${signed}, its pages give ${derived}`, "site_label_mismatch", true);
    }
  }
  return leaves;
}

// A labeled pack states each page's own label; a legacy one (no line has origin_code)
// leaves every page to the record's origin_code.
function isLabeledPack(leaves) {
  return leaves.some((p) => p.origin_code != null);
}

// Site label from page labels (null = not labeled): the one label every labeled page shares,
// else MX. `record` is what a labeled pack's record must sign: null while any page is not labeled.
function siteLabelOf(labels) {
  const counts = Object.fromEntries([...LABEL_CODES.map((c) => [c, 0]), ["none", 0]]);
  for (const l of labels) counts[l ?? "none"] += 1;
  const used = LABEL_CODES.filter((c) => counts[c] > 0);
  const label = used.length === 0 ? null : (used.length === 1 ? used[0] : MIXED);
  return { label, record: counts.none ? null : label, counts };
}

// Proof steps stored as one string: "l" or "r" then the sibling hash, per level.
function encodeProof(proof) {
  return proof.map((s) => (s.side === "left" ? "l" : "r") + s.hash).join("");
}

function decodeProof(text) {
  if (typeof text !== "string" || text.length % 65 !== 0) return null;
  const out = [];
  for (let i = 0; i < text.length; i += 65) {
    const side = text[i] === "l" ? "left" : (text[i] === "r" ? "right" : null);
    if (!side) return null;
    out.push({ side, hash: text.slice(i + 1, i + 65) });
  }
  return out;
}

// Every leaf's Merkle proof from one tree, so a page read never rebuilds it. Each
// proof is checked with verifyPage; one that fails is stored as none.
function pageProofs(record, leaves) {
  const tree = web.merkleTree(leaves.map((p) => ({ url: p.url, leaf: web.leafHash(p.url, p.text_hash) })));
  return leaves.map((page) => {
    const proof = tree.proof(page.url);
    return web.verifyPage(page.url, page.text_hash, proof, record.root) ? encodeProof(proof) : null;
  });
}

// Content ids of a page's parts, each reused on its own when unchanged: the exact text, each
// distinct picture that has a PDQ, and the extras with the text they extend. Fixed before template
// removal, so a pages snapshot and a capture of the same page agree whatever their page sets.
function pagePartIds(p) {
  const ex = p.extras && typeof p.extras === "object" ? p.extras : null;
  const extrasContent = ex && (ex.text || (Array.isArray(ex.paragraph_keys) && ex.paragraph_keys.length ? [...new Set(ex.paragraph_keys)].sort() : null));
  return {
    text: typeof p.text_hash === "string" ? p.text_hash : null,
    images: pagePictures(p).map((x) => x.id),
    extras: extrasContent ? shake256(canonicalJson({ text_hash: p.text_hash ?? null, extras: extrasContent })) : null,
  };
}

// The pictures a page indexes, in pack order: those with a PDQ, each distinct one once.
function pagePictures(p) {
  const out = [];
  const seen = new Set();
  for (const img of Array.isArray(p.images) ? p.images : []) {
    const id = img.media_id ?? img.pdq;
    if (typeof img.pdq !== "string" || typeof id !== "string" || seen.has(id)) continue;
    seen.add(id);
    out.push({ id, img });
  }
  return out;
}

function checkPack(record, bytes) {
  if (shake256(bytes) !== record.pack_hash) throw packError("pack bytes do not match pack_hash", "pack_hash_mismatch");
  return checkPackBody(record, bytes);
}

module.exports = { checkPack, checkPackBody, pageProofs, pagePartIds, pagePictures, encodeProof, decodeProof, packError, isLabeledPack, siteLabelOf };
