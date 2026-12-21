/**
 * @file scripts/vp-recovery-handover.js
 * @description Hands a new organization key file and its 12-word recovery
 * phrase to the VP, which keeps them behind a handover link for the
 * organization's registered approver. register-org.js sends it once the key
 * file is written and proven to open, then deletes its local copy.
 *
 * The body is signed with the VP key that approved the registration, the same
 * recipe as every TIP body signature (and vp-lab-ledger.js): ML-DSA-65 over the
 * ASCII hex of SHAKE-256(canonical JSON of the body without `signature`).
 *
 * The body carries the key file and the words together, so it only travels
 * over HTTPS. Plain HTTP is allowed for a VP on this machine (local tests).
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { signPayload } = require("../node/src/schemas/_common");
const { nowMs } = require("../shared/time");
const { checkPhrase } = require("../shared/key-file");
const { postJson } = require("./vp-lab-ledger");

const HANDOVER_PATH = "/api/recovery/handover";
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

function _requireString(name, value) {
  if (typeof value !== "string" || !value) throw new Error(`recovery handover: ${name} is required`);
}

// The words as the VP stores and shows them: 12 lowercase words, single spaces.
function canonicalWords(words) {
  const checked = checkPhrase(words);
  if (!checked.ok) throw new Error("recovery handover: the 12 recovery words are not a valid phrase");
  return checked.phrase;
}

/**
 * Build the signed body. Exactly these fields plus `signature`:
 * vp_id, requested_at, org_tip_id, org_name, key_file, words, and node_files
 * when the node's files ride on the same link ([{ name, content }], sorted).
 * `keyFileText` is the exact JSON text of the written .tip.json.
 */
function buildHandover({ vpId, orgTipId, orgName, keyFileText, words, nodeFiles = null }, vpPrivateKey, at = nowMs()) {
  _requireString("vp_id", vpId);
  _requireString("org_tip_id", orgTipId);
  _requireString("org_name", orgName);
  _requireString("key_file", keyFileText);
  const body = {
    key_file: keyFileText,
    org_name: orgName,
    org_tip_id: orgTipId,
    requested_at: at,
    vp_id: vpId,
    words: canonicalWords(words),
  };
  if (nodeFiles) {
    if (!Array.isArray(nodeFiles) || !nodeFiles.length) throw new Error("recovery handover: node_files must be a non-empty list");
    body.node_files = nodeFiles
      .map(({ name, content }) => ({ content, name }))
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  }
  return { ...body, signature: signPayload(body, vpPrivateKey) };
}

function assertSafeTransport(vpUrl) {
  const url = new URL(String(vpUrl));
  if (url.protocol === "https:") return;
  if (url.protocol === "http:" && (LOCAL_HOSTS.has(url.hostname) || url.hostname.endsWith(".localhost"))) return;
  throw new Error(`recovery handover needs an https VP URL, got ${url.protocol}//${url.host}`);
}

/**
 * POST the body to `${vpUrl}/api/recovery/handover`.
 * Resolves to { url, expires_at } (expires_at in epoch seconds).
 * Rejects on a refusal, an unreachable VP or a reply without a link.
 */
async function send(vpUrl, body) {
  assertSafeTransport(vpUrl);
  let reply;
  try {
    reply = await postJson(vpUrl, HANDOVER_PATH, body);
  } catch (err) {
    const e = err.data && typeof err.data === "object" && err.data.error;
    if (e && (e.code || e.message)) err.message = `${err.message}: ${[e.code, e.message].filter(Boolean).join(", ")}`;
    throw err;
  }
  const h = reply && reply.ok === true && reply.handover;
  if (!h || typeof h.url !== "string" || !h.url || !Number.isFinite(h.expires_at)) {
    const err = new Error("VP reply has no handover link");
    err.data = reply;
    throw err;
  }
  return { url: h.url, expires_at: h.expires_at };
}

module.exports = { buildHandover, send, assertSafeTransport, canonicalWords, HANDOVER_PATH };
