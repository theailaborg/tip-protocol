/**
 * A minimal TIP client for the consent example: sign and send a content
 * registration, retract a record, and read records, keys and identities.
 *
 * It uses only endpoints a node already serves:
 *
 *   POST /v1/content/register
 *   POST /v1/content/:ctid/retract
 *   GET  /v1/content/:ctid
 *   GET  /v1/identity/:tipId
 *   GET  /v1/identity/:tipId/keys
 *
 * License: TIPCL-1.0 (see LICENSE.txt at the repository root).
 */

"use strict";

const path = require("path");

const ROOT = path.resolve(__dirname, "..", "..");
const tip = require(path.join(ROOT, "shared", "crypto"));
const contentRegisterSchema = require(path.join(ROOT, "node", "src", "schemas", "content-register"));

/** The content hash a text content record will carry (CNA normalisation, then SHAKE-256). */
function contentHash(text) {
  return tip.shake256(tip.tipNormalize(text));
}

/** A signed body for POST /v1/content/register, built with the node's own schema. */
function registerBody({ tipId, privateKey, content, originCode, extras = {} }) {
  const fields = {
    origin_code: originCode, registered_urls: [], extras,
    authors: [{ key_mode: "attribution", role: "byline", signed: false, tip_id: tipId, tip_id_type: "personal" }],
    signer_tip_id: tipId, attribution_mode: "self",
  };
  const payload = contentRegisterSchema.buildSigningPayload(fields, contentHash(content));
  return {
    ...fields,
    cna_version: contentRegisterSchema.CURRENT_CNA_VERSION,
    content, content_type: "text",
    signature: contentRegisterSchema.sign(payload, privateKey),
  };
}

/** A signed body for POST /v1/content/:ctid/retract (TIP's signBody convention). */
function retractBody({ tipId, privateKey, ctid }) {
  return { author_tip_id: tipId, signature: tip.signBody({ author_tip_id: tipId, ctid }, privateKey) };
}

/** A client for one node's public HTTP API. */
function tipNode(baseUrl) {
  const base = baseUrl.replace(/\/+$/, "");

  async function call(method, pathname, body) {
    const res = await fetch(base + pathname, {
      method,
      headers: { "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let reply = null;
    try { reply = await res.json(); } catch { /* no body */ }
    return { status: res.status, data: reply && reply.data !== undefined ? reply.data : reply, error: reply ? reply.error : null };
  }

  async function read(pathname) {
    const r = await call("GET", pathname);
    if (r.status === 404) return null;
    if (r.status !== 200) throw new Error(`GET ${pathname} answered ${r.status}`);
    return r.data;
  }

  async function send(pathname, body) {
    const r = await call("POST", pathname, body);
    if (r.status !== 200 && r.status !== 202) {
      const why = r.error && r.error.message ? r.error.message : `status ${r.status}`;
      throw new Error(`POST ${pathname} refused: ${why}`);
    }
    return r.data;
  }

  const enc = encodeURIComponent;
  return {
    /** The committed content record, or null. */
    content: (ctid) => read(`/v1/content/${enc(ctid)}`),
    /** The identity, or null. */
    identity: (tipId) => read(`/v1/identity/${enc(tipId)}`),
    /** The identity's key history ([{ public_key, valid_from_ts, valid_to_ts }]), or []. */
    keys: async (tipId) => {
      const r = await read(`/v1/identity/${enc(tipId)}/keys`);
      return r && Array.isArray(r.keys) ? r.keys : [];
    },
    register: (body) => send("/v1/content/register", body),
    retract: (ctid, body) => send(`/v1/content/${enc(ctid)}/retract`, body),
  };
}

module.exports = { contentHash, registerBody, retractBody, tipNode };
