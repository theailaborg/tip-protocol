/**
 * @file scripts/vp-lab-ledger.js
 * @description Messages from the registration machine to the VP's Lab-issued
 * org ID ledger. register-org.js reserves the ID before anything reaches the
 * chain and confirms the TIP-ID after; lab-org-id.js re-sends a confirmation or
 * voids a reservation whose registration never reached the chain.
 *
 * Every body is signed with the VP key that approves the registration, the same
 * recipe as every TIP body signature: ML-DSA-65 over the ASCII hex of
 * SHAKE-256(canonical JSON of the body without `signature`).
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const http = require("http");
const https = require("https");
const { signPayload } = require("../node/src/schemas/_common");
const { nowMs } = require("../shared/time");

const RESERVE_PATH = "/api/lab-org-ids";
const confirmPath = (labId) => `/api/lab-org-ids/${encodeURIComponent(labId)}/registered`;
const voidPath = (labId) => `/api/lab-org-ids/${encodeURIComponent(labId)}/void`;

function signed(body, vpPrivateKey) {
  return { ...body, signature: signPayload(body, vpPrivateKey) };
}

function buildReservation({ labId, orgName, region, foundedOn, reason, vpId, nodeUrl }, vpPrivateKey, at = nowMs()) {
  return signed({
    founded_on: foundedOn,
    lab_id: labId,
    node_url: nodeUrl,
    org_name: orgName,
    reason,
    region,
    requested_at: at,
    vp_id: vpId,
  }, vpPrivateKey);
}

function buildConfirmation({ labId, tipId, dedupHash, vpId }, vpPrivateKey, at = nowMs()) {
  return signed({
    dedup_hash: dedupHash,
    lab_id: labId,
    requested_at: at,
    tip_id: tipId,
    vp_id: vpId,
  }, vpPrivateKey);
}

// Only for a reservation that never reached the chain; the VP refuses a registered row.
function buildVoid({ labId, foundedOn, reason, vpId }, vpPrivateKey, at = nowMs()) {
  return signed({
    founded_on: foundedOn,
    lab_id: labId,
    reason,
    requested_at: at,
    vp_id: vpId,
  }, vpPrivateKey);
}

function postJson(baseUrl, path, body) {
  return new Promise((resolve, reject) => {
    // Appended, not resolved: a VP served under a sub-path keeps its prefix.
    const url = new URL(String(baseUrl).replace(/\/+$/, "") + path);
    const lib = url.protocol === "https:" ? https : http;
    const payload = JSON.stringify(body);
    const req = lib.request({
      hostname: url.hostname, port: url.port, path: url.pathname, method: "POST",
      headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) },
      timeout: 15000,
    }, (res) => {
      let data = "";
      res.on("data", (c) => { data += c; });
      res.on("end", () => {
        let parsed = null;
        try { parsed = JSON.parse(data); } catch { /* non-JSON body */ }
        if (res.statusCode >= 200 && res.statusCode < 300) return resolve(parsed);
        const err = new Error(`VP answered HTTP ${res.statusCode}`);
        err.status = res.statusCode;
        err.data = parsed || data;
        reject(err);
      });
    });
    req.on("timeout", () => req.destroy(new Error("VP did not answer within 15 s")));
    req.on("error", reject);
    req.write(payload);
    req.end();
  });
}

function getJson(url) {
  return new Promise((resolve, reject) => {
    const lib = new URL(url).protocol === "https:" ? https : http;
    const req = lib.get(url, { timeout: 15000 }, (res) => {
      let data = "";
      res.on("data", (c) => { data += c; });
      res.on("end", () => {
        let body = null;
        try { body = JSON.parse(data); } catch { /* non-JSON body */ }
        resolve({ status: res.statusCode, body: body && (body.data || body) });
      });
    });
    req.on("timeout", () => req.destroy(new Error("node did not answer within 15 s")));
    req.on("error", reject);
  });
}

// The ledger only ever records a TIP-ID that committed: a registration accepted
// with 202 can still be dropped at commit, and a registered row cannot be voided.
async function identityOnChain(nodeUrl, tipId) {
  const r = await getJson(`${String(nodeUrl).replace(/\/+$/, "")}/v1/identity/${encodeURIComponent(tipId)}`);
  return r.status === 200 && r.body && r.body.tip_id === tipId;
}

async function waitForIdentity(nodeUrl, tipId, timeoutMs = 60000, everyMs = 2000) {
  const until = Date.now() + timeoutMs;
  while (true) {
    if (await identityOnChain(nodeUrl, tipId)) return true;
    if (Date.now() >= until) return false;
    await new Promise((r) => setTimeout(r, everyMs));
  }
}

const reserve = (vpUrl, body) => postJson(vpUrl, RESERVE_PATH, body);
const confirm = (vpUrl, body) => postJson(vpUrl, confirmPath(body.lab_id), body);
const voidReservation = (vpUrl, body) => postJson(vpUrl, voidPath(body.lab_id), body);

module.exports = {
  buildReservation, buildConfirmation, buildVoid,
  reserve, confirm, voidReservation,
  getJson, identityOnChain, waitForIdentity,
  RESERVE_PATH, confirmPath, voidPath,
};
