/**
 * @file scripts/org-dedup-check.js
 * @description Before an organization registers, check that none of its numbers
 * already backs an identity. The node refuses only a repeat of the one hash it is
 * given; it cannot link an Indian company's PAN to its CIN, so the registering
 * machine checks every number the organization holds.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const http = require("http");
const https = require("https");
const { generateDedupProof } = require("../shared/zk");

function lookupDedupHash(nodeUrl, dedupHash) {
  const url = new URL(`${nodeUrl.replace(/\/+$/, "")}/v1/identity/by-dedup-hash/${encodeURIComponent(dedupHash)}`);
  const lib = url.protocol === "https:" ? https : http;
  return new Promise((resolve, reject) => {
    const req = lib.get(url, { timeout: 30_000 }, (res) => {
      let data = "";
      res.on("data", c => { data += c; });
      res.on("end", () => {
        let body = null;
        try { body = JSON.parse(data); } catch { /* non-JSON error body */ }
        resolve({ status: res.statusCode, body });
      });
    });
    req.on("timeout", () => req.destroy(new Error(`${url.host} did not answer within 30 s`)));
    req.on("error", reject);
  });
}

async function dedupHashOf(id, incorporated, region) {
  return (await generateDedupProof(id, incorporated, region)).dedup_hash;
}

/**
 * The numbers among `ids` that already back an identity, as [{ id, tipId }].
 * `knownHashes` maps an id to a hash already computed, so its proof is not built twice.
 */
async function findRegistered({ ids, incorporated, region, nodeUrl, knownHashes = {},
  hashOf = dedupHashOf, lookup = lookupDedupHash }) {
  const hits = [];
  for (const id of ids) {
    const hash = knownHashes[id] ?? await hashOf(id, incorporated, region);
    const res = await lookup(nodeUrl, hash);
    if (res.status === 200) {
      hits.push({ id, tipId: res.body?.data?.tip_id ?? res.body?.tip_id ?? "an existing identity" });
    } else if (res.status !== 404) {
      throw new Error(`could not check ${id} on ${nodeUrl} (HTTP ${res.status})`);
    }
  }
  return hits;
}

module.exports = { findRegistered, lookupDedupHash, dedupHashOf };
