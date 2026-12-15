"use strict";

const web = require("tip-content-fingerprint/src/web");
const { SITE_INGEST, SITE_SNAPSHOT } = require("../../../shared/constants");
const { nowMs } = require("../../../shared/time");
const { siteKey } = require("../validators/business-rules");
const { pageKeyFor, pageLabelView } = require("../perceptual/site-ingest");

// The label is the page's own (not the snapshot's): each page keeps the label it was given.
function _card(snap, page, atMs) {
  return {
    domain: snap.domain, url: page.url, seq: Number(snap.seq), snapshot_tx: snap.tx_id,
    captured_at: Number(snap.captured_at), signer_tip_id: snap.signer_tip_id,
    ...pageLabelView(page, atMs),
    text_hash: page.text_hash, page_hash: page.page_hash,
  };
}

// For URL lookups: each URL's page in the newest public snapshot of its site that this
// node has indexed, or null. A page the owner dropped from that snapshot is null too.
function createSitePageLookup({ dag }) {
  async function _indexedSnapshot(domain) {
    const latest = dag.getLatestSiteSnapshot(domain);
    if (!latest) return null;
    const recent = [latest, ...dag.listSiteSnapshots(domain, { before: latest.seq, limit: SITE_INGEST.KEEP_SNAPSHOTS - 1 })];
    for (const snap of recent) {
      if (snap.visibility === SITE_SNAPSHOT.VISIBILITY.PRIVATE) continue;
      const ingest = await dag.getSiteIngest(snap.tx_id);
      if (ingest && ingest.state === SITE_INGEST.STATES.DONE) return snap;
    }
    return null;
  }

  // Map of each given URL to its card; a site's snapshot is found once however many of its URLs are asked.
  async function pagesFor(urls) {
    const out = new Map();
    if (typeof dag.getLatestSiteSnapshot !== "function" || typeof dag.getSiteIngest !== "function") {
      for (const u of urls) out.set(u, null);
      return out;
    }
    const snaps = new Map();
    for (const raw of urls) {
      let url;
      try { url = web.canonicalUrl(raw); } catch { out.set(raw, null); continue; }
      const domain = siteKey(new URL(url).hostname);
      if (!snaps.has(domain)) snaps.set(domain, await _indexedSnapshot(domain));
      const snap = snaps.get(domain);
      const page = snap ? await dag.getSitePage(pageKeyFor(snap.tx_id, url)) : null;
      out.set(raw, page && !Number(page.offsite) ? _card(snap, page, nowMs()) : null);
    }
    return out;
  }

  return { pagesFor };
}

module.exports = { createSitePageLookup };
