"use strict";

// Counts a public lookup in the node's lookup meter (services/lookup-meter.js).
// issuer: the TIP-ID that owns the record looked up, or null when the lookup
// failed. The API key id comes from the api-key middleware when one was sent.
function countLookup(meter, type, req, issuer) {
  if (!meter) return;
  meter.record(type, { issuer: issuer || null, keyId: req.tipApiKey ? req.tipApiKey.id : undefined });
}

// The owner of a resolved content record: its publisher, else signer, else author.
function contentOwner(rec) {
  if (!rec || typeof rec !== "object") return null;
  return (rec.publisher && rec.publisher.tip_id) || rec.signer_tip_id || rec.author_tip_id || null;
}

module.exports = { countLookup, contentOwner };
