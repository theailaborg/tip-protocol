# TIP Protocol REST API Reference

**Base URL:** `https://node.theailab.org`  
**Version:** v1  
**Format:** All requests and responses use `application/json`  
**Auth:** Admin endpoints require `Authorization: Bearer <TIP_ADMIN_API_KEY>`

---

## Endpoints

### Health and Node Info

#### `GET /health`
Returns node health status.

**Response 200:**
```json
{
  "status": "ok",
  "version": "2.0.0",
  "chain_id": "tip-mainnet-v2",
  "dag_count": 1842,
  "uptime_seconds": 86400
}
```

#### `GET /v1/node/info`
Returns full node metadata.

**Response 200:**
```json
{
  "node_id": "tip://id/US-nodehash12345678",
  "protocol_version": "2.0",
  "chain_id": "tip-mainnet-v2",
  "genesis_hash": "52f08c352f8866b4...",
  "vp_mode": false,
  "peer_count": 12
}
```

#### `GET /v1/node/peers`
Returns known peer nodes.

**Response 200:**
```json
{ "peers": ["node1.example.com:4001", "node2.example.com:4001"] }
```

#### `GET /v1/dag/stats`
Returns DAG statistics.

**Response 200:**
```json
{
  "tx_count": 1842,
  "identity_count": 423,
  "content_count": 891,
  "vp_count": 7
}
```

---

### Identity

#### `POST /v1/identity/register`
Register a new TIP-ID. Requires VP signature.

**Request body:**
```json
{
  "tip_id":        "tip://id/US-a3f8c91b2d4e7021",
  "region":        "US",
  "public_key":    "[ML-DSA-65 public key hex]",
  "vp_id":         "tip://id/VP-US-example",
  "dedup_hash":    "[peppered SHAKE-256 dedup hash]",
  "zk_proof":      "[ZK proof of uniqueness]",
  "vp_signature":  "[ML-DSA-65 signature by VP over tip_id+dedup_hash]",
  "attested":      false
}
```

**Response 201:**
```json
{
  "tip_id":       "tip://id/US-a3f8c91b2d4e7021",
  "status":       "active",
  "score":        500,
  "tier":         { "label": "REVIEW_ADVISED", "color": "#A88B15" },
  "verified_at":  "2026-03-15T00:00:00Z"
}
```

**Errors:**
- `400`: Missing required fields
- `400` `region_invalid`: `region` is not an ISO 3166-1 alpha-2 country code (send `IN`, not `IND`)
- `409`: TIP-ID already registered
- `422`: Duplicate identity (dedup_hash exists)
- `403`: Invalid VP signature or VP not accredited
- `409` `org_id_basis_not_open`: `org_id_basis` sent before the Lab-issued organizations activation
- `400` `dedup_hash_invalid`: from that activation, `dedup_hash` must be a canonical decimal field element (no leading zero)

Organizations send `tip_id_type: "organization"`, `creator_name` and an optional
`org_type`. An organization with no registry number yet also sends
`org_id_basis: "lab_issued"` (signed, organizations only); its dedup hash rests on
a Lab-issued org ID. See [ORGANIZATION_IDS.md](./ORGANIZATION_IDS.md).

#### `GET /v1/identity/:tipId`
Resolve a TIP-ID. URL-encode the TIP-ID.

**Response 200:**
```json
{
  "tip_id":      "tip://id/US-a3f8c91b2d4e7021",
  "region":      "US",
  "status":      "active",
  "vp_id":       "tip://id/VP-US-example",
  "verified_at": "2026-03-15T00:00:00Z",
  "score":       892,
  "tier":        { "label": "HIGHLY_TRUSTED", "color": "#1A8A5C" },
  "founding":    false
}
```

`org_id_basis` is what an organization's dedup hash rests on: `"registry"` (a
government registry number, and every organization registered before the field
existed) or `"lab_issued"` (a Lab-issued org ID; show "Lab-issued ID, not yet
registry-verified"). It is `null` for persons.

**Errors:** `404`: TIP-ID not found

#### `POST /v1/identity/:tipId/registry`
Attach a `lab_issued` organization's new registry number to the same TIP-ID
(`ORG_REGISTRY_ATTACHED`). Its `org_id_basis` becomes `registry`; the TIP-ID, keys
and everything signed with them are unchanged. Commit-rule change, refused before
the Lab-issued organizations activation.

**Request body:**
```json
{
  "tip_id":        "tip://id/US-a3f8c91b2d4e7021",
  "dedup_hash":    "[Poseidon(registry number, incorporation date, country), decimal]",
  "zk_proof":      "[Groth16 proof for dedup_hash]",
  "vp_id":         "[the VP that registered the organization]",
  "vp_signature":  "[ML-DSA-65 over { dedup_hash, tip_id, vp_id, zk_proof }]",
  "org_signature": "[the organization's ML-DSA-65 over the same body]"
}
```

**Response 202:** `{ "tip_id": "...", "tx_id": "...", "confirmation": "proposed" }`

**Errors:** `400` `zk_proof_invalid`; `403` `vp_mismatch` (another VP),
`signature_invalid`, `org_signature_invalid`; `409` `not_lab_issued`,
`dedup_hash_taken`, `org_registry_attach_not_open`; `412` `tip_id_not_found`.

#### `GET /v1/identity/:tipId/score`
Get trust score only (lightweight endpoint for embedding).

**Response 200:**
```json
{
  "tip_id":        "tip://id/US-a3f8c91b2d4e7021",
  "score":         892,
  "tier":          { "label": "HIGHLY_TRUSTED", "color": "#1A8A5C" },
  "offense_count": 0,
  "status":        "active",
  "display_mode":  "TIER_ONLY"
}
```

#### `GET /v1/identity/:tipId/history`
Get transaction history for a TIP-ID.

**Response 200:**
```json
{
  "tip_id":  "tip://id/US-a3f8c91b2d4e7021",
  "events": [
    { "tx_type": "REGISTER_IDENTITY", "timestamp": "2026-03-15T00:00:00Z", "delta": 0 },
    { "tx_type": "CONTENT_VERIFIED",  "timestamp": "2026-03-16T00:00:00Z", "delta": 3 }
  ]
}
```

---

### Content

#### `POST /v1/content/register`
Register content with origin declaration.

**Request body:**
```json
{
  "author_tip_id":    "tip://id/US-a3f8c91b2d4e7021",
  "origin_code":      "OH",
  "content":          "Article text or base64-encoded media...",
  "title":            "Article Title",
  "author_signature": "[ML-DSA-65 signature over content+origin_code]"
}
```

**Response 201:**
```json
{
  "ctid":          "tip://c/OH-7f2a91bc3d5e4a-a3f8",
  "status":        "verified",
  "origin_code":   "OH",
  "content_hash":  "[SHAKE-256 hex]",
  "registered_at": "2026-03-15T00:00:00Z",
  "pre_scan":      { "flagged": false, "probability": 0.12 }
}
```

If pre-scan flags the content, `status` will be `pending` and `pre_scan.flagged` will be `true`. The content is still registered.

**Errors:**
- `400`: Missing required fields or invalid origin code
- `400` extras_email_invalid, when `extras.email` is present but is not `{ v: 1 }` with optional `recipients`, `from`, `all` and `attachments` (see below)
- `400` email_hash_only_invalid, when an email sent by its hash alone has a malformed `content_hash`, or carries media, fingerprints or a non-text `content_type_hint` (node 2.9.4)
- `400` email_seals_required, when an email lacks `from`, `recipients` or `all`, or `attachments` (`details.missing` names them), and `400` email_empty, when its subject and body normalize to nothing (node 2.9.5, from `EMAIL_SEALS_REQUIRED_ACTIVATION_MS`)
- `400` email_no_links, when an email carries `registered_urls` or `parent_url` (node 2.9.4: a hash-only email always, any email from `EMAIL_PRIVATE_ACTIVATION_MS`)
- `403`: Author TIP-ID not active
- `413` document_pages_exceed_plan, when a document fingerprint item covers more pages than the signer's plan fingerprints (see below)
- `400` fingerprint_web_page_url_not_registered, fingerprint_web_page_invalid, fingerprint_web_page_profile_unsupported: a web-page item that names a URL the record does not sign, or is out of shape (see below)
- `422`: Invalid author signature
- `503` persistence_backpressure / mempool_full (node 2.10.0 adds the codes): the node is busy, the record was not kept, and nothing counts against a plan. The response carries `Retry-After` (seconds) and `details.retry_after`; resend after that pause (a resend of the same signed body is safe). Every 503 of this kind keeps the message `Transaction not accepted: <code>`.

##### Document page limits
Plans limit how many pages of a document the node fingerprints. A `cf-doc-1` item counts its `unit_count` when `unit` is `page` or `slide`, and otherwise `ceil(chars_covered / 1800)` standard pages, at least 1. On a node with a billing service configured, a registration whose largest document item is over the signer's plan limit is refused before anything is written, with `413` `{ code: "document_pages_exceed_plan", details: { pages, max_pages } }`; `POST /v1/media/upload-init` gives the same refusal for its `doc_pages`. The same file can still be registered without its document item, by exact hash only. A billing service that cannot be reached never blocks a registration or an upload.

##### Web page items (page signing)
A registration of a signed web page may carry a `cf-web-2` web-page item, built by `tip-content-fingerprint`'s `web.pageFingerprint({ url, text, template })`: `{ profile: "cf-web-2", kind: "web-page", url, text_hash, page_hash, text, paragraph_keys, template_hash }`, the same fields as that page's line in a site snapshot pack. The node checks that `url` is in `web.canonicalUrl` form and is one of the record's `registered_urls` (compared in that form), that the hashes are 64 lowercase hex characters (`template_hash` may be null), that `text` is a `cf-text-3` fingerprint of any tier (char; micro, a short text; reject, mostly digits or symbols; only char joins text match) or null, and that `paragraph_keys` holds at most 10,000 distinct keys of 12 lowercase hex characters. Its text joins text match and its paragraph keys sit beside snapshot pages' keys, so a document that holds two or more of the page's paragraphs lists the signed page (see `sites` below). Like every fingerprint, the item is checked and indexed on the node that takes the registration, not at commit; clients send it only to nodes on 2.10.0 or later (`GET /health` `version`). A registration carrying a web-page item whose URL is on a live-protected site of the signer, or of an organization the signer is an active member of, is not sent to the AI origin classifier: like an email it completes at once with the skipped verdict (`classifier_providers_used: "skipped_locally"`), and its origin is the owner's statement. A web-page item for any other site, and a plain post on the owner's site, are scanned as before.

##### Email registrations
An email is registered like any text: `content` is the subject, a newline, then the body, and `content_hash` covers that text. The signed `extras` carries `"email": { "v": 1 }` plus up to three optional seals, each 64 lowercase hex computed by the client (the node never sees an address): `recipients`, a salted commitment to the To and Cc addresses; `from`, a salted commitment to the sender's address (node 2.9.3); and `all`, a commitment to the To, Cc and Bcc addresses under a secret only the sender holds, so Bcc stays private (node 2.9.3). `v` must be the integer `1`, each seal is optional, and no other keys are allowed; anything else is refused with `400` `{ code: "extras_email_invalid" }`. The node uses the text only to recompute `content_hash`. It never sends an email's text to the AI origin classifier, keeps no copy of it, and indexes no text fingerprint for it (clients send none; a text or document fingerprint item that arrives with an email is dropped). The prescan completes at once with the same verdict a locally skipped origin gets, which is `probability` 0.5, tier `low`, not flagged, and `classifier_providers_used` `skipped_locally`.

Node 2.9.4: an email can register by its hash alone, so its text never reaches any node. Send `content_hash` (64 lowercase hex, the hash of the normalized subject-newline-body text, exactly what the signature covers) and no `content`; no `media`, `media_canonical_hash`, fingerprints or `content_type_hint` other than `text`, and no `registered_urls` or `parent_url` (refused with `email_no_links` even before the activation below). The node cannot and does not check that the hash is an email: the signature binds the signer to that hash at that time, and whoever holds the email proves a copy by hashing it and comparing (`GET /v1/content-matches?hash=`). The CTID is the one the text would give. Sending `content` with an email still works for older clients. Either way the email's length is not put on the tx (`text_chars` is absent) and the email earns no registration credit, since nobody can dispute it. From `EMAIL_PRIVATE_ACTIVATION_MS` (2026-11-06 11:15 UTC), checked at API time and at commit (at the later of the tx time and the certificate time, so a backdated tx cannot dodge it): an email cannot carry `registered_urls` or `parent_url` and links cannot be added to it later (`email_no_links`); nobody can verify it (`email_not_verifiable`); nobody can dispute it, and no node files a dispute on it either, from a review escalation or a creator fast-forward (`email_not_disputable`); and it is never reviewed: a flagged verdict on it is dropped (`email_not_scanned`), and no review is triggered, claimed from the desk or confirmed (`email_not_reviewable`). A review already running on one can still be dismissed or time out, which returns it to registered. The sender can still change the declared origin or retract the record as for any post. Its origin is the sender's own statement, so records say `origin_basis: "self_declared"`. The marker also takes an optional `attachments` seal (64 lowercase hex, node 2.9.4): a commitment to the attachments' bytes, hashed on the sender's device and salted by the email's text, so a swapped attachment is caught while no file reaches a node. The node checks its shape only. Node 2.9.5: from `EMAIL_SEALS_REQUIRED_ACTIVATION_MS` (2026-11-06 11:55 UTC, API time and commit) every new email must carry `from`, `recipients` or `all` (`all` alone is a Bcc-only email), and `attachments` (made over an empty list when there are no files), and must not be empty text; without them a receiver cannot tell a copy replayed from another address or re-sent to someone else from the original. Older email records are unaffected.

#### `POST /v1/content/lookup`
Node 2.9.30. Is this file, text or page on the record? Public, read-only, never cached. The caller computes everything on its own device, so the file never reaches a node.

**Request** (at most 2 MB, 8 items):
```json
{
  "items": [
    { "exact": "[SHAKE-256 hex of a file, or the whole-record content_hash]",
      "perceptual": { "kind": "image", "profile": "cf-image-1", "pdq": "[64 hex]", "quality": 90 } }
  ],
  "limit": 10
}
```
`perceptual` is the tip-content-fingerprint output (text `cf-text-3` char tier, image, video, audio, document `cf-doc-1`). Each item needs `exact`, `perceptual` or both.

**Response 200:** one entry per item, `{ index, exact: [card], exact_total, near: [card], truncated?, near_unavailable? }`. A card is `{ ctid, match, origin_code, origin_label, author_tip_id, author_name, title, status, registered_at, media, similarity }`, where `match` is `file` (a record carries this exact file), `content` (the whole record hash) or `near` (a perceptual near copy, `similarity.score` 0 to 1 with the per-modality figure). Retracted records and replies are left out.

Limits: 30 a minute per IP (IPv6 per /64), or the API key's own limit (`TIP_LOOKUP_RATE_LIMIT_MAX`), or 30,000 for a trusted caller (listed address in `TIP_LOOKUP_TRUSTED_CALLERS` plus `X-TIP-Lookup-Key`, never through Cloudflare); 503 `lookup_busy` past 3 anonymous or 4 trusted lookups at once. Pictures and video frames match within 31 of 256 bits: candidates come from the `phash_key32` index once it is filled (every copy within 15 bits, and usually beyond), from the 16-bit index before then. An image item must carry `quality`. Open during a consensus halt. Near copies are found among records registered through this node until fingerprints are shared between nodes; exact matches are the same on every node.

#### `GET /v1/content/:ctid`
Resolve a content provenance record.

**Response 200:**
```json
{
  "ctid":           "tip://c/OH-7f2a91bc3d5e4a-a3f8",
  "origin_code":    "OH",
  "origin_label":   "Original Human",
  "status":         "verified",
  "author_tip_id":  "tip://id/US-a3f8c91b2d4e7021",
  "author_score":   892,
  "dispute_count":  0,
  "registered_at":  "2026-03-15T00:00:00Z",
  "media": [
    {
      "media_id":       "[SHAKE-256 hex of the bytes]",
      "mime":           "image/png",
      "stored":         true,
      "size":           2361613,
      "ai_probability": 0.51,
      "ai_provider":    "image_detector"
    }
  ],
  "media_canonical_hash": "[SHAKE-256 hex]"
}
```

`is_email` is true for an email registration. `origin_basis` (node 2.9.4) says what backs `origin_code`: `open_to_review` (the AI prescan where it applies, and disputes) or `self_declared` (an email: the sender's own statement, never scanned and not disputable).

`publisher` (the signer) and each `authors_resolved[]` entry carry `org_id_basis`,
with the same values as `GET /v1/identity/:tipId`, so a page that already has
`authors_resolved` can show the Lab-issued label without another lookup.

`media[]` carries public storage facts (type, size, whether the bytes are still stored) and the per-file AI score from the verdict. The bytes themselves are not here, fetch them via the role-gated media endpoint below. `ai_probability` is `null` until prescan completes.

Optional `include`:
- `include=similar` adds `similar[]`, the same cards as `GET /v1/content/:ctid/similar` (top 5). Without it no lookup runs.
- `include=fingerprints` adds `fingerprints[]`, the stored perceptual fingerprints `{ component_idx, modality, profile, quality, fingerprint }`; `include=fingerprints.document` (or `.text`, `.image`, `.video`, `.audio`, comma-separated) keeps only those kinds. A document's `fingerprint` is the whole `cf-doc-1` item, every page signature included. `video_every=N` keeps every Nth video frame.

#### `GET /v1/content/:ctid/similar`
Near-duplicates of this record among the content this node has indexed, as cards sorted by `similarity.score` (0 to 1, comparable across kinds; a rank, not a verdict). `?limit` (default 5, max 20).

```json
{
  "ctid": "tip://c/OH-7f2a91bc3d5e4a-a3f8",
  "count": 1,
  "similar": [{
    "ctid": "tip://c/OH-5c19e0aa7b2d33-91c0",
    "origin_code": "OH", "author_tip_id": "tip://id/US-...", "author_name": "...", "title": "...",
    "status": "registered", "registered_at": 1793448000000, "media": [],
    "similarity": {
      "modality": "document", "score": 0.94, "component_idx": 0,
      "shared_text": { "a_in_b": 0.27, "b_in_a": 0.45, "chars": 5043, "score": 5043, "at_a": [[2, 3]], "at_b": [[1, 2]], "worth_listing": true },
      "same_wording": false, "cross_format": false, "text_similarity": 0.31,
      "images": { "a": 0, "b": 0, "shared": 0 }, "textless_pages": { "a": 0, "b": 0, "shared": 0 },
      "units": { "a": 5, "b": 3, "shared": 0, "reordered": false }
    }
  }]
}
```

`similarity` carries the kind's own figures: `similarity` (text, MinHash), `distance` (image, PDQ bits of 256), `target_match_pct` and `query_match_pct` (video), `landmark_matches` and `score_ratio` (audio). For documents it is the library's `compareDocument` result: `shared_text` says how much of each document's text is in the other (`a_in_b`, `b_in_a`), about how many characters, and on which pages (`at_a`, `at_b`); `shared_text.score` is those characters with each passage weighted by 1 / (1 + the number of other owners whose records hold it), so text many people hold (a licence, a disclaimer) ranks last. A document is listed when `shared_text.worth_listing` holds (at least 300 characters shared, or the same wording) or it shares a scanned page image (the same scan or the same form). Its `score` is the larger of `shared_text.score / (shared_text.score + 300)` and the share of scanned pages that match. The text MinHash never lists or ranks one document against another: two large unrelated texts in one language can pass 0.30. A document also lists posts with the same text and images posted alone that match one of its pictures or pages.

`sites` lists archived website pages (from site snapshots this node has indexed) that resemble the record, one card per page, for the newest page version that matched: `{ domain, url, seq, last_seen_seq, snapshot_tx, captured_at, signer_tip_id, similarity }`. `seq`, `snapshot_tx` and `captured_at` name the snapshot that first archived that version of the page; `last_seen_seq` is the latest snapshot that still holds it unchanged. A post matches a page by its text (MinHash) or a picture (PDQ); a document also by paragraph keys, with `similarity: { modality: "site_text", shared_keys, page_keys, weighted, score }`, where each shared key weighs 1 / (the number of site owners holding it) and `score` is `weighted / page_keys`; a page needs at least 2 distinct shared keys, so one common phrase alone is not a match. A signed page's web-page item is matched the same way and listed among content cards with `similarity: { modality: "web_page", shared_keys, page_keys, weighted, score }`; a web-page item also finds pages and other signed pages that share its paragraphs. A record with a web-page item leaves out, in every match, the signer's own records and the snapshot pages of the signer's own sites (owned when the snapshot was taken); posts and documents still list the author's own. A picture is looked up by its hash chunks, leaving out a chunk value that more than 2,000 stored pictures hold. `POST /v1/content/register` returns the same cards as `near_duplicate_sites`.

#### `GET /v1/content`
List content, newest first. Cursor-paginated, public.

Query params (all optional): `author`, `origin`, `status`, `has_media`, `limit` (1-100, default 20), `cursor` (opaque token from a prior response's `next_cursor`).

Node 2.9.6 adds, for a person's own list (My Content):
- `kind`: `email` (records whose `extras.email` is an object) or `post` (every other record). `400` kind_invalid.
- `from`, `to`: `registered_at` range in epoch milliseconds, `from` inclusive, `to` exclusive. Send local midnights to get calendar days in the reader's time zone. `400` from_invalid / to_invalid / range_invalid.
- `q`: 2 to 100 characters, matched as a case-insensitive substring of the `ctid`, the registered URLs and the public `extras.title`. Case folding is ASCII only (`É` matches only `É`) so every store agrees. It needs `author` or `bylined`, so a search stays inside one person's list (`400` q_needs_author, q_invalid). An email has no public title or link, so a search finds an email only by its CTID.
- `include=summary` (needs `author`, `400` summary_needs_author) adds `summary` to the response, counted over all of the author's records whatever the other filters: `{ total, posts, emails, latest_at, tz, months: [{ month: "2026-11", posts, emails }] }`, newest month first. `tz` (an IANA time zone such as `America/New_York`, default `UTC`) sets the month boundaries, daylight saving included; a well-formed name the node does not know counts in UTC, `summary.tz` says which zone was used, and only a malformed value is `400` tz_invalid. It rides on the page the client is already fetching, so counts cost no extra request.

All of them combine with each other, with the older filters and with `cursor`. A node older than 2.9.6 ignores them and returns an unfiltered page; a client can tell from `applied`.

**Response 200:** `{ "items": [ ...slim rows... ], "next_cursor": "..." | null, "applied": { "kind", "from", "to", "q" }, "summary"?: {...} }`. `applied` (node 2.9.6) echoes the normalized values, `null` when unset. With `url`, the response also carries `site_page` (node 2.10.0) is the URL's page in the newest public snapshot of its site that this node has indexed: `{ domain, url, seq, snapshot_tx, captured_at, signer_tip_id, origin_code, origin_label, origin_at, origin_locked, text_hash, page_hash }` (the page's own label), or `null` (no indexed public snapshot of the site, or that snapshot does not hold the URL). The URL is compared in `web.canonicalUrl` form; `GET /v1/site/:domain/page?url=` gives the page's proof. Each row carries `ctid`, `author_tip_id`, `origin_code`, `status`, `prescan_status`, `prescan_tier`, `media_count`, `registered_urls`, `registered_at`, and (node 2.9.3) `is_email`, true for an email registration, which has no link by design, and (node 2.9.4) `origin_basis`, as on the record, and (node 2.9.6) `title`, the public `extras.title` up to 300 characters or `null`.

#### `POST /v1/content/by-urls`
Node 2.10.0. The records of many URLs in one request, for a site batch ("which of these pages are already on TIP?"). Public and read-only: it stays open while consensus is halted, like a GET.

**Request body:** `{ "urls": ["https://example.com/a", ...] }`, 1 to 100 http(s) URLs of at most 2,048 characters. A URL sent twice is answered once.

**Response 200:** `{ "results": [ { "url", "items": [ ...slim rows... ], "site_page" } ] }`, one entry per URL in request order, `site_page` as in `GET /v1/content?url=`. `items` are exactly what `GET /v1/content?url=` returns for that URL: rows whose `registered_urls` contain it byte for byte (no canonical form, no case folding), every status including `retracted`, newest first. A record registering several of the URLs appears under each. A URL with no record gets `items: []`.

**Errors:** `400` urls_invalid (missing, not an array, empty or more than 100) / url_invalid (not a string, not http(s), too long); `422` too_many_records when the URLs match more than 1,000 records (send fewer URLs; the answer is never cut). An older node answers `404`.

#### `POST /v1/content/:ctid/dispute`
File a dispute against a content origin declaration.

**Request body:**
```json
{
  "disputer_tip_id": "tip://id/VP-US-example",
  "reason":          "AI classifier detected probable AI generation in OH-declared content",
  "evidence_hash":   "[SHAKE-256 of classifier output]"
}
```

**Response 201:**
```json
{
  "success": true,
  "message": "Dispute filed. Stage 1 AI classifier will run within 60 seconds.",
  "dispute_id": "tx_id_of_dispute_transaction"
}
```

An email record cannot be disputed: `403` `{ code: "email_not_disputable" }` (node 2.9.4, from `EMAIL_PRIVATE_ACTIVATION_MS`). Jurors could never see the email.

#### `POST /v1/content/:ctid/verify`
Manually verify a content record (jury-level participants only). An email record cannot be verified: `403` `{ code: "email_not_verifiable" }` (node 2.9.4, from `EMAIL_PRIVATE_ACTIVATION_MS`).

---

### Media

Media bytes are content-addressed (`media_id = SHAKE-256(bytes)`), stored off-chain per node, and access-controlled by adjudication role. Only the content-hash references live on chain. See [`docs/user-journeys`](user-journeys/) for the role-access model.

**Accepted types**, detected from the bytes (never the claimed label): images (png, jpeg, gif, webp, heic, heif, avif), audio (mp3, wav, ogg, flac, m4a), video (mp4, webm, mkv) and documents: PDF (`application/pdf`), RTF (`application/rtf`), DOCX, PPTX, XLSX, ODT, ODP, ODS and EPUB under their standard mimes. ZIP-based documents are recognised by their member names, so a plain archive, a macro-enabled Office file (`.docm`, `.pptm`, `.xlsm`) or a legacy `.doc`/`.ppt`/`.xls` is `415 format_unsupported`. Documents are not scanned by the AI classifier yet: their `media[]` entry gets `ai_probability: null` with `ai_provider: "document_not_scanned"`, and a post whose only content is a document gets a skipped verdict. Fetching a document over the `fs` transport always returns `Content-Disposition: attachment`.

#### `POST /v1/media/upload`
Single-request upload for `fs`-backed nodes (dev/test). Body is the raw bytes (`Content-Type: application/octet-stream`), one file per call, streamed. Every federation node stores media in S3 and answers `410 use_multipart` here; use the presigned multipart flow below.

**Headers:** `X-Media-Mime`, `X-Signer-TipId`, `X-Timestamp` (epoch ms, 5-min window), `X-Signer-Signature` (ML-DSA over `MEDIA_UPLOAD:{shake256(bytes)}:{mime}:{timestamp}:{signer_tip_id}`).

**Response 201:** `{ media_id, content_hash, mime, size, uploaded_at, signer_tip_id }`. The `mime` is SERVER-DETECTED from the file's magic bytes and is authoritative, use it (not your own label) when registering. Identical bytes always return the same `media_id` (dedup).

**Errors:** `400` timestamp_drift / bytes_required; `403` signature_invalid; `410` use_multipart (S3-backed node); `413` file_too_large (aborts mid-stream, sends `Connection: close`); `415` mime_disabled / format_unsupported.

#### Presigned multipart upload (S3-backed nodes)
The client PUTs parts straight to S3 with presigned URLs; the node never proxies the bytes and nothing touches node disk. Per-mime size caps are node-local (defaults: video 15 GiB, audio 1 GiB, image 1 GiB, document 1 GiB; `GET /v1/constants` reports them as `media_limits`). Since node 2.9.13 the same answer lays values that now live in code over the genesis constants and names each one in `genesis_overrides`, for example `"penalties.retraction": { "genesis": -50, "value": -10 }`.

1. `POST /v1/media/upload-init` body `{ mime, size, content_hash, signer_tip_id, timestamp, signature }`, signature over the same `MEDIA_UPLOAD:{content_hash}:{mime}:{timestamp}:{signer_tip_id}` challenge; `part_size` is optional, the node sizes parts adaptively (32 MiB for large files; 5 MiB to 5 GiB, at most 9,999 parts). **201** `{ session_id, part_size, part_count, part_etag_is_md5, parts: [{ part_number, url, url_expires_at }], expires_at }`. `part_etag_is_md5` reports whether this node's bucket returns each part's MD5 as its `ETag` (`false` under SSE-KMS); `null` means the node could not determine it for this session, so do not rely on ETags for integrity. Optional `checksum: "crc32"` opts the session into per-part integrity (below); the response then echoes `checksum` and returns `parts: []`. Optional `doc_pages` (integer, 1 to 1,000,000) is the number of pages the client will fingerprint for a document (PDF, EPUB, DOCX, slides and the other document formats), counted as in [Document page limits](#document-page-limits); send it only when the registration will carry a document fingerprint item. Errors: `400` checksum_unsupported / doc_pages_invalid, `413` file_too_large / too_many_parts / document_pages_exceed_plan, `415` mime_invalid / mime_disabled.
2. `PUT` each part's bytes to its `url` and keep the returned `ETag`. Part URLs are valid until `url_expires_at` (2 h by default, node-configurable); refresh before that, or after a `403`, from `GET /v1/media/upload-status/:session_id`, which returns `{ state: "uploading", part_count, checksum, uploaded_parts, missing_parts, parts: [{ part_number, url, url_expires_at }], expires_at }`. Do not add `Content-MD5`, or any other header the URL was not signed with, to the part PUT: S3 answers `403 SignatureDoesNotMatch`. When `part_etag_is_md5` is `true`, comparing the returned `ETag` with the part's MD5 is a free per-part check; otherwise integrity is enforced at complete, where the node re-hashes the whole object against the signed `content_hash`.
   **Per-part checksums (`checksum: "crc32"` sessions):** URLs are minted in batches of up to 64 with `POST /v1/media/upload-status/:session_id` body `{ parts: [{ part_number, checksum_crc32 }] }`, where `checksum_crc32` is S3's encoding, base64 of the 4-byte big-endian CRC32 of that part's bytes. Each returned URL is signed with its checksum, and the PUT must carry the header `x-amz-checksum-crc32: <same value>`: S3 rejects a part whose bytes do not match with `400 BadDigest` (re-send that part), and a missing or altered header with `403`. Every part of such a session needs a checksum-bound URL; plain URLs are refused by S3. Errors: `400` parts_required / parts_too_many / part_number_invalid / checksum_required / checksum_not_enabled (checksum given on a session that did not opt in), `409` session_not_uploading.
3. `POST /v1/media/upload-complete/:session_id` body `{ signer_tip_id, timestamp, signature, parts: [{ part_number, etag, checksum_crc32? }] }`, signature over `MEDIA_UPLOAD_COMPLETE:{session_id}:{timestamp}:{signer_tip_id}`; on a `checksum: "crc32"` session every part entry must carry its `checksum_crc32` (S3 verifies them again while assembling; missing ones answer `400` checksum_required). The node assembles the object, re-reads it from S3 to verify `content_hash` and the detected mime, then promotes it. **201** with the same descriptor as the single-request upload when that finishes within 8 s; otherwise **202** `{ state: "finalizing", session_id, poll_after_ms }` and the client polls `upload-status` until `state` is `complete` (`result` holds the descriptor) or `failed` (`error: { code, status, message }`). The outcome stays readable for one hour; repeating `upload-complete` on a finished session returns the stored outcome. The descriptor's `computed_hash` is the SHAKE-256 the node computed from the assembled object (equal to `media_id` by construction); `hash_mismatch` and `size_mismatch` carry `details: { expected, computed, size }` with what the node measured, since the assembled object is dropped on failure. Errors: `400` size_mismatch / hash_mismatch / assemble_failed, `403` signer_mismatch / signature_invalid, `404` session_not_found, `415` mime_disabled / format_unsupported.
4. `POST /v1/media/upload-abort/:session_id`, signature over `MEDIA_UPLOAD_ABORT:{session_id}:{timestamp}:{signer_tip_id}`, cancels an upload that is still `uploading`; `409` while finalizing.

#### `GET /v1/content/:ctid/media/:idx`
Fetch media bytes. Role-gated, signed. The public cannot fetch bytes (only the metadata on the content record).

**Headers:** `X-Requester-TipId`, `X-Timestamp`, `X-Signature` (ML-DSA over `MEDIA_ACCESS:{ctid}:{idx}:{timestamp}:{requester_tip_id}`).

Allowed callers: author (always), assigned reviewer (until the review closes), disputer (while the dispute lives), juror (until ADJUDICATION_RESULT), expert (until APPEAL_RESULT). Everyone else gets `403 forbidden`.

**Responses:** `200` raw bytes (local-fs node) or `200` JSON `{ presigned_url, expires_at }` (S3 node, fetch the URL within ~5 min); `307` redirect to the origin node (bytes live elsewhere, repeat the same signed request to `Location`); `410 media_unavailable` (retention-deleted, the hash on chain remains the proof).

---

### Identity keys

#### `GET /v1/identity/:tipId/keys`
Public key-rotation chain for an identity, oldest first: `{ tip_id, rotations, keys: [{ public_key, algorithm, valid_from_ts, valid_to_ts, source_tx_id }] }`. Used for client-side verification: `tip_id` anchors `shake256(keys[0].public_key)`, and each later key is introduced by the signed rotation tx in `source_tx_id`.

#### `POST /v1/identity/:tipId/keys/recover`
VP-assisted recovery: the VP signs, the new key proves possession, and a fresh
`zk_proof` proves a dedup hash of the identity. Normally that is the hash from
registration. An organization that later attached a registry number holds two:
send the optional, unsigned `dedup_hash` to name the one the proof is for
(`403 dedup_hash_not_owned` if it belongs to another identity, `400
dedup_hash_invalid` if it is not canonical).

---

### Revocations

#### `GET /v1/revocations`
Get all current revocations.

**Response 200:**
```json
{
  "revocations": [
    {
      "tip_id":    "tip://id/US-revokeduser1",
      "tx_type":   "REVOKE_VOLUNTARY",
      "timestamp": "2026-03-15T00:00:00Z"
    }
  ]
}
```

#### `POST /v1/revocations`
Create a revocation. Requires admin auth.

**Request body:**
```json
{
  "tip_id":        "tip://id/US-a3f8c91b2d4e7021",
  "tx_type":       "REVOKE_VOLUNTARY",
  "reason":        "User requested permanent revocation",
  "requester_id":  "tip://id/US-a3f8c91b2d4e7021",
  "signature":     "[ML-DSA-65 signature over tip_id+tx_type]"
}
```

For `REVOKE_VP`, additionally include:
```json
{
  "evidence_hash":  "[SHAKE-256 of evidence document]",
  "issuing_vp_id":  "tip://id/VP-US-example"
}
```

---

### Deduplication (Privacy-Preserving)

#### `POST /v1/dedup/check`
Check if an identity is unique. Returns boolean only: never reveals the hash.

**Request body:**
```json
{
  "dedup_hash": "[peppered SHAKE-256 hash]",
  "zk_proof":   "[ZK proof of uniqueness]"
}
```

**Response 200:**
```json
{ "is_unique": true }
```

#### `GET /v1/dedup/merkle-root`
Get the current Merkle root of the dedup registry (published every 6 hours).

**Response 200:**
```json
{
  "merkle_root":  "[SHAKE-256 Merkle root hex]",
  "count":        423,
  "published_at": "2026-03-15T06:00:00Z"
}
```

---

### Verification Providers

#### `POST /v1/vp/register`
Register a new VP. Requires admin auth.

**Request body:**
```json
{
  "vp_id":              "tip://id/VP-US-example",
  "public_key":         "[ML-DSA-65 public key hex]",
  "jurisdiction_tier":  "GREEN",
  "country":            "US",
  "operator_name":      "Example Identity Services LLC"
}
```

#### `GET /v1/vp/:vpId`
Get VP details.

**Response 200:**
```json
{
  "vp_id":              "tip://id/VP-US-example",
  "status":             "active",
  "jurisdiction_tier":  "GREEN",
  "country":            "US",
  "operator_name":      "Example Identity Services LLC",
  "registered_at":      "2026-03-15T00:00:00Z"
}
```

---

### Domain bindings

A site owner proves control of a domain with a DNS TXT record `_tip-protocol.<domain>` = `tip-id=<TIP-ID>` or the file `https://<domain>/.well-known/tip-protocol.json`, and signs a claim `{ claimed_at, domain, method, tip_id }`.

- `POST /v1/domain/register` `{ domain, tip_id, method, claimed_at, signature }`: records the signed claim on this node.
- `POST /v1/domain/verify` `{ domain, tip_id }`: this node checks the proof and submits `BIND_DOMAIN`; the answer is `{ tip_id, domain, verified, method, verified_at, tx_id, evidence, confirmation: "proposed" }`.
- `POST /v1/domain/renew` `{ domain }`: in a binding's last 10 days, checks the proof again and re-submits the owner's original claim (anyone may ask; at most once per 10 minutes per domain).
- `POST /v1/domain/release` `{ domain, tip_id, released_at, signature }`: the owner gives the site up.
- `GET /v1/domain/:domain`: the binding, the same answer on every node. A binding expires 30 days after its `verified_at`.

**Committee quorum** (from `DOMAIN_QUORUM.ACTIVATION_MS`, provisional 2026-12-15 00:00 UTC, with site snapshots; `TIP_DOMAIN_QUORUM_ACTIVATION_MS` overrides it outside production):
- Each `BIND_DOMAIN` is one node's attestation that it saw the proof. Every other committee node that sees it checks the proof itself and, if it holds, submits its own.
- A binding, or its renewal, applies once attestations for the same claim (domain, TIP-ID, `claimed_at`) come from ceil(2n/3) of the committee (n = committee size at the commit round; 4 of 5 today) within one hour of the certificate time. Its `verified_at` is the earliest counted check.
- An attestation is refused when its check is more than 60 s ahead of the certificate time (`attestation_ahead`) or more than an hour old (`attestation_stale`), or when the node already attested the claim in that hour (`attestation_duplicate`). Nodes outside the committee may attest but are not counted.
- `verify` and `renew` answers add `attestations: { have, need }` (counted before this attestation commits). `GET /v1/domain/:domain` adds `attestations: { tip_id, claimed_at, have, need, nodes }` for the newest claim checked in the last hour, and answers `status: "pending_verification"` while no binding exists yet.

### Site snapshots

A site snapshot is one record per version of a whole protected website: a Merkle root over the exact text of every page (profile `cf-web-1` or `cf-web-2`, rules in `tip-content-fingerprint`; the pack must be made under the profile the record signs), the hash of the full archive and of its fingerprint pack, signed by the site's owner and chained per domain by `seq`. Accepted from `SITE_SNAPSHOT.ACTIVATION_MS` (provisional 2026-12-15 00:00 UTC). Every hash is SHAKE-256, 64 lowercase hex characters.

#### `POST /v1/site/snapshot`

The owner, or an active member of the organization that owns the site, signs the payload (canonical JSON, ML-DSA-65, the same helper as other body-signed records): 10 required fields, plus `wacz_hash`, `ai_signals_hash`, `origin_code` and `visibility`, each signed only when present:

```json
{
  "domain": "example.com", "seq": 2, "prev_snapshot_tx": "<previous snapshot tx_id, null for seq 1>",
  "root": "<hex>", "page_count": 30, "template_hash": "<hex>", "profile": "cf-web-1",
  "wacz_hash": "<SHAKE-256 of the archive's datapackage.json>", "pack_hash": "<hex>", "ai_signals_hash": "<hex>",
  "captured_at": 1794672650000, "signer_tip_id": "tip://id/US-...",
  "signature": "<hex>",
  "witness": { "vp_id": "tip://vp/US-...", "signature": "<the capturing VP's signature over the same payload>" }
}
```

- `domain` is the site's name without `www.`; `witness` is optional.
- **Without an archive (node 2.10.0):** leave out `wacz_hash` and `ai_signals_hash` (absent or null) for a snapshot built from page fingerprints alone, with no replay archive or AI-signals capture; the payload then signs 10 fields.
- **Origin (node 2.10.0):** `origin_code` (`OH`, `AA`, `AG` or `MX`) is the owner's origin statement for every page of the snapshot, signed only when present; any other value is `400 origin_code_invalid`. URL lookups show it on the page (`site_page.origin_code`).
- **Private snapshot:** add `"visibility": "private"` to the signed payload (a 13th signed field; absent or null is a public snapshot and signs the 12). Nodes keep the record and its root but never fetch or index its pack, so its pages cannot be read or matched on TIP; the owner proves a page from their own copy of the pack. Any other value is `400 visibility_invalid`.
- **202** `{ domain, seq, tx_id, witness_vp_id, proposed_at, confirmation: "proposed" }`.
- Errors:
  - `400`: a malformed field (`<field>_invalid`, `domain_not_canonical`, `prev_snapshot_tx_invalid`), `captured_at_not_after_previous`, `captured_at_in_future`;
  - `403`: `site_not_protected`, `not_site_owner`, `tip_id_revoked`, `signature_invalid`, `witness_invalid`, `site_snapshot_witness_invalid` (the VP is not active);
  - `409`: `site_snapshot_stale` (`seq` / `prev_snapshot_tx` do not extend the latest snapshot), `site_snapshot_pending`, `site_snapshot_not_open`;
  - `412`: `signer_not_registered`, `site_snapshot_witness_invalid` (the VP is not registered);
  - `429`: `site_snapshot_too_soon` (less than 10 minutes after the previous snapshot), `website_snapshot_limit` (the operator's plan, `{ domain, reason, next_allowed_at, upgrade_url }`).

Every node checks the same rules again at commit, judged at max(tx time, certificate time); a snapshot that loses a race is recorded in `tx_rejections` as `site_snapshot_stale`.

#### `GET /v1/site/:domain/snapshots?before=&limit=`

Newest first. `limit` 1 to 100 (default 20); `before` is an exclusive `seq`.

**Response 200:** `{ domain, snapshots: [{ seq, tx_id, root, page_count, captured_at, registered_at, wacz_hash, pack_hash, origin_code, witness_vp_id, visibility, labels, site_label }], next_before }`; `wacz_hash` and `origin_code` are `null` when the snapshot has none; `registered_at` is the later of the tx time and its certificate time, the time the 10-minute rule counts from; `visibility` is `"public"` or `"private"`. `labels` counts the snapshot's pages by their own label (`{ OH, AA, AG, MX, none }`) and `site_label` is the label they derive (the one every labeled page shares, else `MX`, `null` when none is labeled); both `null` until this node has indexed the snapshot.

#### `GET /v1/site/snapshot/:tx`

The full record, with the owner's `signature`, `witness: { vp_id, signature } | null` (so a viewer can verify both), and `ingest: { state, pages, offsite, attempts, last_error, labels, site_label }`, this node's index of the snapshot's fingerprint pack: `pending` (not indexed yet; after a try that could not fetch or index the pack, `attempts` counts the tries and `last_error` says why, and the node retries with backoff), `indexing` (the pack passed its checks and pages are being indexed: `pages` is the count indexed so far, refreshed about every 2 s, and `total` the snapshot's page count), `done`, `mismatch` (the pack named by `pack_hash` does not match the record's domain, seq, page count or root, names one URL twice, or breaks a page label rule below; never retried, show the snapshot as not verified) `private` (a private snapshot: never fetched) or `pruned` (older than the newest 12 indexed snapshots of the site: its pages are no longer indexed on this node; its record and root stay on TIP). The record also carries `visibility`. **404** `site_snapshot_not_found`.

#### `GET /v1/site/:domain/page?url=&at=`

One page of the snapshot that covered the site at `at` (epoch ms, default now: the latest snapshot captured at or before it), from this node's index of that snapshot's pack. Only URLs on the domain or its `www.` host.

**Response 200:** `{ domain, url, seq, tx_id, captured_at, registered_at, root, text_hash, page_hash, leaf, proof, changed, kept, origin_code, origin_label, origin_at, origin_locked }`. `origin_code` is the page's own label (`null`: not labeled), `origin_at` when it was first given, and `origin_locked` whether it can no longer change (changed once, or more than 24 hours old). `proof` is the Merkle path from `leaf` to the signed `root`; check it with `tip-content-fingerprint`'s `web.verifyPage(url, text_hash, proof, root)` (the node checks it before answering). `changed` says whether the page's matching hash differs from the previous snapshot (`null` for a page new in this snapshot) and `kept` is the share of the previous version's paragraph keys still present (0 to 1), a degree of change for pages whose side lists or dates change on every capture.

Errors: `400 url_invalid`, `400 at_invalid`, `404 site_page_not_found` (another domain, an off-site page, or not in that snapshot), `404 site_snapshot_not_found`, `404 site_snapshot_private` (the snapshot covering `at` is private: its pages are not on TIP nodes, so they cannot be shown or matched; `details: { seq, tx_id }`), `404 site_snapshot_pruned` (the snapshot covering `at` is older than the 12 a node keeps indexed per site; the owner's archive proves its pages; `details: { seq, tx_id }`), `409 site_page_not_ready` (the pack is not indexed on this node yet, with `details.ingest`), `422 site_snapshot_pack_mismatch` (the snapshot's pack does not match its record).

The node fetches each committed snapshot's pack by `pack_hash` from `TIP_SITE_ARCHIVE_URLS` (`<source>/api/archive/pack/<pack_hash>`, tried in order) and indexes it only if its SHAKE-256, header, page count and Merkle root (`web.packRoot`, over every page line) match the record. Downloads stop at 64 MiB, and the library stops unpacking at 256 MiB, so a signed gzip bomb cannot exhaust a node. The pack is hashed while it downloads and unpacked, checked and given per-page proofs on a worker thread with a capped heap, never on the thread that runs consensus; each page read uses the proof stored at ingest. A snapshot holds at most 1,000,000 pages; a pack past the download or unpack cap is not indexed (`pack_too_large`), so a builder keeps its packs within them. Pages whose URL left the site (a redirect to a login provider or shop) stay in the root but are never indexed or served.

**Page labels.** Each page has its own origin label, kept in every later snapshot:
- **Labeled pack** (some line carries `origin_code`): each page has its line's label, or none. The record's `origin_code` must equal the site label the pages derive (the shared label, `MX` when they differ), and be absent while any page is not labeled; otherwise `mismatch` (`site_label_mismatch`). A line label other than `OH`, `AA`, `AG`, `MX` (null and "" included; absent means not labeled) makes the pack unreadable (`pack_unreadable`, from `tip-content-fingerprint` 2.12.0's `readPack`).
- **Legacy pack** (no line carries one): the record's `origin_code` labels every page; an absent one states nothing, so each page keeps its earlier label and a new page has none.
- **Checked against the base version**, the newest earlier public snapshot this node indexed (mismatched ones are skipped; a newer one still unindexed is waited for, up to 24 hours after this snapshot's commit). As for content (`UPDATE_ORIGIN`), a page's label changes only once and only within 24 hours (`CONTENT_GRACE.UNFLAGGED_MS`) of its first label; it is never removed (`label_locked`, `label_removed`, then `mismatch`). A page without a label may get one any time.

#### `GET /v1/site/:domain/pages?label=&q=&cursor=&limit=`

Every page of the newest public snapshot this node has indexed, off-site pages included (they are in the root), each with its own label. Builders read all of it to carry labels a record no longer states. `label` filters by `OH`, `AA`, `AG`, `MX` or `none`; `q` keeps addresses containing the text (any case, up to 200 characters); `cursor` is the last URL of the previous page; `limit` 1 to 500 (default 500).

**Response 200:** `{ domain, seq, snapshot_tx, pages: [{ url, text_hash, offsite, origin_code, origin_label, origin_at, origin_locked }], next_cursor }`. `seq` and `snapshot_tx` name the snapshot listed; `null` with no pages when this node has indexed none. A builder should wait while the site's newest snapshot is newer than `seq`.

Errors: `400 domain_invalid`, `400 label_invalid`, `400 q_invalid`, `400 limit_invalid`.

### Organization roster

`GET /v1/identity/:orgTipId/members` returns the active members and open
invites (`?include=removed` adds removed and cancelled rows), with the seat
`limit`, `plan` and `upgrade_url`. Optional paging: `?limit=1..500&offset=0..`
returns that window of each list plus
`page: { limit, offset, members_total, pending_invites_total, ... }`. Without
`limit` the whole roster comes back. A bad page is `400 invalid_page`.

## Rate Limits

One limiter covers every `/v1/*` route. `/health`, `/ready` and `/metrics`
are never limited.

| Caller | Limit per window (`TIP_RATE_LIMIT_WINDOW_MS`, default 60 s) | Bucket |
|---|---|---|
| No API key | `TIP_RATE_LIMIT_MAX` (default 200; mainnet runs 1000) | per client IP |
| Valid API key | the key's own limit from the operator, else `TIP_API_KEY_RATE_LIMIT_MAX` (default 6000) | per key |

Over the limit: `429` with `code: "RATE_LIMITED"`. Behind a proxy, set
`TIP_TRUST_PROXY` to the number of proxy hops (or the proxy addresses) so the
limit applies to each real client rather than to the proxy.

### API keys

Automated lookups may send an `X-TIP-API-Key: tipk_...` header. The node asks
the operator's billing service whether the key is valid, sending only the
key's SHA-256, and caches the answer. A valid key gets its own rate-limit
bucket. A key the service refused is answered `401` with
`code: "api_key_invalid"`. A key that cannot be checked (no billing service
configured, or the service unreachable) is ignored and the request is served
as a keyless one. Checking a TIP-ID or CTID never needs a key.

### Oversight (operators)

`GET /v1/oversight` returns one snapshot of every adjudication seat on the
network for the operator's internal dashboard: open content reviews and who
holds each, posts waiting for a reviewer or still in the grace window, reviews
waiting on the creator, open juries and expert panels with each seat's commit
and reveal state, per-person workload, pool sizes, the review desk roster, the
protocol constants the view reads, and an attention list. It always requires
`Authorization: Bearer <TIP_OVERSIGHT_TOKEN>` (403 `not_configured` when the
node has no token, 401 otherwise) and is never cached. Read only.

### Lookup counts (operators)

The node counts public lookups (TIP-ID resolution, content record resolution,
near-similar search, identity history and activity) per UTC day, by the
TIP-ID that owns the record and by API key id. Totals per type are in
`/metrics` as `tip_lookups_total{type}`. `GET /metrics/lookups` returns
today's and yesterday's counts by owner and key, and always requires
`Authorization: Bearer <TIP_METRICS_TOKEN>` (403 when no token is set).
Nothing about the person checking is recorded.

The day's counts are saved to `<TIP_DATA_DIR>/lookup-meter.json` every 5
minutes and on shutdown, so a restart keeps them. The folder must be writable
by the node's user; with the Docker image and the compose bind mount
`./data:/app/data`, run `sudo chown 1001:1001 data` once on the host. If it is
not writable the node warns once and keeps counting in memory.

---

## Error Format

All errors return JSON:

```json
{
  "error":   "description of the error",
  "code":    "machine-readable error code",
  "details": { "field": "additional context" }
}
```

---

*Copyright 2026 The AI Lab Intelligence Unobscured, Inc. | TIPCL-1.0*
