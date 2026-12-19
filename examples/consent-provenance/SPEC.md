# Consent records: format and checking rules

Schema: `tip-consent/v1`. Status: example only, not part of the TIP protocol.

The envelope, canonical JSON, digest and signature follow
[`examples/agentic-provenance/SPEC.md`](../agentic-provenance/SPEC.md)
sections 1 and 2, with TIP's own `shared/crypto.js`.

## Where this meets the specification

The specification already treats consent as something that matters. Section 24
(Edge Case Rulings for Origin Classification) has these two rows:

| Case | Recommended origin |
|---|---|
| AI voice cloning of a real person (consent-based) | AA |
| Deepfake of a real person without consent | AG, and a prohibited use |

Today that consent is a rule for people to follow. A content record carries
nothing a checker can test, so the two rows cannot be told apart from the
record. A consent record is one way to make that difference checkable.

The `making` table in section 2 follows the same rulings: consent to a
synthetic depiction fits AA, and consent to a recording does not fit AG.

## 1. Envelope

```json
{ "body": { ... }, "sig": "<lowercase hex>" }
```

1. `canonical = canonicalJson(body)` (sorted keys, no spaces, as in `shared/crypto.js`).
2. `record_id = SHAKE-256(canonical)`, 64 lowercase hex.
3. `sig = ML-DSA-65.sign(record_id as ASCII, subject's private key)`.

The body always carries `schema: "tip-consent/v1"`, `sig_alg: "ML-DSA-65"` and
`hash_alg: "SHAKE-256"`. A record with any other label is refused. A body with
a key that is not listed below is refused, so nothing can be slipped in.

## 2. Consent

Signed by the subject: the person shown or heard.

```json
{
  "body": {
    "schema": "tip-consent/v1",
    "type": "consent",
    "sig_alg": "ML-DSA-65",
    "hash_alg": "SHAKE-256",
    "subject": "tip://id/US-a3f8c91b2d4e7021",
    "content_hash": "<64 lowercase hex>",
    "publisher": "tip://id/IN-e7ee3f3195ef6f4a",
    "covers": ["face", "voice"],
    "making": "recorded",
    "issued_at": 1798761600000,
    "not_after": 1830297600000,
    "nonce": "<32 lowercase hex>"
  },
  "sig": "<hex>"
}
```

| Field | Required | Meaning |
|---|---|---|
| `subject` | yes | TIP-ID of the person shown or heard. Must be a personal identity |
| `content_hash` | yes | The content hash the content record carries. Consent is for this exact content |
| `publisher` | yes | The TIP-ID allowed to publish it. Must equal the content record's signer |
| `covers` | yes | One or more of `face`, `voice`, `name`, `performance`, no repeats |
| `making` | yes | The kind of depiction agreed to: `recorded`, `edited` or `synthetic` |
| `issued_at` | yes | When the subject signed, in milliseconds |
| `not_after` | no | After this time the consent no longer counts. Must be later than `issued_at` |
| `nonce` | yes | 16 random bytes, so two consents never share a record id |

`making` must fit the origin code of the content record:

| Origin code | `making` values that count |
|---|---|
| OH | `recorded` |
| AA, MX | `edited`, `synthetic` |
| AG | `synthetic` |

A person who agreed to be filmed has not agreed to an AI made version of
themselves. The check is mechanical.

## 3. Objection

Signed by the person who objects.

```json
{
  "body": {
    "schema": "tip-consent/v1",
    "type": "objection",
    "sig_alg": "ML-DSA-65",
    "hash_alg": "SHAKE-256",
    "subject": "tip://id/US-a3f8c91b2d4e7021",
    "content_hash": "<64 lowercase hex>",
    "ctid": "tip://c/AG-7f2a91bc3d5e4a-a3f8",
    "covers": ["face", "voice"],
    "reason": "not_me",
    "issued_at": 1798761600000,
    "nonce": "<32 lowercase hex>"
  },
  "sig": "<hex>"
}
```

| Field | Required | Meaning |
|---|---|---|
| `subject` | yes | TIP-ID of the person objecting. Must be a personal identity |
| `content_hash` | yes | The content being objected to |
| `ctid` | no | A specific content record. When present it must match the record being checked |
| `covers` | yes | As for consent |
| `reason` | yes | `not_me` (I never did or said this), `no_consent` (it is me, I did not agree to this use) or `withdrawn` (I agreed once and no longer do) |
| `issued_at`, `nonce` | yes | As for consent |

## 4. Putting a record on TIP (the anchor)

The subject registers the record id as the text of an ordinary content record,
signed by their own TIP-ID, through `POST /v1/content/register`. This is the
pattern `seal_anchor.py` uses in the agent example. No new transaction type
and no new field.

1. Anchor text: `record_id`.
2. Anchor content hash: `SHAKE-256(tipNormalize(record_id))`, which is what the
   node computes for that text.
3. The anchor's CTID is what the publisher and the checker refer to.

The anchor gives three things:

1. Only the subject can create it, because the node checks the registration
   signature against the subject's active key.
2. A time: the record existed no later than the anchor's `registered_at`.
3. A way to withdraw: the subject retracts the anchor through the existing
   retract endpoint. The node refuses a retraction from anyone else.

The example registers anchors with origin code AG, as the agent example does
for records produced by software.

## 5. Binding consent to the content record

The publisher's content record carries the consents in its signed `extras`:

```json
"extras": {
  "consent": {
    "v": 1,
    "records": [
      { "record": "<canonical JSON text of { body, sig }>", "anchor": "tip://c/AG-..." }
    ]
  }
}
```

1. 1 to 8 records.
2. `record` is text, at most 16384 characters. One record is about 7000
   characters, almost all of it the signature. See section 7.1 for why it is
   text and not an object.
3. The publisher's signature covers `extras`, so the set of consents cannot be
   changed after registration.

Objections are not carried by the content record. The caller hands the checker
the objections it knows about. A lookup by content hash would need node
support (section 7.4).

## 6. Checking

Inputs: a CTID, the current time, and any objections for that content. The
checker reads the content record, key history and identity status from a node's
public API (`GET /v1/content/:ctid`, `GET /v1/identity/:tipId/keys`,
`GET /v1/identity/:tipId`).

For every record, consent or objection, in this order. The first failure gives
`invalid` with its reason.

| # | Check | Reason on failure |
|---|---|---|
| 1 | Body is well formed (sections 1 to 3) | malformed record |
| 2 | `anchor` is a CTID and that content record exists | anchor not found |
| 3 | The anchor's signer is `subject` | anchor was not registered by the subject |
| 4 | The anchor's content hash is the hash of this record's id | anchor is for a different record |
| 5 | `sig` verifies under the key `subject` held at the anchor's `registered_at` | signature is not by the subject's key |
| 6 | `subject` is a registered, personal, active identity | subject identity is revoked, and similar |

Then for a consent:

| # | Check | Result on failure |
|---|---|---|
| 7 | `content_hash` equals the content record's | invalid |
| 8 | `publisher` equals the content record's signer | invalid |
| 9 | `making` fits the content record's origin code | invalid |
| 10 | The anchor is not retracted | withdrawn |
| 11 | `not_after` is absent or not yet passed | expired |

All pass: `consented`.

For an objection:

| # | Check | Result on failure |
|---|---|---|
| 7 | `content_hash` equals the content record's | invalid |
| 8 | `ctid`, when present, equals the content record's | invalid |
| 9 | The anchor is not retracted | withdrawn |

All pass: `objected`, with the objector's own `reason`.

Summary for the content record:

1. `objected` if at least one objection stands.
2. Otherwise `no_statement` if the record carries no consent block.
3. Otherwise `consented` if every consent stands.
4. Otherwise `not_consented`.

Check 5 reads the key history rather than the current key, so that a consent
signed before a key rotation can still be verified. The tests here do not
cover a rotation.

## 7. What this example ran into

### 7.1 Signed objects inside `extras` do not survive a read

`node/src/middleware/timestamp-format.js` rewrites timestamp-named fields in
API responses, at any depth, into ISO strings. A signed body with `issued_at`
placed in `extras` as an object comes back with a different `issued_at`, so
its record id no longer matches. The example therefore carries each record as
its canonical JSON text. Any extension that puts signed data with `_at` or
`_ms` style keys into `extras` will meet the same thing. A protocol-level
version would want either a rule that `extras` is returned exactly as signed,
or a native record type.

### 7.2 Withdrawing costs the subject trust score

Withdrawal is an ordinary retraction of the anchor, and a retraction applies
the standard penalty to the author. That is right for retracting published
content. It is probably wrong for a person changing their mind about consent.
A native record type could withdraw without a penalty.

### 7.3 No withdrawal time

A retracted content record reports `status: "retracted"` but not when. The
checker can say "withdrawn", not "withdrawn on this date". Content published
while the consent stood, and checked later, looks the same as content
published after withdrawal.

### 7.4 No lookup of objections

An objection is found only if the caller already has it. A node route that
lists objections by content hash would make objections useful to a badge or a
platform without any change to consensus.

### 7.5 Consent after publication

`extras` is fixed at registration. A consent given after the content record
exists cannot be attached to it. The same lookup as 7.4 would cover this.

## 8. Open questions

1. Should `covers` be a fixed list or open?
2. Should an objection need a minimum verification tier from the objector?
3. People who cannot sign for themselves: children, people who have died,
   people with no TIP-ID.
4. Author co-signatures are specified (`docs/CONTENT_SIGNING.md` sections 5
   and 10: `signed: true` with `co_signatures[]`) but, as the changelog says,
   not implemented. The node refuses an author entry that claims one
   (`author_cosignature_missing`), so today a content record names other people
   as authors without their signature. Once co-signatures exist, a person shown
   could co-sign the content record the same way, which would also bind their
   consent to the origin code. It would still need a role that means "shown"
   and not "author", and a way to withdraw.
5. Whether an objection should be able to start a dispute.

## 9. Test vectors

`vectors/consent-records-v1.json` holds eight signed cases with their canonical
bodies, record ids and anchor content hashes: four that stand, a consent signed
by another person in the subject's name, a consent edited after signing, one
with an unknown field and one with another algorithm label. Keys come from
fixed seeds and signatures are deterministic, so `make_vectors.js` writes the
same file on every run. `verify_vectors.js` checks the file with
`shared/crypto.js` alone.
