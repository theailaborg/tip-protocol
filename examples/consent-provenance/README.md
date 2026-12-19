# Consent provenance on TIP primitives

> **Nothing here is live on the TIP network.** This is an example that runs on
> one machine with synthetic people and text, against an in-memory TIP node
> started by its own tests. It shows how consent could work on TIP; it does not
> describe what TIP runs today.

TIP answers three questions today: who is this person (identity), who made this
and how (content), and which agent acted on whose authority (the agent example).
This example adds a fourth: **did the person shown or heard in this content
agree to it?**

The specification already draws this line. Section 24 rules a consent-based
voice clone of a real person differently from a deepfake of a real person
without consent. Nothing on a content record lets a checker tell the two apart.
This example is one way to make that checkable.

It uses two small signed records, both signed by a person's own TIP-ID key:

| Record | What the person is saying |
|---|---|
| `consent` | I agree to this exact content, from this publisher, made in this way |
| `objection` | This content shows me and I did not agree |

Nothing here changes the node, the DAG, the transaction format, trust scoring
or consensus. Everything on TIP goes through endpoints a node already serves.
A protocol-level version would go through an RFC.

## Start here

| If you want to... | Run or read |
|---|---|
| See it work | `npm install` at the repository root, then `node examples/consent-provenance/demo.js` |
| Run the tests | `node --test examples/consent-provenance/test/consent.test.js` (23 tests, all through the HTTP API of an unmodified node) |
| Check the signed vectors with TIP's own primitives | `node examples/consent-provenance/verify_vectors.js` (33 checks, uses only `shared/crypto.js`) |
| Read the record format and the checking rules | [`SPEC.md`](SPEC.md) |

## In plain words

1. Maya is filmed for an interview. Before the studio publishes, Maya signs a
   consent with her own TIP-ID: this exact clip, published by this studio, as a
   real recording, covering her face and voice.
2. Maya puts the consent on TIP herself, by registering its id as an ordinary
   content record. Nobody can do that step for her.
3. The studio registers the clip. The consent travels inside the signed
   `extras` of the studio's content record, so it cannot be swapped later.
4. Anyone can check: the consent is for this content, for this publisher, fits
   how the content was made, was put on TIP by Maya, is signed by the key Maya
   held at the time, and has not been withdrawn.
5. If Maya changes her mind she retracts her own record. Every check from then
   on reports "withdrawn".
6. If someone publishes an AI made Maya, the old consent does not carry over,
   and Maya can sign an objection: that is not me.

## What a checker reports

Per person named in a consent:

| Result | Meaning |
|---|---|
| `consented` | Every check passed |
| `withdrawn` | The person retracted their record |
| `expired` | The end date the person set has passed |
| `invalid` | A check failed. The reason is given in words |

For the content record as a whole:

| Summary | Meaning |
|---|---|
| `consented` | Every consent the record carries stands |
| `not_consented` | The record carries a consent that does not stand |
| `objected` | A verified person has a standing objection to this content |
| `no_statement` | The record carries no consent and nobody has objected |

`no_statement` is on purpose not called "unconsented". Most content shows
nobody, or shows people who have no TIP-ID.

## What the tests refuse

| Attempt | Result |
|---|---|
| A consent copied onto different content | invalid: consent is for different content |
| A consent given to one publisher, used by another | invalid: consent is for a different publisher |
| A consent written in someone's name and anchored by the forger | invalid: anchor was not registered by the subject |
| A forged record pointed at a real anchor of the subject | invalid: anchor is for a different record |
| A record the subject anchored but never signed | invalid: signature is not by the subject's key |
| A consent that was never put on TIP | invalid: anchor not found |
| Consent to be recorded, used on AI generated content | invalid: making does not fit the origin code |
| A consent after the subject retracted it | withdrawn |
| Someone else trying to retract the subject's consent | refused by the node |
| A consent past its `not_after` | expired |
| Two people shown, one consent does not stand | not_consented |
| A consent from a revoked identity | invalid |
| An objection in someone's name, signed by another person | invalid |
| An objection made to other content | invalid |

## What it proves and what it does not

1. A consent proves that a verified person agreed to this exact content, from
   this publisher, made in this way, and has not withdrawn. Nothing wider.
2. A missing consent proves nothing.
3. It is exactly as strong as identity verification. A consent is only
   meaningful if the TIP-ID really belongs to the person shown.
4. An objection proves that a verified person objects. It does not prove the
   content shows them. A reader sees who is objecting and judges. It is a
   statement, not a ruling.
5. Consent can be pressured or bought. The record shows agreement, not that
   the agreement was fair.
6. Withdrawing does not remove content from the web. It changes what every
   checker reports from that moment.
7. Consent is tied to a content hash. A re-encoded or cropped copy has a
   different hash and needs its own consent.

## Privacy

1. A consent is a public statement that a named person appears in a piece of
   content. People who do not want that link public should not use it. Nothing
   here puts a person on the ledger without their own signature.
2. No face or voice data is recorded. Only hashes, TIP-IDs and signatures.
3. The ledger has no delete. A withdrawn consent stays visible as withdrawn.

## What building this showed

Three things came up that a protocol-level version would want to settle. They
are written up in [`SPEC.md`](SPEC.md) section 7.

1. A signed record cannot travel inside `extras` as an object, because the
   API reformats timestamp-named fields in responses. The example carries each
   record as text.
2. Withdrawing a consent uses the ordinary retract call, which today costs the
   person the standard retraction penalty. Changing your mind about consent
   should probably not lower your trust score.
3. A content record does not show when it was retracted, so a checker can say
   "withdrawn" but not "withdrawn on this date".

## Files

| File | What it is |
|---|---|
| `consent.js` | Issue, bind and check consent and objection records |
| `tip_client.js` | A small client for the public HTTP API of a TIP node |
| `local_node.js` | Starts one unmodified, in-memory TIP node from this repository |
| `demo.js` | A narrated run |
| `test/consent.test.js` | The tests |
| `make_vectors.js`, `verify_vectors.js`, `vectors/` | Deterministic signed vectors and an independent check |

License: TIPCL-1.0 (see `LICENSE.txt` at the repository root).
