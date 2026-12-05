# TIP for AI Agents 1.11, Section 23.2: what this example implements

Section 23.2 of *TIP for AI Agents* (Version 1.11, 4 December 2026,
DOI 10.5281/zenodo.24812199) is the interim profile: what The AI Lab deploys
now, before any ledger change. This table goes through it item by item and
says what this example implements, what it implements in part, and what it
does not. A site opts in with `SiteGateway(..., profile="interim")`; the
rules live in [`interim_profile.py`](interim_profile.py) and the tests in
[`test_interim_profile.py`](test_interim_profile.py). The default behaviour
of the example is unchanged.

| Item | Rule (paraphrased) | Here | How, and what is missing |
|---|---|---|---|
| 1 | The profile is declared in the Mandate, the site's endpoint definitions and every receipt; a site refuses another profile | Yes | `profile_fields={"profile": "interim", ...}`; `endpoint_definition()`; receipts carry `profile`; others refused with `profile_mismatch` |
| 2 | A root Mandate may be signed by a personal or an organisation's TIP-ID | Yes | Any registered TIP-ID can issue |
| 3 | A root Mandate starts within 10 minutes of issue and ends within 24 hours (`mandate_too_long`); `max_depth` defaults to 0 | Yes | Both limits and the depth rule are checked at the site and by the verifier |
| 4 | Fields present and absent under the profile (`interim_not_allowed`) | Partly | Absent fields and `issuer_epoch` = 0 are enforced. `max_status_age` and `on_status_unavailable` are carried but not yet applied per Mandate |
| 5 | Six basic verbs; five only under item 16; others excluded | Yes, for this example's actions | `VERB_OF` maps read, create, edit, delete, grade_change and issue_certificate to TIP verbs. `execute` on reversible endpoints only is not modelled |
| 6 | Checks 6 to 8: status from node reads no older than `max_status_age`, from two operators where possible; a faulty node can cause refusal, never acceptance | Partly | Two-operator reads with the stricter answer winning are in PR #407 (`tip_node.py`). For item 16 actions the site now reads status itself at the moment of action and writes `status_seen` (`read_at`, `operators`) into the receipt. `ledger_tx` in `status_seen`, and `max_status_age` for ordinary reads, are not yet done |
| 7 | Stop notices (`tip-stop/1`) to each site's `stop_uri`, repeated each minute until a signed `tip-stop-ack/1`; cannot be lifted | Covered | [`stop_notice.py`](stop_notice.py): salted audiences, targets `mandate_id`, `agent_key` and `all`, the skew and 24-hour window, nonce replay, the cutoff, `stopped` inside check 12, a signed `tip-stop-ack/1` appended to an RFC 9162 receipt log, a client that repeats each minute and accepts an ack only with the matching digest and the origin's receipt key, and the agent signer's refusal. Not done: a controller's own-key stop and `engagement` targets (refused as `target_unsupported`). Separate from this example's Stop All, which can be resumed |
| 8 | Interim agent record (`tip-interim-agent/1`), registered as a content record, up to 30 days | Partly | [`interim_records.py`](interim_records.py): the record's fields, the controller's and the agent key's signatures over one body, the 30-day limit, registration of its digest by the controller on a running node, effect from the later of `not_before` and the ledger time, withdrawal through the node's public retract endpoint (`record_withdrawn`), and the site's check of `subject_record` = {`ctid`, `digest`} for exactly the acting key. Not yet: `subject` as the full thumbprint (this example keeps its short agent id), the ephemeral-key rules (`operator_required`), the session preflight and `Signature-Agent` header, and refusing a key shown two records with different controllers |
| 9 | Interim key record (`tip-interim-key/1`); receipts name `receipt_key_id` | Partly | `key_record()` with the owner's and the key's signatures, registered and checked the same way; interim receipts, seals and stop acknowledgments carry `receipt_key_id` (the key thumbprint); `rfc9162.fork_proven()` shows a fork from two registered seals of one size with different roots, or that no consistency proof joins. Not yet: the ledger check that an origin is bound to the owner's TIP-ID, and launcher and event_source uses |
| 10 | Receipts site-signed; seals published; seal digests registered daily as content records | Yes | Signed receipts; `tip-seal/1` seals over an RFC 9162 log with consistency proofs between seals, as Section 12.2 requires ([`rfc9162.py`](rfc9162.py)); each seal's digest registered as an ordinary content record through the node's public `POST /v1/content/register` and verified back from `GET /v1/content/:ctid` ([`seal_anchor.py`](seal_anchor.py), tested on a running node). `anchor_due()` gives the daily cadence. No ledger change |
| 11 | The verifier never returns `valid`: `indeterminate` or `invalid`, with `site_signed`, `held` or `sealed`, qualifiers `approved`, `anchored_each` | Yes | `interim_profile.verify()`; a receipt outside the profile, or a commit the profile forbids, is `invalid` |
| 12 | What waits for the full design (Stop All, roles, break-glass, multi-site `counter`, ...) | Noted | This example also implements some full-design parts (Stop All, limits across sites); they stay outside the interim profile |
| 13 | A root Mandate granting a verb other than `read` or `inspect` carries `live` (`live_required`) | Partly | The presence of `live` is enforced. Fresh live statements are not yet checked |
| 14 | Runs: run profile, run stops, daily sealed run logs | Not here | This example has no runs |
| 15 | A key change ends Mandates signed with earlier keys; a key counts once seen; revocations count from ledger time | Yes | PR #407 (`tip_node.py`, `key_valid_at`), from review on 30 November |
| 16 | Five verbs only under a TIP Approval: root Mandate only, root issuer alone, separate device, fresh status within 30 s, registered and anchored before effect, used once | Partly | Root-only grant, root issuer as sole approver, approval of the one exact request, and single use. At the moment of action the site reads status from the nodes itself (no older than 30 seconds or the smallest `max_status_age`, `status_unavailable` otherwise, never degraded) and acts only once the approval's registration on TIP is committed, made by the approver, carries the approval's digest and falls in its window (`anchor_unavailable` otherwise); receipts carry `status_seen`, `anchor_ctid` and `anchor_ledger_time`. Not yet: the separate device and WebAuthn assertion, the site-signed challenge, and making the registration's signature the approval's one signature (here the approval and its registration are signed separately) |
| 17 | Emergency stop: one signed stop notice for all agents, sent everywhere and repeated until acknowledged, optionally a key change; cannot be lifted | Partly | `emergency_stop()` signs one `tip-stop/1` with target `all` for every known origin and is never called Stop All; tests show it stops the principal's mandates on every site and nobody else's. The notice's digest is registered on TIP and read back (`test_seal_anchor.py`). Not done: the fresh biometric, the live status responder, the optional key change |

## What comes next here

The device side of item 16 (separate device, WebAuthn assertion, site-signed
challenge), the ephemeral-key rules of item 8, and `ledger_tx` in
`status_seen`.

Run `python3 interim_conformance.py` to see this table's status computed from
the tests rather than written by hand.

## Open questions this example already has evidence for

| Open question (Section 26) | Evidence in this example |
|---|---|
| 42. Should sites use signed leases from a counter service during an outage, so they do not pass limits together? | Escrow leases signed by the shared ledger (`shared_ledger.py`), kept crash-safe in `durable_ledger.py`, with tests that limits hold across sites during an outage and across a restart |
| 30. Should a pool or log digest be registered as a content record? | Yes, and it works today: `seal_anchor.py` registers seal digests (and approval and stop notice digests) as ordinary content records on a running node and verifies them back. The open point is the origin code such records should carry (this example uses `AG`) |
| 29. Should counts of people get a sliding window form? | Not yet; counts are per purpose without a window |
