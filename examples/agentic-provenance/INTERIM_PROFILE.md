# TIP for AI Agents 1.11 and 1.12, Section 23.2: what this example implements

> **Nothing here is live on the TIP network.** This is an example that runs on
> one machine with synthetic data and in-memory TIP nodes started by its own
> tests. Stop notices, approvals, live status, agent records and seals are
> simulated here to show how Section 23.2 could work; none of it describes
> what TIP runs today.

Section 23.2 of *TIP for AI Agents* (Version 1.11, 4 December 2026,
DOI 10.5281/zenodo.24812199) is the interim profile: what The AI Lab deploys
now, before any ledger change. Version 1.12 (6 December 2026,
DOI 10.5281/zenodo.24886582) changes item 6 (a refusal one node reports
alone), item 16 and Section 9.1 (the device, and asking for an approval
only after every other check), and adds item 18 (approval devices). This
page goes through all 18 items. A site
opts in with `SiteGateway(..., profile="interim")`; the default behavior of
the example is unchanged.

Every item below has tests, and each check was switched off once on purpose
to see its tests fail (49 control runs). Every record the profile adds is
also checked in Node with TIP's own `shared/crypto.js`
(`verify_interim_vectors.js`). Run

    python3 interim_conformance.py

to see the status computed from the tests rather than read from this page.

"Yes" means every rule of the item that applies to this example's endpoints
is implemented and tested. The last column says what is outside this
example: endpoints it does not have, and transport details it models as
function calls. Nothing here needs a ledger change; everything on TIP goes
through the node's public API as ordinary content records, or through
endpoints the node already serves.

| Item | Rule (paraphrased) | Here | Where | Outside this example |
|---|---|---|---|---|
| 1 | Profile declared in the Mandate, the site's endpoint definitions and every receipt | Yes | `interim_profile.py`, `endpoint_definition()` | |
| 2 | A root Mandate is signed under a personal or an organization's TIP-ID | Yes | `check_authority` | |
| 3 | Root Mandates start within 10 minutes and end within 24 hours (`mandate_too_long`); `max_depth` defaults to 0 | Yes | `interim_profile.py` | |
| 4 | Present: `profile`, `issuer_epoch` 0, `max_status_age`, `on_status_unavailable`; absent: status fields, signers, sponsor, `delegation_approval`, unchecked constraints, `formats` (`interim_not_allowed`) | Yes | `interim_profile.py`; the site's status view is held to `max_status_age` | `on_status_unavailable` accepts `refuse` only |
| 5 | Six basic verbs; five only under item 16; the rest refused | Yes | `VERB_OF`, `chain_problem` | `execute` and the money and messaging verbs have no endpoint here (`make_scope` refuses them) |
| 6 | Status and key history from nodes, two operators where two exist, no older than `max_status_age`; `status_seen` with `read_at`, `ledger_tx`, `operators`. From 1.12: a revocation, inactive TIP-ID, key change, retracted record or inactive provider that one operator alone reports is applied where its signed transaction verifies; otherwise it still stops the chain (`status_unavailable`, never degraded) and the node is named in `status_seen.dissent` until the operator removes it; two operators agreeing give `revoked`, `issuer_inactive` or `record_withdrawn`. A status read made for a request can be the moment the site learns of a revocation, a key change, a suspension or a disputed status, so authority is decided again after the read and the request cannot go ahead on the state from before it | Yes | `tip_node.py` (`_settle_reports`, `content_withdrawn`, `digest_retracted`, `vp_record`), `_submit`, `test_interim_mid_action.py` | The node gives a signed transaction for a revocation only; a lone report of anything else cannot be verified here, so it is always dissent |
| 7 | Stop notices `tip-stop/1` to each `stop_uri`, repeated each minute until a signed `tip-stop-ack/1`; cannot be lifted | Yes | `stop_notice.py` | Controller and `engagement` stops (no engagements here; refused as `target_unsupported`) |
| 8 | Interim agent record `tip-interim-agent/1`: two signatures, 30 days, registered by the controller, effective from the ledger time, `subject_record`, withdrawal, no fallback to an ephemeral key, two controllers refused, records signed with a replaced key end (`record_withdrawn`), operator fields need a record (`operator_required`) | Yes | `interim_records.py`, `_interim_checks`, `interim_profile.py` | The session preflight and `Signature-Agent` header are modeled as the records passed to `subject_record_check`; the Mandate binds the full key (`subject_key`), which the record's thumbprint is checked against |
| 9 | Interim key record `tip-interim-key/1` (receipt, agent_log, counter, launcher, event_source), two signatures, registered, accepted only for origins the ledger binds to the owner; `receipt_key_id` in receipts, seals and acknowledgments; a fork shown from two registered seals | Yes | `interim_records.py`, `rfc9162.fork_proven()` | |
| 10 | Receipts site-signed; RFC 9162 log; `tip-seal/1`; seal digests registered on TIP at least daily | Yes | `rfc9162.py`, `seal_anchor.py` | |
| 11 | The verifier never returns `valid`: `indeterminate` or `invalid`, with `site_signed`, `held` or `sealed`, qualifiers `approved`, `anchored_each`, `run_bound`, `launcher_stated` | Yes | `interim_profile.verify()` | |
| 12 | What waits for the full design stays off: TIP Stop All cannot be lifted (there is no resume record; Mandates signed after the stop are new authority), pools without signers, approval policy, overrun or step-up on exceeding, no `break_glass`, no `formats` | Yes | `interim_profile.py`, `stop_in_effect()` | Cross-site pools need a counter service with a `counter` key record (supported by `interim_records.py`; the shared ledger is outside the profile's tests) |
| 13 | `live` in every root Mandate granting more than read and inspect (`live_required`); a fresh `tip-live/1` statement from the issuer's responder: state, signature with the FIPS 204 context, mandate, audience, age, version, equivocation (`live_stopped`), narrow (`outside_scope`, `live_widens`, `cannot_evaluate`) | Yes | `live_status.py` | Narrow evaluates `actions` and `resources`; other allowed keys answer `cannot_evaluate`, as the standard allows |
| 14 | Runs: launchers, triggers, `max_runs`, run requests, admissions, `run_ref`, generations, `run_stopped`, `run_expired`, run stops with `pending_admission`, children through ancestors, run log sealed by the launcher | Yes | `run_profile.py` | Schedules and event sources are checked at the trigger only; credential brokers, idempotency keys and per-run allocation are not modeled |
| 15 | A key change ends Mandates signed with earlier keys; a key counts once seen; revocations count from ledger time | Yes | `tip_node.py`, `key_valid_at` | |
| 16 | Five verbs only under a TIP Approval: root Mandate with `approval_policy` (threshold 1, root issuer, timeout) and `step_up`, agent under `subject_record`, only on what the site holds for the root issuer, a site-signed challenge, a user-verified WebAuthn assertion (relying party, origin, sign count) from a device an interim device record names (item 18), fresh status (30 s), fresh live statement (30 s), the approval registered on TIP before effect (its one signature), challenge used once; receipts carry `anchor_ctid`, `anchor_ledger_time`, `approval_device`. From 1.12 (Section 9.1): the challenge is issued only after every other check passes, and challenges per issuer are rate limited. The approval is tied to its challenge, and the challenge locks the action (site, action, resource, body hash, Mandate chain, purpose and the text shown), not the signed request: after a refusal before the final step (registration not yet committed, live responder or status unavailable) nothing is used up, and a retry with a fresh nonce and signature can use the same unexpired, unused approval; the challenge is consumed only when the action commits. A request may carry an `idempotency_key`: a retry of an action that already went through gets the same Receipt back, never a second action, and the key cannot be reused for another action. Device and agent records are read again on every retry | Yes | `tip_approval.py` (`action_binding`), `_interim_approval`, `test_interim_mid_action.py` | Only `delete` has an endpoint here; WebAuthn is ES256 with a software authenticator in tests |
| 17 | Emergency stop: a fresh biometric, one `tip-stop/1` with target `all` to every known site and the issuer's responder, which then signs only `stopped`; registered on TIP; optional key change; never called Stop All | Yes | `stop_notice.py`, `live_status.Responder`, `test_emergency_stop.py` | |
| 18 (1.12) | Approval devices: a `tip-interim-device/1` record (COSE key, `rp_id`, class, at most one year) registered by the owner's TIP-ID within 10 minutes of `not_before`; a first device endorsed by an active Verification Provider (FIPS 204 context `TIP/1/tip-interim-device/1`, registered within 10 minutes of `verified_at`, provider read under item 6), every later one by a WebAuthn assertion over its digest from a device usable at its registration; a 24-hour wait before approving or endorsing; backup-eligible credentials refused; every assertion checked for `rp_id`, `webauthn.get`, origin, UV and BE; a retracted record never counts again; at most ten records in a chain; the approval carries `device_chain`; failures refused with `device_not_usable`; the verifier adds `device_checked` | Yes | `interim_devices.py`, `tip_approval.py`, `test_interim_devices.py` | The owner's encrypted device index, its 12-hourly reads of `GET /v1/content?author=`, the notices to every device and the ten-device limit are the client's and are not modeled; the verifier reads the ledger now rather than as of `status_seen.read_at` |

## Open questions this example already has evidence for

| Open question (Section 26) | Evidence in this example |
|---|---|
| 42. Should sites use signed leases from a counter service during an outage, so they do not pass limits together? | Escrow leases signed by the shared ledger (`shared_ledger.py`), kept crash-safe in `durable_ledger.py`, with tests that limits hold across sites during an outage and across a restart |
| 30. Should a pool or log digest be registered as a content record? | Yes, and it works today: `seal_anchor.py` registers seal digests (and approval and stop notice digests) as ordinary content records on a running node and verifies them back. `AG` is this example's own origin code for these records; which code they should carry on TIP is still open |
| 29. Should counts of people get a sliding window form? | Not yet; counts are per purpose without a window |
