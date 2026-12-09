# TIP Agent Conformance Checklist: executable example

This checklist covers the five items in the first table, the status of
thirteen further items in the second, and four controls without a checklist
number in the third. It uses the record names
supplied for this task, with a local compatibility mapping to the existing
example. It is not a claim of conformance to an independently reviewed whitepaper
schema, nor a complete 27-item implementation. All cases use synthetic data.

Run from the repository root, with the example's Python requirements and the
repository's Node dependencies installed:

```bash
.venv/bin/python -m pytest -q examples/agentic-provenance
.venv/bin/python -m pytest -q examples/agentic-provenance/test_conformance.py
.venv/bin/python -m pytest -q examples/agentic-provenance/test_education.py
```

Every checklist item below is backed by named runnable tests in
`test_conformance.py`. Parameterized variants exercise separate cases.

| Item | Contract | Runnable tests |
|---|---|---|
| 7 | Append and root update touch only O(log n) nodes; inclusion proofs preserve TIP's construction. | `test_item7_incremental_roots_and_proofs_match_reference`; `test_item7_append_hash_work_is_logarithmic`; `test_item7_prepared_append_does_not_change_live_log`; `test_item7_existing_node_verifies_incremental_proofs_and_bundle` |
| 15 | Agents share the principal's budget; the crossing action receives a signed refusal Receipt. | `test_item15_three_individually_permitted_agents_exceed_principal_total`; `test_item15_sub_mandate_cannot_raise_or_replace_budget`; `test_item15_omitted_child_budget_inherits_principal_limit`; `test_item15_separate_root_mandates_share_budget_and_cannot_reset_it`; `test_item15_invalid_or_over_limit_spend_cannot_commit`; `test_item15_missing_spend_cannot_bypass_budget`; `test_item15_evidence_outage_does_not_consume_budget`; `test_item15_concurrent_agents_cannot_race_past_total`; `test_item15_spend_cannot_understate_payment_content`; `test_item15_verifier_rejects_site_signed_overspend` |
| 16 | Neither a repeated Mandate nor a signed identity loop can restore authority. | `test_item16_repeated_mandate_link_is_refused`; `test_item16_signed_identity_loop_cannot_recover_authority` |
| 27 | An Action Request references the producer's Receipt and output hash; verification walks all declared ancestors to the same principal. | `test_item27_output_handoff_walks_back_through_agents_to_principal`; `test_item27_missing_or_tampered_ancestor_cannot_verify`; `test_item27_gateway_refuses_unverifiable_handoff`; `test_item27_input_reference_is_covered_by_action_signature`; `test_item27_verification_depth_limit_fails_closed` |
| 2 | Enrolled agents' signed code/model/prompt commitments must match the current Agent Record. | `test_item2_registered_agent_hashes_are_bound_to_action`; `test_item2_changed_runtime_hash_without_reregistration_is_refused`; `test_item2_enrolled_agent_cannot_omit_record_to_bypass_check`; `test_item2_reregistration_allows_new_code_preserves_old_evidence`; `test_item2_forged_registration_and_history_rewrite_are_refused`; `test_item2_registration_is_not_a_substitute_for_mandate_scope`; `test_item2_another_principals_record_cannot_authorize_action` |

## Status of further checklist items

This file does not reproduce the full 27-item list. The rows below record the
items this example has started on, using the checklist numbers. "Built" means
the contract is enforced by the gateway, checked by the verifier and covered
by named tests; "partly built" means some of it is; "to build" means none of
it is yet.

Nothing in this example is live on the TIP network. TIP® Stop All and human
approval in particular are simulated here only, in memory, so rows 11, 13 and
18 say "Simulated in this example". How they are meant to work on TIP is set
out in TIP® for AI Agents Version 1.11, Section 23.2, items 16 and 17.

| Item | Contract | Status | Notes and tests |
|---|---|---|---|
| 3 | Each site publishes its receipt key; receipts and Seals signed by any other key are refused. | Built | Identity roles (`principal`, `site`, `person`) and published site keys with rotation (`published_from`/`published_until`); `verify_evidence` and `assurance.verify_run` check the key at the Receipt's or Seal's time. Unroled identities keep the registered-key rule. Times are the site's clock (see README). `test_item3_published_site_key_verifies`; `test_item3_receipt_signed_by_an_unpublished_key_is_rejected`; `test_item3_identity_with_another_role_cannot_sign_receipts`; `test_item3_rotated_key_is_refused_after_rotation_and_kept_before`; `test_item3_seal_signed_by_a_rotated_out_key_is_rejected`; `test_item3_run_verifier_uses_the_published_key_too` |
| 6 | Reconcile what an agent claims with the site's Receipts. | Built | `issue_claim`/`claim_from_outcome` give the agent its own signed claim log; `reconcile(claims, receipts)` reports `missing`, `unclaimed`, `altered` (with the differing fields) and `invalid`, pairing by request id and site. It shows that two signed accounts differ, not which party is wrong. `test_item6_clean_run_matches_every_claim_to_its_receipt`; `test_item6_claim_without_a_receipt_is_missing`; `test_item6_receipt_without_a_claim_is_unclaimed`; `test_item6_claim_and_receipt_that_disagree_are_altered`; `test_item6_forged_claims_and_receipts_are_reported_invalid` |
| 11 | Revocation and Stop All reach every gateway, measured. | Simulated in this example (in-process); not live on TIP. See TIP® for AI Agents 1.11, Section 23.2, items 16 and 17. | Gateways sharing one registry refuse the very next request after publication. `benchmark.py --propagation N...` times publication to the last refusal; figures in the README are in-process, not network, timings. Each check verifies every published revocation, which grows with the registry. `test_item11_every_gateway_refuses_the_very_next_request`; `test_item11_benchmark_reports_refusal_on_the_next_request` |
| 13 | Stop All. | Simulated in this example; not live on TIP. See TIP® for AI Agents 1.11, Section 23.2, item 17. | Signed `stop_all` records in the trusted registry, effective at max(declared, first publication). A stop ends every Mandate issued at or before its effective time for good; there is no resume record, and the principal signs new Mandates afterward. Gateways refuse with a signed Receipt; the verifier rejects commits the stop covers. `test_item13_one_stop_all_refuses_every_agent_at_every_gateway`; `test_item13_other_principals_are_unaffected`; `test_item13_stop_ends_every_earlier_mandate_for_good`; `test_item13_a_resume_record_is_not_accepted`; `test_item13_new_mandates_signed_after_the_stop_work`; `test_item13_a_mandate_issued_at_the_stop_or_back_dated_before_it_stays_ended`; `test_item13_verifier_still_catches_an_ignored_stop_later`; `test_item13_back_dated_stop_cannot_invalidate_earlier_receipts`; `test_item13_verifier_catches_a_site_that_ignored_a_published_stop`; `test_item13_only_the_principals_registered_key_can_stop_it` |
| 17 | Concurrent edits stay consistent. | Built | Already enforced by the signed `base_hash` check under the gateway lock; now tested with two agents, two racing threads, and edit against delete. Single process only. `test_item17_second_edit_from_the_same_base_is_refused_and_both_receipts_verify`; `test_item17_racing_threads_commit_exactly_one_edit`; `test_item17_edit_and_delete_from_the_same_base` |
| 18 | Human approval signed separately. | Simulated in this example; not live on TIP. See TIP® for AI Agents 1.11, Section 23.2, item 16. | Mandate `approval_required` (inherit or add, never drop); `approval` record signed by a registered person, bound to the request id, with expiry; agents in the chain cannot approve; the Receipt names the approval and the verifier rechecks it. `test_item18_valid_approval_commits_and_verifies`; `test_item18_missing_approval_is_refused`; `test_item18_actions_without_a_requirement_need_no_approval`; `test_item18_approval_for_a_different_request_is_refused`; `test_item18_expired_approval_is_refused`; `test_item18_an_agent_cannot_approve_its_own_action`; `test_item18_approver_must_be_a_registered_person`; `test_item18_sub_mandate_cannot_drop_the_requirement`; `test_item18_sub_mandate_may_add_a_requirement`; `test_item18_verifier_rejects_a_commit_without_or_with_a_bad_approval`; `test_item18_malformed_requirement_fails_closed` |
| 20 | Personal data never enters the log. | Built | Receipts for resources with a data subject (or under `personal_prefixes`) carry a peppered `resource_ref`, never the path or pseudonym; refusal reasons are scrubbed. Bundles verify through the request id; a pepper holder can check the reference. `test_item20_receipts_and_log_hold_no_patient_path_or_pseudonym`; `test_item20_refusal_reasons_do_not_leak_the_path`; `test_item20_unmapped_path_under_a_personal_prefix_is_also_hidden`; `test_item20_ordinary_resources_keep_their_path`; `test_item20_reference_that_does_not_match_its_request_is_rejected`; `test_item20_receipt_for_another_patients_request_is_rejected_without_the_pepper`; `test_item20_pepper_is_a_site_secret` |
| 21 | Purpose on every permission. | Built | Optional Mandate `purpose`, fixed by the root Mandate; requests under a stated purpose must match it; gateway option `require_purpose` (default `False`) refuses requests or Mandates without one; the verifier rechecks committed purposes. Whether a site required purposes is not visible to the verifier. `test_item21_any_mandate_can_state_a_purpose_and_requests_must_match`; `test_item21_sub_mandate_cannot_change_the_purpose`; `test_item21_site_requiring_purpose_refuses_gaps`; `test_item21_purpose_is_optional_by_default`; `test_item21_mandate_purpose_must_agree_with_its_exposure_purpose`; `test_item21_verifier_rejects_a_commit_with_another_purpose` |
| 22 | Missing monitoring counts as unknown. | Built | Third status `UNKNOWN` (`INDETERMINATE` kept as an alias). Missing receipt, checkpoint, inclusion proof, request or delegation, or a directory without the revocation registry, gives `unknown`; provable faults stay `invalid`; a gateway without the registry refuses. `test_item22_unknown_is_its_own_status_and_the_old_name_still_works`; `test_item22_each_missing_piece_gives_unknown_not_valid`; `test_item22_registry_snapshot_unavailable_gives_unknown`; `test_item22_registry_outage_hides_a_revocation_but_never_makes_it_valid`; `test_item22_provably_wrong_evidence_stays_invalid`; `test_item22_gateway_without_registry_refuses_and_logs_it` |
| 23 | Early warning before a limit. | Built | Gateway option `warn_ratio` (default 0.8, exact fraction); committed actions reaching it carry a signed `warning` and add to `gateway.alerts`; refusals never warn; the verifier checks the warning against the Receipt's counters. No notification channel. `test_item23_budget_warning_at_eighty_percent_not_seventy_five`; `test_item23_exposure_warning_counts_distinct_people`; `test_item23_refusals_do_not_raise_warnings`; `test_item23_no_alert_when_evidence_is_not_acknowledged`; `test_item23_warning_ratio_is_configurable_and_bounded`; `test_item23_verifier_rejects_a_warning_that_does_not_match_the_counters` |
| 24 | Signed conformance report. | Built (local key) | `conformance_report.py` runs the checklist tests and writes an in-toto Statement v1 with the test-result predicate, subject digests (`sha256`, `shake256`) of every Python file, in a DSSE-style envelope signed with ML-DSA-65; `verify_report` checks the signature against a trusted key and the digests against the current files. Not Sigstore: no certificate, transparency log or trusted time. `test_item24_report_is_an_in_toto_statement_in_a_signed_envelope`; `test_item24_edited_payload_or_another_key_fails`; `test_item24_code_changed_after_signing_fails_the_subject_check`; `test_item24_subject_names_cannot_leave_the_directory`; `test_item24_runner_records_passed_failed_and_deselected_test_names` |
| 25 | Output fingerprints: which action made this content. | Built | Committed create/edit Receipts carry `output_hash`, and the request's `digital_source_type` (IPTC URL, as in C2PA `c2pa.actions.v2`) and TIP Origin Code (`trainedAlgorithmicMedia` to `AG`, `compositeWithTrainedAlgorithmicMedia` to `MX`, `AA` stated directly); inconsistent declarations are refused; `which_action_made(hash, gateway)` returns the first committed producer. Declarations are the agent's word. `test_item25_receipt_records_output_hash_source_type_and_origin_code`; `test_item25_inconsistent_or_unknown_origin_declarations_are_refused`; `test_item25_which_action_made_finds_the_producing_receipt` |
| 26 | Input fingerprints. | Built | Requests carry `ingredients` (`{alg, hash, relationship}`, C2PA relationships) on writes only; the Receipt records them and the verifier requires them to equal the signed request, along with the output hash, source type and Origin Code. They do not prove what a model actually used. `test_item26_request_ingredients_are_recorded_in_the_receipt`; `test_item26_malformed_ingredients_are_refused`; `test_item26_provenance_fields_only_on_writes`; `test_item26_verifier_rejects_a_receipt_that_misstates_inputs_or_output` |

## Further controls without a checklist number

| Control | Status | Notes and tests |
|---|---|---|
| Shared counter across sites, with outage behavior | Built (in memory; durable in `durable_ledger.py`) | `shared_ledger.SharedLimitLedger` keeps `reserved + consumed + leased <= total` (EMILIA draft -06 invariant, plus our leases) with reserve, commit, release and signed checkpoints; gateways with `shared_ledger=LedgerLink(...)` count budgets and distinct data subjects there. Escrow leases let a cut-off site spend only its lease until expiry; unused units return on settlement; unsettled expired leases stay held. No lease: personal data fails closed, money fails closed unless `budget_outage="open"`. Not replicated; `durable_ledger.py` keeps it in SQLite across processes and crashes on one host (`test_durable_ledger.py`). `test_shared_limit_two_sites_cannot_together_exceed_the_total`; `test_shared_limit_offline_site_spends_only_its_lease`; `test_shared_limit_leases_expire_and_return_unused_units`; `test_shared_limit_personal_data_fails_closed_without_the_ledger`; `test_shared_limit_money_budget_outage_mode_is_configurable`; `test_shared_limit_refused_or_released_reservations_consume_nothing`; `test_shared_limit_root_mandate_cannot_reset_the_ledger_total`; `test_shared_limit_one_subject_held_at_two_sites_at_once_counts_once`; `test_shared_limit_hold_is_given_back_when_a_later_check_refuses` |
| Retention by jurisdiction | Built (examples) | `RETENTION_PROFILES` are configurable examples (EU AI Act logs 6 months; HIPAA documentation 6 years; DPDP Rules 2025 1 year from 13 May 2027; FERPA disclosures kept with the record), to be checked against official text; not legal advice. Writes may carry `retention: {profile, retain_until}`; early deletes get a signed refusal; later deletes (with key destruction) leave the log verifiable; `purge_receipts` refuses inside a log minimum and keeps the Merkle log intact. No maximum-retention enforcement or legal hold. `test_retention_profiles_are_labeled_examples_with_their_basis`; `test_retention_content_is_kept_until_retain_until_then_erasure_leaves_the_log_verifiable`; `test_retention_bad_or_too_short_retention_is_refused`; `test_retention_cannot_be_shortened_by_a_later_edit`; `test_retention_dpdp_floor_applies_only_from_commencement`; `test_retention_logs_cannot_be_purged_before_their_minimum`; `test_retention_disclosure_log_is_kept_while_the_record_exists`; `test_retention_unknown_log_profile_is_refused`; `test_retention_verifier_rejects_a_receipt_that_changes_the_retention`; `test_retention_log_floor_does_not_reach_back_before_commencement` |
| Post-quantum encryption of stored content | Built (ML-KEM-768 only) | `pq_seal`/`pq_open`: ML-KEM-768 encapsulation, HKDF-SHA256, AES-256-GCM, header bound into the key and authenticated. Gateway option `seal_for` seals committed writes for a recipient; Receipts record the ciphertext hash and algorithms, never the plaintext; `check_sealed` lets the recipient tie the envelope to the Receipt. No X25519 hybrid, key management or rotation. `test_pq_seal_round_trip_and_header`; `test_pq_wrong_recipient_key_fails`; `test_pq_tampered_envelope_fails`; `test_pq_gateway_receipt_names_the_ciphertext_never_the_plaintext` |
| Education scenarios E1 to E6 | Simulated (synthetic); the Stop All and approval steps use the simulation above, not live on TIP | Actions `grade_change` (edit-like) and `issue_certificate` (create-like) added; site-signed `deadline` records (effective at max(stated, publication)) make later actions need a person's approval, rechecked by the verifier; gateway option `max_backdate_ms` refuses a `claimed_at` too far from log time unless `reissue_of` names a committed original from that time, and the verifier checks the original when supplied. Scenarios reuse exposure limits, Mandate windows, revocation, warnings, Stop All and leases. `test_education.py`: `test_e1_three_agents_in_scope_cannot_together_read_more_students_than_approved`; `test_e1_reusing_records_for_another_purpose_is_refused`; `test_e2_support_access_is_limited_to_the_ticket_district_and_tables`; `test_e2_access_after_the_window_or_after_revocation_is_refused`; `test_e3_before_the_deadline_a_grade_change_needs_no_second_person`; `test_e3_after_the_deadline_it_needs_an_approval_by_a_person_who_is_not_the_agent`; `test_e3_a_back_dated_request_is_judged_by_the_gateway_clock`; `test_e3_verifier_catches_a_site_that_committed_without_the_second_person`; `test_e3_a_back_dated_deadline_cannot_invalidate_earlier_changes`; `test_e4_certificate_dated_at_its_log_time_is_issued`; `test_e4_back_dated_certificate_is_refused`; `test_e4_legitimate_reissue_that_references_the_original_passes`; `test_e4_verifier_rejects_a_site_signed_back_dated_certificate`; `test_e5_early_warning_then_stop_all_stops_every_proctoring_agent`; `test_e6_offline_campus_cannot_exceed_its_lease` |

## Record vocabulary

| Reviewer term | Local representation | Scope |
|---|---|---|
| Agent Record | `type: agent_record`, `issue_agent_record`, `IdentityDirectory.register_agent` | New signed registration with code, model/version-manifest and prompt-template digests; local trusted history. |
| Mandate | Existing `type: delegation`, `issue_delegation` | Existing API and wire type retained; optional signed `budget` added. |
| Action Request | Existing `type: action`, `make_request` | Optional signed `spend`, `inputs`, `agent_record`, `runtime_hashes`, `ingredients`, `digital_source_type`, `origin_code`. |
| Receipt | Existing `type: receipt` | Decisions, including refusals; budget decisions include signed counter values. |
| Seal | Existing `type: checkpoint` | This example's site-signed Merkle root and size; no claim that it implements any separate whitepaper Seal format. |
| Approval | `type: approval`, `issue_approval`, `check_approval`; Mandate `approval_required` | Person-signed, bound to one Action Request id, with expiry; item 18. |
| Claim | `type: claim`, `issue_claim`, `claim_from_outcome`, `reconcile` | Agent-signed statement of a request and the outcome it says it got; item 6. |
| Lease, ledger checkpoint | `type: lease`, `type: ledger_checkpoint` (`shared_ledger.py`) | Ledger-signed escrow lease of N units for one site until expiry, and the ledger's signed counters. |
| Deadline | `type: deadline`, `issue_deadline`, `IdentityDirectory.publish_deadline` | Site-signed; after it, actions in its scope need a person's approval; education E3. |
| Stop All | `type: stop_all`, `issue_stop_all`, `IdentityDirectory.publish_stop` | Principal-signed records in the local trusted registry; item 13. |

## Implementation boundaries

The Merkle log uses immutable cached subtrees. Appending shares the unchanged
left subtrees and rebuilds at most the right-hand path. Preparing a new root
leaves the live log unchanged until the evidence callback acknowledges it.
Root lookup is O(1), proof extraction O(log n), total live tree storage O(n).
Bulk restoration is O(n). Plain-list `merkle_root`/`merkle_proof` retain their
reference rebuild behavior; using a cached log selects the indexed path.

A root Mandate budget is `{id, unit, total, per_action}`. Integer values use the
JS safe range; amounts are positive integers. Omitted child budgets inherit;
explicit children may only narrow limits, preserving budget ID and unit.
Counters are keyed by `(principal, budget id)`, not by agent or individual
Mandate. Conflicting root definitions under an established ID are refused.
Use a new explicitly authorized budget ID for a distinct budget; this example
does not infer a single lifetime total across all IDs issued by a principal.
The gateway serializes submissions so threads cannot race the check/consume
step. `durable_ledger.py` keeps the shared ledger in SQLite on one host; there is no distributed budget ledger.

Budgeted effects are deliberately bounded to creating synthetic payment
records whose exact canonical content is `{amount, unit}` and matches the
signed `spend`. Understating a spend while storing a larger payment is refused.
This does not implement a real payment provider. The independent verifier
checks the signed arithmetic and limits; completeness of all spending history
still requires a trusted final log and persistent accounting.

An `inputs` entry is `{receipt, content_hash}`. The flat `upstream_evidence` map
is keyed by Receipt body hash. Verification checks each ancestor's signatures,
Mandates, registered site key, Seal inclusion, committed output, matching hash
and common principal. Missing evidence is indeterminate and the gateway refuses
to act. Traversal is bounded to depth 16 and 128 Receipt visits. Signatures
prove declared dependencies, not that a model actually used the supplied input.

An Agent Record is signed by the principal and accepted into the local trusted
directory. Once enrolled, that key cannot bypass the check by omitting metadata.
Re-registration moves forward in time, with prior versions retained for
historical verification. Unenrolled agents retain the previous example behavior
for compatibility. Runtime hashes are declarations, not remote measurements;
a compromised agent can lie about its current code. There is no hardware or
process attestation, external enrolment service, or deployed TIP anchoring.

The existing in-memory storage, callback acknowledgement, crash recovery,
revocation completeness and key-deletion limitations still apply. In particular,
a remote acknowledgement and a content-store mutation are not an atomic
transaction. These tests establish no HIPAA or GDPR compliance conclusion.
