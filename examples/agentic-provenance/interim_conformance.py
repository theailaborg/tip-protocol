"""
One command to see how far this example implements the interim profile of
TIP for AI Agents 1.11 and 1.12 (Section 23.2), computed from the tests.

    python3 interim_conformance.py            # table on stdout
    python3 interim_conformance.py --json out.json

Each item lists the tests that exercise it. The script runs exactly those
tests with pytest and reports, per item, how many passed, failed or were
skipped (tests that need Node.js skip without it). The declared coverage
(yes, partly, not yet) comes from INTERIM_PROFILE.md and is printed beside
the result, so a reader can see both what is claimed and what was just run.
An item whose tests fail is reported FAIL whatever its declared coverage.

License: TIPCL-1.0 (see ../../LICENSE.txt).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent

# item: (title, declared coverage, [test node ids or file::name prefixes])
ITEMS = {
    1: ("Profile declared in mandate, site and receipt", "yes",
        ["test_interim_profile.py::test_item_1_"]),
    2: ("A personal or an organization's TIP-ID signs the root", "yes",
        ["test_interim_profile.py::test_item_2_"]),
    3: ("Root mandates are short; max_depth defaults to 0", "yes",
        ["test_interim_profile.py::test_item_3_"]),
    4: ("Fields present, absent and fixed under the profile", "yes",
        ["test_interim_profile.py::test_item_4_"]),
    5: ("Only the allowed verbs", "yes",
        ["test_interim_profile.py::test_item_5_"]),
    6: ("Status from two operators, fresh, with status_seen", "yes",
        ["test_tip_node.py::test_two_operators_are_both_read",
         "test_interim_mid_action.py::test_unchanged_authority",
         "test_interim_mid_action.py::test_a_",
         "test_tip_node.py::test_when_nodes_differ_on_a_key_change_the_refusing_answer_wins",
         "test_tip_node.py::test_a_bad_node_answer_is_never_trusted",
         "test_seal_anchor.py::test_status_must_be_read_fresh_from_the_nodes",
         "test_seal_anchor.py::test_an_approved_delete_acts_only_after_its_registration_commits",
         "test_tip_node.py::test_a_revocation_one_node_lists_",
         "test_tip_node.py::test_a_transaction_for_another_tip_id_does_not_verify",
         "test_tip_node.py::test_an_inactive_tip_id_from_one_node_",
         "test_tip_node.py::test_a_key_change_one_node_reports_alone_is_dissent",
         "test_tip_node.py::test_the_dissent_record_stays_until_the_operator_removes_the_node",
         "test_interim_records.py::test_a_retraction_",
         "test_interim_devices.py::test_the_providers_status_is_read_under_item_6"]),
    7: ("Stop notices (tip-stop/1, tip-stop-ack/1)", "yes",
        ["test_stop_notice.py::test_a_stopped_mandate_is_refused_and_others_carry_on",
         "test_stop_notice.py::test_the_ack_is_provable_in_the_receipt_log",
         "test_stop_notice.py::test_the_site_refuses_bad_notices",
         "test_stop_notice.py::test_only_the_issuer_can_stop_and_the_cutoff_holds",
         "test_stop_notice.py::test_the_client_repeats_each_minute_until_acknowledged"]),
    8: ("Interim agent record, registered on TIP, withdrawable", "yes",
        ["test_interim_records.py::test_an_agent_record_is_signed_twice_registered_and_checked",
         "test_interim_records.py::test_only_the_controllers_registration_counts",
         "test_interim_records.py::test_the_site_refuses_a_mandate_whose_agent_record_is_missing_wrong_or_withdrawn",
         "test_interim_records.py::test_a_key_shown_under_two_controllers_is_refused",
         "test_interim_records.py::test_a_record_signed_with_a_replaced_key_ends_at_the_key_change",
         "test_interim_profile.py::test_item_8_"]),
    9: ("Interim key records bound to the owner's origins; receipt_key_id; forks", "yes",
        ["test_interim_records.py::test_a_site_key_record_names_its_receipt_key_and_is_registered",
         "test_interim_records.py::test_receipt_and_launcher_keys_count_only_for_origins_bound_to_the_owner",
         "test_rfc9162.py::test_two_seals_of_one_size_with_different_roots_prove_a_fork"]),
    10: ("Seals over an RFC 9162 log, digests registered on TIP", "yes",
         ["test_rfc9162.py::", "test_seal_anchor.py::test_a_seal_anchored_on_tip_verifies_from_the_node",
          "test_seal_anchor.py::test_a_changed_seal_or_another_signer_does_not_verify",
          "test_seal_anchor.py::test_the_same_seal_is_registered_once_and_anchoring_is_daily"]),
    11: ("The verifier never returns valid", "yes",
         ["test_interim_profile.py::test_item_11_"]),
    12: ("Full-design parts stay off", "yes",
         ["test_interim_profile.py::test_item_12_"]),
    13: ("Writes need a fresh live statement", "yes",
         ["test_interim_profile.py::test_item_13_"]),
    14: ("Agent runs: admissions, run_ref, run stops, sealed run log", "yes",
         ["test_run_profile.py::"]),
    15: ("Key changes end older mandates; a key counts once seen", "yes",
         ["test_tip_node.py::test_key_rotation_on_the_node_retires_old_mandates_but_keeps_old_evidence",
          "test_tip_node.py::test_a_retired_key_cannot_back_date_a_mandate_past_the_rotation",
          "test_tip_node.py::test_a_key_counts_only_from_its_start_time"]),
    16: ("TIP Approval: second device, fresh status, anchored before effect", "yes",
         ["test_interim_profile.py::test_item_16_",
          "test_interim_mid_action.py::test_retry_",
          "test_interim_mid_action.py::test_device_withdrawn",
          "test_interim_mid_action.py::test_agent_record_withdrawn",
          "test_interim_mid_action.py::test_an_idempotency_key",
          "test_seal_anchor.py::test_an_approved_delete_acts_only_after_its_registration_commits",
          "test_seal_anchor.py::test_a_wrong_or_missing_anchor_is_refused",
          "test_seal_anchor.py::test_a_registration_outside_the_approvals_window_is_refused",
          "test_webauthn_checks.py::",
          "test_approval_limits.py::",
          "test_mcp_adapter.py::test_a_stopped_agent_is_refused_before_anyone_is_asked_to_approve",
          "test_mcp_adapter.py::test_a_request_the_site_would_refuse_never_reaches_the_approval_step"]),
    17: ("Emergency stop (not TIP Stop All)", "yes",
         ["test_stop_notice.py::test_emergency_stop_reaches_every_site_and_the_agent_signer",
          "test_seal_anchor.py::test_the_emergency_stop_notice_is_registered_on_tip",
          "test_emergency_stop.py::"]),
    18: ("Approval devices (1.12): device records, endorsements, 24-hour wait", "yes",
         ["test_interim_devices.py::",
          "test_interim_vectors.py::test_a_tampered_device_record_is_refused"]),
}
NOT_COVERED: dict[int, str] = {}


def _matches(case_id: str, selectors: list[str]) -> bool:
    return any(case_id.startswith(s) for s in selectors)


def run() -> dict:
    files = sorted({s.split("::")[0] for _, _, sel in ITEMS.values() for s in sel})
    with tempfile.TemporaryDirectory() as tmp:
        xml_path = Path(tmp) / "r.xml"
        subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={xml_path}",
                        *files], cwd=HERE, capture_output=True, text=True)
        cases = []
        for tc in ET.parse(xml_path).getroot().iter("testcase"):
            mod = tc.get("classname", "").split(".")[-1]
            name = tc.get("name", "").split("[")[0]
            state = ("failed" if tc.find("failure") is not None or tc.find("error") is not None
                     else "skipped" if tc.find("skipped") is not None else "passed")
            cases.append((f"{mod}.py::{name}", state))
    result = {}
    for item, (title, declared, sel) in ITEMS.items():
        mine = [s for cid, s in cases if _matches(cid, sel)]
        counts = {k: mine.count(k) for k in ("passed", "failed", "skipped")}
        status = ("FAIL" if counts["failed"] or not mine else
                  "NOT RUN" if counts["passed"] == 0 else "PASS")
        result[item] = {"title": title, "declared": declared, "status": status, **counts}
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--json", help="also write the result as JSON to this path")
    args = ap.parse_args()
    result = run()
    print("TIP for AI Agents 1.11 and 1.12, Section 23.2 (interim profile): status computed from the tests\n")
    print(f"{'Item':<5} {'Result':<8} {'Declared':<9} {'Tests':<14} Rule")
    for item in range(1, 19):
        if item in result:
            r = result[item]
            tests = f"{r['passed']} pass" + (f", {r['failed']} fail" if r["failed"] else "") + (
                f", {r['skipped']} skip" if r["skipped"] else "")
            print(f"{item:<5} {r['status']:<8} {r['declared']:<9} {tests:<14} {r['title']}")
        else:
            print(f"{item:<5} {'-':<8} {'-':<9} {'':<14} {NOT_COVERED[item]}")
    if args.json:
        Path(args.json).write_text(json.dumps({"standard": "TIP for AI Agents 1.11 and 1.12, Section 23.2",
                                               "items": result, "not_covered": NOT_COVERED}, indent=2))
    return 1 if any(r["status"] == "FAIL" for r in result.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
