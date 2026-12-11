"""
TIP for AI Agents 1.11, Section 23.2: the interim profile, as running code.

Section 23.2 is what The AI Lab deploys now, before any ledger change. This
module applies its rules to this example's records. A site opts in with
`SiteGateway(..., profile="interim")`; the default behavior of the example
is unchanged. INTERIM_PROFILE.md lists every item of Section 23.2 and says
what is covered here, what is partly covered, and what is not.

Every item of Section 23.2 is implemented here or in the modules it names:
live_status.py (item 13), tip_approval.py (item 16), stop_notice.py (items 7
and 17), interim_records.py (items 8 and 9), rfc9162.py and seal_anchor.py
(item 10), run_profile.py (item 14). INTERIM_PROFILE.md has the table.

This example names its actions read, create, edit, delete, grade_change and
issue_certificate. VERB_OF maps them to the TIP verbs of Section 23.2.

License: TIPCL-1.0 (see ../../LICENSE.txt).
"""

from __future__ import annotations

from typing import Iterable

import tip_agentic as ta

PROFILE = "interim"
BASIC_VERBS = ("read", "create", "update", "execute", "infer", "inspect")
APPROVAL_VERBS = ("delete", "transfer", "purchase", "send_message", "publish")
EXCLUDED_VERBS = ("sign_contract", "change_credentials", "change_security_settings", "change_recovery",
                  "control_write", "order_clinical", "register_content", "break_glass")
# Item 4: fields a Mandate under the interim profile must not carry. The
# constraints attestation_max_age, inspection and counter are absent unless
# the site says it checks them (this example checks none of them); formats
# waits for the Format registry (item 12); break_glass waits too.
ABSENT_FIELDS = ("status_ref", "status_index", "epoch_scope", "signers", "sponsor", "delegation_approval",
                 "attestation_max_age", "inspection", "counter", "formats", "break_glass")
STATUS_UNAVAILABLE = ("refuse",)
# Item 16: the approval_policy form allowed under the interim profile.
POLICY_KEYS = {"threshold", "approvers", "timeout"}
# Item 8: fields a mandate to an ephemeral key (no subject_record) may not use.
OPERATOR_ONLY = ("build_digest", "agent_log_head", "builds", "inspection", "inference", "onward", "formats",
                 "reach", "restrict_after")
# Item 12: pool fields that wait for the full design.
POOL_ABSENT = ("signers", "approval_policy", "overrun")
MAX_START_DELAY_MS = 10 * 60 * 1000
MAX_LIFETIME_MS = 24 * 60 * 60 * 1000
NO_LIVE_NEEDED = ("read", "inspect")

# This example's action names, as TIP verbs.
VERB_OF = {"read": "read", "create": "create", "edit": "update", "grade_change": "update",
           "issue_certificate": "create", "delete": "delete"}


def verb(action: str) -> str | None:
    return VERB_OF.get(action, action if action in BASIC_VERBS + APPROVAL_VERBS + EXCLUDED_VERBS else None)


def needs_approval(action: str) -> bool:
    return verb(action) in APPROVAL_VERBS


def chain_problem(chain: list[dict], action: str) -> tuple[str, str] | None:
    """(code, reason) when a Mandate chain or the requested action breaks
    Section 23.2, else None. `chain` is root first."""
    if not chain:
        return ("interim_not_allowed", "no Mandate")
    root = chain[0]["body"]
    for link in chain:
        b = link["body"]
        if b.get("profile") != PROFILE:                                    # item 1
            return ("profile_mismatch", "every Mandate must state profile 'interim'")
        if "issuer_epoch" in b and b["issuer_epoch"] != 0:                 # item 4
            return ("interim_not_allowed", "issuer_epoch must be 0")
        absent = [f for f in ABSENT_FIELDS if f in b]
        if absent:
            return ("interim_not_allowed", f"fields not allowed under the interim profile: {', '.join(absent)}")
        for a in (b.get("scope") or {}).get("actions", []):                # item 5
            v = verb(a)
            if v is None or v in EXCLUDED_VERBS:
                return ("interim_not_allowed", f"verb '{a}' is not allowed under the interim profile")
            if v in APPROVAL_VERBS and link is not chain[0]:               # item 16
                return ("interim_not_allowed", f"only a root Mandate may grant '{a}'")
    for f in ("max_status_age", "on_status_unavailable"):                  # item 4: present
        if f not in root:
            return ("interim_not_allowed", f"a root Mandate under the interim profile carries {f}")
    if not ta._amount(root["max_status_age"]) or root["max_status_age"] <= 0:
        return ("interim_not_allowed", "max_status_age must be a positive number of seconds")
    if root["on_status_unavailable"] not in STATUS_UNAVAILABLE:
        return ("interim_not_allowed", "on_status_unavailable must be refuse under the interim profile")
    for link in chain:
        b = link["body"]
        if b.get("max_status_age", root["max_status_age"]) > root["max_status_age"]:
            return ("interim_not_allowed", "a sub-Mandate cannot allow older status than its root")
        for pool in (b.get("budget"), b.get("exposure")):                  # item 12
            if isinstance(pool, dict) and (any(k in pool for k in POOL_ABSENT)
                                           or pool.get("on_exceeded") == "step_up"):
                return ("interim_not_allowed", "pool fields that wait for the full design")
        if ("triggers" in b or "max_runs" in b) and "launchers" not in b:     # item 14
            return ("interim_not_allowed", "triggers and max_runs appear only beside launchers")
        if "subject_record" not in root and any(k in b for k in OPERATOR_ONLY):   # item 8
            return ("operator_required", "a Mandate to an ephemeral key cannot use operator fields")
    granted_root = {verb(a) for a in (root.get("scope") or {}).get("actions", [])}
    grants_approval = bool(granted_root & set(APPROVAL_VERBS))
    if "approval_policy" in root or grants_approval:                       # item 16
        pol = root.get("approval_policy")
        if not grants_approval or not isinstance(pol, dict) or set(pol) != POLICY_KEYS or pol["threshold"] != 1 \
                or pol["approvers"] != [root.get("issuer")] or not ta._amount(pol["timeout"]):
            return ("interim_not_allowed", "approval_policy is threshold 1, the root issuer alone, and a timeout, "
                    "only in a root Mandate that grants an approval verb")
        if sorted(root.get("step_up") or []) != sorted(granted_root & set(APPROVAL_VERBS)):
            return ("interim_not_allowed", "step_up must list every approval verb the root grants")
        if "subject_record" not in root:
            return ("interim_not_allowed", "approval verbs need the agent named by subject_record")
    for link in chain[1:]:
        if "approval_policy" in link["body"]:
            return ("interim_not_allowed", "only a root Mandate may carry approval_policy")
    anchor = root.get("anchor_each")
    if anchor is not None and (not isinstance(anchor, list) or any(x not in APPROVAL_VERBS for x in anchor)):
        return ("interim_not_allowed", "anchor_each names only approval verbs")
    for link in chain[1:]:
        if link["body"].get("anchor_each") != anchor:
            return ("interim_not_allowed", "each sub-Mandate repeats the root's anchor_each")
    max_depth = root.get("max_depth", 0)                                   # item 3
    if not ta._amount(max_depth) or len(chain) - 1 > max_depth:
        return ("interim_not_allowed", f"chain is deeper than the root's max_depth ({max_depth})")
    issued = root.get("issued_at")
    if not (ta._amount(issued) and ta._amount(root.get("not_before")) and ta._amount(root.get("expires_at"))):
        return ("mandate_too_long", "root Mandate times are missing")
    if root["not_before"] > issued + MAX_START_DELAY_MS:
        return ("mandate_too_long", "a root Mandate must start within 10 minutes of issue")
    if root["expires_at"] > issued + MAX_LIFETIME_MS:
        return ("mandate_too_long", "a root Mandate must end within 24 hours of issue")
    granted = {verb(a) for a in (root.get("scope") or {}).get("actions", [])}
    if granted - set(NO_LIVE_NEEDED):                                      # item 13
        import live_status
        why = live_status.live_problem(root.get("live"))
        if why:
            return ("live_required", f"a root Mandate granting more than read and inspect carries live: {why}")
    if verb(action) is None or verb(action) in EXCLUDED_VERBS:
        return ("interim_not_allowed", f"verb '{action}' is not allowed under the interim profile")
    return None


def approval_problem(approval: dict | None, request: dict, root: dict, agent_keys: Iterable[str],
                     directory: ta.IdentityDirectory, now: int, used: set[str]) -> str | None:
    """Item 16: one exact request, approved by the root issuer alone, used once."""
    checked = ta.check_approval(approval, request, agent_keys, directory, now)
    if checked.status != ta.VALID:
        return checked.reason
    if approval["body"]["approver"] != root["body"]["issuer"]:
        return "only the root Mandate's issuer may approve under the interim profile"
    if ta.record_id(approval) in used:
        return "this approval was already used"
    return None


def verify(bundle: dict, directory: ta.IdentityDirectory) -> dict:
    """Item 11: the verifier never returns valid under Section 23.2.

    Returns {"result": "indeterminate" | "invalid", "evidence": "site_signed" |
    "held" | "sealed" | None, "qualifiers": [...], "reasons": [...]}.
    `held`: the receipt verifies and the site's log holds it (an inclusion
    proof against a checkpoint), `sealed`: that checkpoint is also published
    as a seal (the bundle carries `seal_published`: true), `site_signed`: only
    the receipt's own signature is known."""
    base = ta.verify_evidence(bundle, directory)
    if base.status == ta.INVALID:
        return {"result": "invalid", "evidence": None, "qualifiers": [], "reasons": list(base.reasons)}
    receipt = (bundle.get("receipt") or {}).get("body", {})
    if receipt.get("profile") != PROFILE:
        return {"result": "invalid", "evidence": None, "qualifiers": [],
                "reasons": ["receipt does not state profile 'interim'"]}
    by_id = {ta.record_id(d): d for d in bundle.get("delegations", [])}
    request = bundle.get("request", {}).get("body", {})
    chain = [by_id[i] for i in request.get("chain", []) if i in by_id]
    if receipt.get("decision") == "committed":
        problem = chain_problem(chain, request.get("action", ""))
        if problem is not None:
            return {"result": "invalid", "evidence": None, "qualifiers": [],
                    "reasons": [f"site committed an action the interim profile refuses: {problem[0]}"]}
        if needs_approval(request.get("action", "")) and "approval" not in receipt:
            return {"result": "invalid", "evidence": None, "qualifiers": [],
                    "reasons": ["site committed an approval verb without a TIP Approval"]}
    if base.status != ta.VALID:
        out = {"result": "indeterminate", "evidence": "site_signed", "qualifiers": [],
               "reasons": list(base.reasons)}
        if base.answers.get("not_checked"):
            out["not_checked"] = list(base.answers["not_checked"])   # Appendix B
        return out
    held = bool(bundle.get("checkpoint") and bundle.get("proof") is not None)
    evidence = ("sealed" if held and bundle.get("seal_published") else "held" if held else "site_signed")
    qualifiers = ["approved"] if "approval" in receipt else []
    if receipt.get("anchor_ctid"):
        qualifiers.append("anchored_each")
    if base.answers.get("device_checked"):                                 # item 18 (1.12)
        qualifiers.append("device_checked")
    if receipt.get("run_ref"):                                              # item 14
        qualifiers.append("run_bound")
        if receipt.get("trigger_seen") == "launcher_stated":
            qualifiers.append("launcher_stated")
    return {"result": "indeterminate", "evidence": evidence, "qualifiers": qualifiers, "reasons": []}
