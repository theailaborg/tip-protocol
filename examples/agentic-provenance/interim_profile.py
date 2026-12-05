"""
TIP for AI Agents 1.11, Section 23.2: the interim profile, as running code.

Section 23.2 is what The AI Lab deploys now, before any ledger change. This
module applies its rules to this example's records. A site opts in with
`SiteGateway(..., profile="interim")`; the default behaviour of the example
is unchanged. INTERIM_PROFILE.md lists every item of Section 23.2 and says
what is covered here, what is partly covered, and what is not.

Covered here:

    item 1   the profile is declared in every Mandate, by the site and in
             every receipt; a site refuses a Mandate with another profile
    item 3   root Mandates start within 10 minutes of issue and end within
             24 hours (mandate_too_long); max_depth defaults to 0
    item 4   fields the interim profile leaves out are refused
             (interim_not_allowed); issuer_epoch, when present, is 0
    item 5   six basic verbs; five verbs only under a TIP Approval; the rest
             refused (interim_not_allowed)
    item 11  the verifier never returns valid: indeterminate or invalid, with
             the evidence state site_signed, held or sealed
    item 13  a root Mandate granting any verb but read and inspect must carry
             live (live_required)
    item 16  the five approval verbs only in a root Mandate, approved by the
             root issuer alone, for that one request, used once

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
# Item 4: fields a Mandate under the interim profile must not carry.
ABSENT_FIELDS = ("status_ref", "status_index", "epoch_scope", "signers", "sponsor", "delegation_approval")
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
    if granted - set(NO_LIVE_NEEDED) and not root.get("live"):             # item 13
        return ("live_required", "a root Mandate granting more than read and inspect must carry live")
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
        return {"result": "indeterminate", "evidence": "site_signed", "qualifiers": [],
                "reasons": list(base.reasons)}
    held = bool(bundle.get("checkpoint") and bundle.get("proof") is not None)
    evidence = ("sealed" if held and bundle.get("seal_published") else "held" if held else "site_signed")
    qualifiers = ["approved"] if "approval" in receipt else []
    return {"result": "indeterminate", "evidence": evidence, "qualifiers": qualifiers, "reasons": []}
