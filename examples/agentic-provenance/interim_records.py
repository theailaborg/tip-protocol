"""
Interim agent records and interim key records of TIP for AI Agents 1.11
(Section 23.2, items 8 and 9), registered on TIP as ordinary content records.

Item 8. Until agents are registered on the ledger, a controller publishes a
tip-interim-agent/1 record for each agent key: the controller's TIP-ID, the
agent's public key and full thumbprint, custody and isolation classes, the
thumbprint of its log key, a display name, a stop_uri, not_before and
expires (at most 30 days later). The controller and the agent key both sign
the same body. The controller registers the record's SHAKE-256 digest as a
TIP content record, which gives it a CTID and a ledger time; it counts only
if the controller registered it, from the later of not_before and that
ledger time. A mandate names the key by its thumbprint in `subject` and
carries subject_record = {ctid, digest}. The controller withdraws a record by
retracting the content record; there is no rotation.

Item 9. A site publishes its receipt key in a tip-interim-key/1 record
(owner, use, public key, key_thumbprint, log_id, max_merge_delay,
key_custody, origins, not_before, expires), signed by the owner and by the
key, registered the same way. Receipts, seals and acknowledgments name the
key by receipt_key_id, its thumbprint.

Not here: the ledger check that an origin is bound to the owner's TIP-ID,
launcher and event_source uses, and the session preflight / Signature-Agent
header (the record and CTID are passed to the site directly).

License: TIPCL-1.0 (see ../../LICENSE.txt).
"""

from __future__ import annotations

import secrets
from typing import Callable

import seal_anchor as sa
import tip_agentic as ta

MAX_LIFETIME_MS = 30 * 24 * 3_600_000
KEY_USES = ("receipt", "agent_log", "counter", "launcher", "event_source")
ORIGIN_USES = ("receipt", "counter", "launcher")


def thumbprint(public_key_hex: str) -> str:
    """Full key thumbprint: SHAKE-256 of the public key bytes."""
    return ta.shake256(bytes.fromhex(public_key_hex))


def digest(record: dict) -> str:
    """SHAKE-256 of the record's canonical body: what is registered on TIP."""
    return ta.shake256(ta.canonical_json(record["body"]))


def _two_signatures(body: dict, first: ta.Signer, second: ta.Signer, names: tuple[str, str]) -> dict:
    a, b = first.sign_body(body), second.sign_body(body)
    assert a["body"] == b["body"]
    return {"body": a["body"], names[0]: a["sig"], names[1]: b["sig"]}


def _lifetime(not_before: int, expires: int) -> None:
    if not 0 < expires - not_before <= MAX_LIFETIME_MS:
        raise ValueError("expires must be after not_before and at most 30 days later")


def agent_record(controller: ta.Signer, controller_id: str, agent: ta.Signer, *, display_name: str,
                 stop_uri: str, log_key_hex: str, not_before: int, expires: int,
                 custody: str = "software", isolation: str = "process") -> dict:
    _lifetime(not_before, expires)
    body = {"typ": "tip-interim-agent/1", "controller": controller_id, "agent_key": agent.public_key_hex,
            "key_thumbprint": thumbprint(agent.public_key_hex), "custody": custody, "isolation": isolation,
            "log_key_thumbprint": thumbprint(log_key_hex), "display_name": display_name, "stop_uri": stop_uri,
            "not_before": not_before, "expires": expires, "nonce": secrets.token_hex(16)}
    return _two_signatures(body, controller, agent, ("controller_signature", "agent_key_signature"))


def key_record(owner: ta.Signer, owner_id: str, key: ta.Signer, *, use: str, origins: list[str] = (),
               log_id: str, not_before: int, expires: int, max_merge_delay: int = 60, key_custody: str = "software",
               sources: list[str] = ()) -> dict:
    """origins: for receipt, counter and launcher keys, the origins the key
    serves (each must be bound on the ledger to the owner's TIP-ID).
    sources: for event_source keys, the sources it may sign run requests for."""
    if use not in KEY_USES:
        raise ValueError(f"use is one of {KEY_USES}")
    if use in ORIGIN_USES and not origins:
        raise ValueError(f"a {use} key names the origins it serves")
    if use == "event_source" and not sources:
        raise ValueError("an event_source key names its sources")
    _lifetime(not_before, expires)
    body = {"typ": "tip-interim-key/1", "owner": owner_id, "use": use, "public_key": key.public_key_hex,
            "key_thumbprint": thumbprint(key.public_key_hex), "log_id": log_id,
            "max_merge_delay": max_merge_delay, "key_custody": key_custody, "origins": list(origins),
            "not_before": not_before, "expires": expires, "nonce": secrets.token_hex(16)}
    if use == "event_source":
        body["sources"] = list(sources)
    return _two_signatures(body, owner, key, ("owner_signature", "key_signature"))


def _record_problem(record: dict, typ: str, holder_field: str, key_field: str, sig_names: tuple[str, str],
                    directory: ta.IdentityDirectory) -> str | None:
    b = record.get("body") if isinstance(record, dict) else None
    if not isinstance(b, dict) or b.get("typ") != typ:
        return f"not a {typ} record"
    if b.get("key_thumbprint") != thumbprint(b.get(key_field, "")):
        return "key_thumbprint does not match the key"
    try:
        _lifetime(b["not_before"], b["expires"])
    except (KeyError, TypeError, ValueError):
        return "lifetime is longer than 30 days or malformed"
    holder_key = directory.key_for(b.get(holder_field, ""))
    if holder_key is None or not ta.verify_body(b, record.get(sig_names[0], ""), holder_key):
        # Item 8: a record signed with an earlier key of the TIP-ID ended at
        # the key change (record_withdrawn); otherwise it is simply invalid.
        history = getattr(directory, "key_history", None)
        if history is not None:
            for row in history(b.get(holder_field, "")):
                if row.get("key") != holder_key and ta.verify_body(b, record.get(sig_names[0], ""),
                                                                    row.get("key", "")):
                    return "record_withdrawn: signed with a key that has since been replaced"
        return f"{sig_names[0]} is not valid for the key in effect"
    if not ta.verify_body(b, record.get(sig_names[1], ""), b[key_field]):
        return f"{sig_names[1]} is not valid"
    return None


def check_registered(record: dict, ctid: str, node_url: str, directory: ta.IdentityDirectory,
                     now: int) -> tuple[str | None, int | None]:
    """Both signatures, the 30-day limit, the registration by the holder's
    TIP-ID on the node, not withdrawn, and in effect at `now`. Returns
    (refusal reason or None, effective time)."""
    typ = record.get("body", {}).get("typ")
    if typ == "tip-interim-agent/1":
        problem = _record_problem(record, typ, "controller", "agent_key",
                                  ("controller_signature", "agent_key_signature"), directory)
        holder = record["body"].get("controller", "")
    elif typ == "tip-interim-key/1":
        problem = _record_problem(record, typ, "owner", "public_key", ("owner_signature", "key_signature"),
                                  directory)
        holder = record["body"].get("owner", "")
    else:
        return "not an interim record", None
    if problem:
        return problem, None
    if typ == "tip-interim-key/1" and record["body"]["use"] in ORIGIN_USES:
        for origin in record["body"]["origins"]:
            why = origin_bound(node_url, origin, holder)
            if why:
                return why, None
    if typ == "tip-interim-key/1" and record["body"]["use"] == "event_source":
        for source in record["body"].get("sources", []):
            if source != holder:
                why = origin_bound(node_url, source, holder)
                if why:
                    return why, None
    if hasattr(directory, "content_withdrawn"):
        # Item 6 (1.12): every configured node is read; one operator alone
        # reporting the retraction stops the chain but is not taken as fact.
        seen = directory.content_withdrawn(ctid)
        if seen == "withdrawn":
            return "record_withdrawn: the content record was retracted", None
        if seen == "disputed":
            return ("status_unavailable: one node alone reports this record retracted; "
                    "see status_seen.dissent"), None
    else:
        status, reply = sa._http("GET", node_url.rstrip("/") + "/v1/content/" + sa.urllib.parse.quote(ctid, safe=""))
        if status == 200 and (reply.get("data", reply).get("status") == "retracted"):
            return "record_withdrawn: the content record was retracted", None
    ok, why, ledger_time = sa.read_digest_anchor(node_url, digest(record), ctid, holder)
    if not ok:
        return f"record not registered: {why}", None
    effective = max(record["body"]["not_before"], ledger_time)
    if now < effective:
        return "record not yet in effect", effective
    if now > record["body"]["expires"]:
        return "record expired", effective
    return None, effective


def origin_bound(node_url: str, origin: str, tip_id: str) -> str | None:
    """Item 9: a reader accepts a receipt, counter or launcher key only for an
    origin the TIP ledger binds to the owner's TIP-ID (GET /v1/domain/:domain)."""
    host = sa.urllib.parse.urlsplit(origin).hostname or ""
    try:
        status, reply = sa._http("GET", node_url.rstrip("/") + "/v1/domain/" + sa.urllib.parse.quote(host, safe=""))
    except (OSError, ValueError) as exc:
        return f"cannot_evaluate: domain binding unreadable ({exc})"
    d = reply.get("data", reply) if isinstance(reply, dict) else {}
    if status != 200 or d.get("tip_id") != tip_id or d.get("status") != "verified":
        return f"origin_unbound: {host} is not bound to {tip_id} on the ledger"
    return None


def subject_record_check(node_url: str, directory: ta.IdentityDirectory,
                         records: dict[str, dict]) -> Callable[[dict, str, int], str | None]:
    """For SiteGateway.agent_record_check: `records` maps CTID to the agent
    record the agent presented. The mandate's subject_record must name a
    registered, unwithdrawn record for exactly the acting key."""
    def check(subject_record, agent_key: str, now: int) -> str | None:
        if not isinstance(subject_record, dict):
            return "interim_not_allowed: subject_record must carry ctid and digest"
        rec = records.get(subject_record.get("ctid"))
        if rec is None:
            return "interim_not_allowed: the agent did not present the record"
        if digest(rec) != subject_record.get("digest"):
            return "interim_not_allowed: the record's digest does not match subject_record"
        if rec["body"].get("agent_key") != agent_key:
            return "interim_not_allowed: the record is for a different key"
        # A key shown under two unwithdrawn records naming different
        # controllers is refused (the site need not search the ledger).
        for other_ctid, other in records.items():
            ob = other.get("body", {})
            if other_ctid != subject_record["ctid"] and ob.get("agent_key") == agent_key \
                    and ob.get("controller") != rec["body"]["controller"] \
                    and check_registered(other, other_ctid, node_url, directory, now)[0] is None:
                return "interim_not_allowed: the key is shown under two controllers"
        why, _ = check_registered(rec, subject_record["ctid"], node_url, directory, now)
        if why is None or why.startswith(("record_withdrawn", "status_unavailable")):
            return why
        return f"interim_not_allowed: {why}"
    return check


def retract_body(signer: ta.Signer, tip_id: str, ctid: str) -> dict:
    """The body for POST /v1/content/:ctid/retract: the author's signature
    over {author_tip_id, ctid}, TIP's signBody convention."""
    payload = {"author_tip_id": tip_id, "ctid": ctid}
    return {"author_tip_id": tip_id, "signature": signer.sign_message(
        ta.shake256(ta.canonical_json(payload)).encode("ascii")).hex()}
