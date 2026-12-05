"""
Anchoring TIP Seals on TIP (TIP for AI Agents 1.11, Section 23.2 item 10, and
open question 30).

Item 10 asks a site to register its seal digests on TIP as content records,
daily, so anyone can show a seal existed no later than the record's commit.
Here the digest of a signed tip-seal/1 (its record id) is registered as the
text of an ordinary REGISTER_CONTENT, signed by the site's own TIP-ID and
sent to the node's public POST /v1/content/register. Nothing on the ledger
changes: no new transaction type, no new field.

A verifier reads the record back from any node (GET /v1/content/:ctid) and
checks that its content hash is SHAKE-256 of the seal's digest, that the
signer is the site that signed the seal, that the record is on the DAG, and
that the seal's sealed_at is not after the record's registered_at.

Open point for the TIP team (open question 30): which origin code such a
record should carry. This example uses AG (the record is produced by
software, not written by a person); the code is a parameter.

License: TIPCL-1.0 (see ../../LICENSE.txt).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from typing import Callable

import tip_agentic as ta

DAY_MS = 24 * 3_600_000


def seal_digest(seal: dict) -> str:
    """The text registered on TIP for a seal: its record id (SHAKE-256 of the
    seal's canonical signed body)."""
    if seal.get("body", {}).get("typ") != "tip-seal/1":
        raise ValueError("not a tip-seal/1")
    return ta.record_id(seal)


def _http(method: str, url: str, body: dict | None = None, timeout: float = 20.0) -> tuple[int, dict]:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data, {"content-type": "application/json"}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def anchor_seal(node_url: str, seal: dict, sign_register: Callable[[str], dict]) -> dict:
    """Register a seal's digest on a TIP node. `sign_register(text)` is the
    site's TIP client: it returns a signed REGISTER_CONTENT body for `text`.
    Returns {ctid, tx_id, content_hash}."""
    digest = seal_digest(seal)
    status, reply = _http("POST", node_url.rstrip("/") + "/v1/content/register", sign_register(digest))
    if status != 202:
        raise RuntimeError(f"node refused the registration ({status}): {reply.get('message') or reply}")
    data = reply.get("data", reply)
    if data.get("content_hash") != ta.shake256(digest):
        raise RuntimeError("the node recorded a different content hash")
    return {"ctid": data["ctid"], "tx_id": data["tx_id"], "content_hash": data["content_hash"]}


def _ms(iso: str) -> int:
    return int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp() * 1000)


def verify_anchor(node_url: str, seal: dict, ctid: str, site_tip_id: str) -> tuple[bool, str, int | None]:
    """Check on a node that `ctid` anchors `seal`. Returns (ok, reason,
    registered_at in ms): the seal existed no later than that time."""
    status, reply = _http("GET", node_url.rstrip("/") + "/v1/content/" + urllib.parse.quote(ctid, safe=""))
    if status != 200:
        return False, f"record not found ({status})", None
    d = reply.get("data", reply)
    if d.get("content_hash") != ta.shake256(seal_digest(seal)):
        return False, "the record is not this seal's digest", None
    if d.get("signer_tip_id") != site_tip_id:
        return False, "the record is not signed by the site", None
    if not (d.get("verification") or {}).get("on_dag"):
        return False, "the record is not on the DAG yet", None
    at = _ms(d["registered_at"])
    if seal["body"]["sealed_at"] > at:
        return False, "the seal claims a time after its registration", None
    return True, "", at


def register_digest(node_url: str, digest: str, sign_register: Callable[[str], dict]) -> dict:
    """Register any record digest (a seal, an approval, a stop notice) as a
    TIP content record. Returns {ctid, tx_id, content_hash}."""
    status, reply = _http("POST", node_url.rstrip("/") + "/v1/content/register", sign_register(digest))
    if status != 202:
        raise RuntimeError(f"node refused the registration ({status}): {reply.get('message') or reply}")
    data = reply.get("data", reply)
    if data.get("content_hash") != ta.shake256(digest):
        raise RuntimeError("the node recorded a different content hash")
    return {"ctid": data["ctid"], "tx_id": data["tx_id"], "content_hash": data["content_hash"]}


def read_digest_anchor(node_url: str, digest: str, ctid: str, signer_tip_id: str) -> tuple[bool, str, int | None]:
    """Is `ctid` a committed registration of `digest` by `signer_tip_id`?
    Returns (ok, reason, ledger time in ms)."""
    try:
        status, reply = _http("GET", node_url.rstrip("/") + "/v1/content/" + urllib.parse.quote(ctid, safe=""))
    except (OSError, ValueError) as exc:
        return False, f"node unreachable: {exc}", None
    if status != 200:
        return False, f"registration not committed ({status})", None
    d = reply.get("data", reply)
    if d.get("content_hash") != ta.shake256(digest):
        return False, "the registration is not this record's digest", None
    if d.get("signer_tip_id") != signer_tip_id:
        return False, "the registration is not signed by the expected TIP-ID", None
    if not (d.get("verification") or {}).get("on_dag"):
        return False, "the registration is not on the DAG", None
    return True, "", _ms(d["registered_at"])


def approval_anchor_check(node_url: str, skew_ms: int = 300_000) -> Callable[[dict, str], tuple[bool, str, int | None]]:
    """For SiteGateway.approval_anchor (Section 23.2 item 16, Section 12.13):
    the approval's registration must be committed, made by the approver's
    TIP-ID, carry the approval's digest, and fall inside the approval's
    window (not before it was issued, less skew, and not after it expires)."""
    def check(approval: dict, ctid: str) -> tuple[bool, str, int | None]:
        b = approval.get("body", {})
        ok, why, at = read_digest_anchor(node_url, ta.record_id(approval), ctid, b.get("approver", ""))
        if not ok:
            return ok, why, None
        if not b["issued_at"] - skew_ms <= at <= b["expires_at"]:
            return False, "the registration is outside the approval's window", None
        return True, "", at
    return check


def anchor_due(last_anchored_at: int | None, now: int) -> bool:
    """Item 10 asks for registration daily: due when nothing was anchored in
    the last 24 hours."""
    return last_anchored_at is None or now - last_anchored_at >= DAY_MS
