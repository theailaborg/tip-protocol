"""
Live status of TIP for AI Agents 1.11 (Section 13.9), as the interim profile
uses it (Section 23.2, items 13, 16 and 17).

A root mandate that grants anything beyond read and inspect carries `live`:
{uri, operator, key: {public_key, thumbprint}, max_age}. The mandate binds
the live key, so live status needs no ledger change. The issuer's responder
signs tip-live/1 statements with that key:

    {typ: "tip-live/1", v: 1, mandate_id, audience, state, version, at,
     nonce, narrow?, compensation?}

state is active, suspended or stopped; version rises whenever state, narrow
or compensation changes. The site asks with a tip-live-request/1 signed by
its receipt key and a fresh nonce, and checks: the state, the signature
under live.key, mandate_id, audience = its own origin, `at` within max_age
behind and the skew ahead, and the version (two different statements with
one version and audience are treated as a faulty or stolen key: the mandate
is then refused with live_stopped). A valid stopped statement applies
whatever its version, audience or age.

Statements are signed with the FIPS 204 context "TIP/1/tip-live/1", as
Section 13.9 says, over SHAKE-256 of the canonical body.

Narrow: only actions and resources are evaluated here; other allowed keys
give cannot_evaluate, keys outside the allowed list give live_widens.

Reason codes: live_required, live_stale, live_stopped, live_widens,
cannot_evaluate, outside_scope.

License: TIPCL-1.0 (see ../../LICENSE.txt).
"""

from __future__ import annotations

import secrets
from typing import Callable

import tip_agentic as ta

CONTEXT = b"TIP/1/tip-live/1"
STATES = ("active", "suspended", "stopped")
NARROW_KEYS = ("actions", "resources", "audience", "recipients", "amount_max", "amount_total", "max_uses",
               "rate", "time_window", "regions", "environment", "data_classes", "purposes", "effective_range")
NARROW_EVALUATED = ("actions", "resources")
ITEM16_MAX_AGE_S = 30


def thumbprint(public_key_hex: str) -> str:
    return ta.shake256(bytes.fromhex(public_key_hex))


def live_field(responder: "Responder", max_age: int = 120) -> dict:
    """The `live` object a root mandate carries."""
    return {"uri": responder.uri, "operator": responder.operator,
            "key": {"public_key": responder.key.public_key_hex, "thumbprint": thumbprint(responder.key.public_key_hex)},
            "max_age": max_age}


def live_problem(live) -> str | None:
    """Shape of the mandate's live object (item 13)."""
    if not isinstance(live, dict) or not isinstance(live.get("uri"), str) or not isinstance(live.get("operator"), str):
        return "live must name uri, operator, key and max_age"
    key = live.get("key")
    if not isinstance(key, dict) or not isinstance(key.get("public_key"), str) \
            or key.get("thumbprint") != thumbprint(key["public_key"]):
        return "live.key must carry public_key and its thumbprint"
    if not ta._amount(live.get("max_age")) or live["max_age"] <= 0:
        return "live.max_age must be a positive number of seconds"
    return None


def _sign(signer: ta.Signer, body: dict) -> dict:
    body = {**body, "sig_alg": ta.SIG_ALG, "hash_alg": ta.HASH_ALG}
    digest = ta.shake256(ta.canonical_json(body)).encode("ascii")
    return {"body": body, "sig": signer._sk.sign(digest, CONTEXT).hex()}


def _verify(statement: dict, public_key_hex: str) -> bool:
    try:
        b = statement["body"]
        digest = ta.shake256(ta.canonical_json(b)).encode("ascii")
        ta.MLDSA65PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(
            bytes.fromhex(statement["sig"]), digest, CONTEXT)
        return True
    except Exception:
        return False


class Responder:
    """The issuer's live status responder, run by an operator the issuer
    chose. It knows which mandates it speaks for and signs statements."""

    def __init__(self, key: ta.Signer, operator: str, uri: str, clock: Callable[[], int],
                 site_keys: dict[str, str] | None = None) -> None:
        self.key, self.operator, self.uri, self.clock = key, operator, uri, clock
        self.mandates: dict[str, dict] = {}          # mandate_id -> {"issued_at", "issuer", "state", "version", "narrow"}
        self.site_keys = site_keys if site_keys is not None else {}   # origin -> receipt public key

    def register(self, mandate: dict) -> None:
        b = mandate["body"]
        self.mandates[ta.record_id(mandate)] = {"issuer": b["issuer"], "issued_at": b["issued_at"],
                                                "state": "active", "version": 1, "narrow": None}

    def _change(self, mid: str, **kw) -> None:
        m = self.mandates[mid]
        m.update(kw)
        m["version"] += 1

    def suspend(self, mid: str) -> None:
        self._change(mid, state="suspended")

    def narrow(self, mid: str, narrow: dict) -> None:
        self._change(mid, narrow=dict(narrow))

    def stop(self, mid: str) -> None:
        if self.mandates[mid]["state"] != "stopped":
            self._change(mid, state="stopped")

    def receive_stop(self, notice: dict, directory: ta.IdentityDirectory, skew_ms: int = 300_000) -> int:
        """A tip-stop/1 notice reaches the responder (items 7 and 17): it then
        signs only stopped for the covered mandates. Returns how many."""
        b = notice.get("body", {})
        key = directory.key_for(b.get("signer", ""))
        if b.get("typ") != "tip-stop/1" or key is None or not ta.verify_body(b, notice.get("sig", ""), key):
            raise ValueError("not a valid tip-stop/1 notice")
        cutoff = self.clock() + skew_ms
        n = 0
        for mid, m in self.mandates.items():
            t = b["target"]
            if m["issuer"] != b["signer"] or m["issued_at"] > cutoff:
                continue
            if t.get("all") is True or t.get("mandate_id") == mid:
                self.stop(mid)
                n += 1
        return n

    def answer(self, request: dict) -> dict:
        """POST to live.uri: a signed tip-live-request/1 in, a statement out."""
        b = request.get("body", {})
        site_key = self.site_keys.get(b.get("origin"))
        if b.get("typ") != "tip-live-request/1" or site_key is None or b.get("receipt_key") != site_key \
                or not ta._verify_record(request, "receipt_key"):
            raise PermissionError("request not signed by a known receipt key")
        m = self.mandates.get(b.get("mandate_id"))
        if m is None:
            raise LookupError("unknown mandate")
        body = {"typ": "tip-live/1", "v": 1, "mandate_id": b["mandate_id"], "audience": b["audience"],
                "state": m["state"], "version": m["version"], "at": self.clock(), "nonce": b["nonce"]}
        if m["narrow"] is not None:
            body["narrow"] = m["narrow"]
        if m["state"] == "stopped":
            body["compensation"] = "in_flight"
        return _sign(self.key, body)


def make_request(site_signer: ta.Signer, origin: str, mandate_id: str, nonce: str | None = None) -> dict:
    return site_signer.sign_body({"typ": "tip-live-request/1", "v": 1, "mandate_id": mandate_id,
                                  "audience": origin, "origin": origin, "nonce": nonce or secrets.token_hex(16),
                                  "receipt_key": site_signer.public_key_hex,
                                  "key_id": thumbprint(site_signer.public_key_hex)})


class LiveCheck:
    """The site side: fetch and check statements, remember versions."""

    def __init__(self, site_signer: ta.Signer, origin: str, fetch: Callable[[str, dict], dict],
                 skew_ms: int = 300_000) -> None:
        self.site_signer, self.origin, self.fetch, self.skew_ms = site_signer, origin, fetch, skew_ms
        self.accepted: dict[str, dict] = {}         # mandate_id -> highest accepted statement body
        self.stopped: set[str] = set()

    def check(self, root: dict, action: str, resource: str, now: int, max_age_s: int | None = None) -> str | None:
        """None when a fresh active statement allows the action, else the refusal."""
        live = root["body"].get("live")
        problem = live_problem(live)
        if problem:
            return f"live_required: {problem}"
        mid = ta.record_id(root)
        if mid in self.stopped:
            return "live_stopped: the responder signed stopped for this mandate"
        nonce = secrets.token_hex(16)
        try:
            st = self.fetch(live["uri"], make_request(self.site_signer, self.origin, mid, nonce))
        except Exception as exc:
            return f"live_stale: no statement ({type(exc).__name__})"
        if not isinstance(st, dict) or not _verify(st, live["key"]["public_key"]):
            return "live_stale: no valid statement"
        b = st["body"]
        if b.get("typ") != "tip-live/1" or b.get("mandate_id") != mid:
            return "live_stale: statement is for another mandate"
        if b.get("state") == "stopped":                       # applies whatever its version, audience or age
            self.stopped.add(mid)
            return "live_stopped: the responder signed stopped for this mandate"
        if b.get("audience") != self.origin or b.get("nonce") != nonce:
            return "live_stale: statement is for another audience or request"
        age = max_age_s if max_age_s is not None else live["max_age"]
        if not (now - age * 1000 <= b.get("at", -1) <= now + self.skew_ms):
            return "live_stale: statement is too old or ahead of the clock"
        prev = self.accepted.get(mid)
        if prev is not None:
            if b["version"] < prev["version"]:
                return "live_stale: statement version went back"
            if b["version"] == prev["version"] and any(
                    b.get(k) != prev.get(k) for k in ("state", "narrow", "compensation")):
                self.stopped.add(mid)                         # equivocation: a faulty or stolen key
                return "live_stopped: two different statements with one version"
        if b["state"] == "suspended":
            self.accepted[mid] = b
            return "live_stopped: the mandate is suspended"
        if b["state"] != "active":
            return "live_stale: unknown state"
        narrow = b.get("narrow")
        if narrow is not None:
            if not isinstance(narrow, dict) or any(k not in NARROW_KEYS for k in narrow):
                return "live_widens: narrow uses keys outside the allowed list"
            if any(k not in NARROW_EVALUATED for k in narrow):
                return "cannot_evaluate: this site evaluates only actions and resources in narrow"
            if "actions" in narrow and action not in narrow["actions"]:
                return "outside_scope: the responder narrowed the actions"
            if "resources" in narrow and not any(ta._resource_matches(resource, p) for p in narrow["resources"]):
                return "outside_scope: the responder narrowed the resources"
        self.accepted[mid] = b
        return None
