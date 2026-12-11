"""
Stop notices and the emergency stop of TIP for AI Agents 1.11
(Section 23.2, items 7 and 17).

A principal ends mandates early with a stop notice (typ tip-stop/1), signed
under the key in effect for their TIP-ID. The client POSTs it as
application/tip-stop+json to the stop_uri of each site and repeats at least
once a minute until it gets a valid acknowledgment (typ tip-stop-ack/1),
signed by the site's receipt key and appended to the site's receipt log.

    tip-stop/1      signer, audiences, target, at, nonce, compensation
    tip-stop-ack/1  site, origin, notice, received_at, cutoff, log_size, log_root

`audiences` holds one salted SHAKE-256 digest per site origin, each with its
own salt, so a notice does not list in clear which sites the principal uses.
`target` is exactly one of mandate_id, agent_key or engagement, or all: true.

The site checks that its origin is in audiences, the signature, that `at` is
at most the allowed skew ahead and at most 24 hours behind, and that the
nonce is new. A root issuer's stop covers matching mandates issued no later
than the cutoff (receipt time plus skew). The site then refuses later
requests under them with `stopped`. A stop cannot be lifted; the principal
signs a new mandate instead.

The emergency stop (item 17) is one tip-stop/1 notice with target all, sent
to every site the client knows. It is not TIP Stop All, and nothing here
calls it that. TIP Stop All in this example is the separate stop_all record.

Not implemented here, and stated so: a controller's stop of its own agent
key, and engagement targets (refused as target_unsupported); the fresh
biometric the client asks for before signing; the issuer's live status
responder; registering the notice digest on TIP (`registration_digest` gives
the digest to register).

License: TIPCL-1.0 (see ../../LICENSE.txt).
"""

from __future__ import annotations

import secrets
import time
from typing import Callable, Iterable

import rfc9162
import tip_agentic as ta

MEDIA_TYPE = "application/tip-stop+json"
DAY_MS = 24 * 3_600_000
REPEAT_MS = 60_000
TARGET_KINDS = ("mandate_id", "agent_key", "engagement", "all")


def audience_entry(origin: str, salt: str | None = None) -> dict:
    salt = salt or secrets.token_hex(16)
    return {"salt": salt, "digest": ta.shake256(salt + origin)}


# Item 17: a client never signs a time more than this far ahead of its own
# clock (the same allowance sites give for skew).
CLIENT_MAX_SKEW_MS = 300_000


def _check_not_ahead(at: int, now_ms: int | None, skew_ms: int) -> None:
    if now_ms is not None and at > now_ms + skew_ms:
        raise ValueError(f"the client will not sign a time more than {skew_ms} ms ahead of its clock")


def issue_stop(signer: ta.Signer, signer_identity: str, origins: Iterable[str], target: dict,
               at: int, compensation: str = "in_flight", nonce: str | None = None,
               now_ms: int | None = None, skew_ms: int = CLIENT_MAX_SKEW_MS) -> dict:
    """Sign a tip-stop/1 notice addressed to `origins`. With `now_ms` (the
    signer's clock), a time more than `skew_ms` ahead of it is refused."""
    _check_not_ahead(at, now_ms, skew_ms)
    if compensation not in ("none", "in_flight"):
        raise ValueError("compensation is none or in_flight")
    _check_target(target)
    return signer.sign_body({"typ": "tip-stop/1", "v": 1, "signer": signer_identity,
                             "audiences": [audience_entry(o) for o in origins], "target": dict(target),
                             "at": at, "nonce": nonce or secrets.token_hex(16),
                             "compensation": compensation})


def emergency_stop(signer: ta.Signer, signer_identity: str, origins: Iterable[str], at: int,
                   now_ms: int | None = None, skew_ms: int = CLIENT_MAX_SKEW_MS) -> dict:
    """Item 17: one notice with target all, for every origin the client knows."""
    return issue_stop(signer, signer_identity, origins, {"all": True}, at, now_ms=now_ms, skew_ms=skew_ms)


def client_emergency_stop(signer: ta.Signer, signer_identity: str, origins: Iterable[str], at: int,
                          authenticator, credential_pem: str,
                          clock: Callable[[], int] | None = None,
                          skew_ms: int = CLIENT_MAX_SKEW_MS) -> dict:
    """Item 17 as the principal's client runs it: a fresh user-verified
    assertion from the person's authenticator first, then one notice with
    target all. Raises PermissionError without the fresh biometric, and
    ValueError for a time more than `skew_ms` ahead of the client's clock
    (`clock` returns ms; the system clock by default)."""
    now_ms = (clock or (lambda: int(time.time() * 1000)))()
    _check_not_ahead(at, now_ms, skew_ms)
    import tip_approval
    if not tip_approval.fresh_biometric(authenticator, credential_pem, f"{signer_identity}|{at}".encode()):
        raise PermissionError("the emergency stop needs a fresh biometric check")
    return emergency_stop(signer, signer_identity, origins, at, now_ms=now_ms, skew_ms=skew_ms)


def registration_digest(notice: dict) -> str:
    """The digest the client registers as a TIP content record (item 17)."""
    return ta.record_id(notice)


def _check_target(target) -> str:
    if not isinstance(target, dict) or len(target) != 1:
        raise ValueError("target names exactly one of mandate_id, agent_key, engagement or all")
    (kind, value), = target.items()
    if kind not in TARGET_KINDS or (kind == "all" and value is not True) or (
            kind != "all" and (not isinstance(value, str) or not value)):
        raise ValueError("target names exactly one of mandate_id, agent_key, engagement or all")
    return kind


class StopRefused(ValueError):
    def __init__(self, code: str, reason: str) -> None:
        super().__init__(f"{code}: {reason}")
        self.code = code


class StopDesk:
    """The site side: accepts notices at its stop_uri, keeps the stop list
    that check 12 reads, and signs acknowledgments into its receipt log."""

    def __init__(self, gateway: ta.SiteGateway, origin: str) -> None:
        self.gateway = gateway
        self.origin = origin
        self.log = rfc9162.MerkleLog()
        self._logged = 0          # receipts of the gateway already in self.log
        self.stops: list[dict] = []   # {"notice", "kind", "value", "signer", "cutoff"}
        self._nonces: set[tuple[str, str]] = set()
        gateway.stop_desk = self

    def _sync_log(self) -> None:
        receipts = self.gateway.receipts
        while self._logged < len(receipts):
            r = receipts[self._logged]
            # A purged receipt keeps its digest in place of its body.
            self.log.append(bytes.fromhex(r["purged"] if "purged" in r else ta.record_id(r)))
            self._logged += 1

    def receive(self, notice: dict, media_type: str = MEDIA_TYPE) -> dict:
        """Handle one POST to the stop_uri. Returns a signed tip-stop-ack/1
        or raises StopRefused."""
        now = self.gateway.clock()
        skew = self.gateway.max_skew_ms
        if media_type != MEDIA_TYPE:
            raise StopRefused("unsupported_media_type", f"expected {MEDIA_TYPE}")
        b = notice.get("body") if isinstance(notice, dict) else None
        if not isinstance(b, dict) or b.get("typ") != "tip-stop/1" or b.get("v") != 1:
            raise StopRefused("malformed", "not a tip-stop/1 notice")
        try:
            kind = _check_target(b.get("target"))
        except ValueError as e:
            raise StopRefused("malformed", str(e)) from None
        if kind == "engagement":
            raise StopRefused("target_unsupported", "this site has no engagements")
        audiences = b.get("audiences")
        if not isinstance(audiences, list) or not any(
                isinstance(a, dict) and isinstance(a.get("salt"), str)
                and a.get("digest") == ta.shake256(a["salt"] + self.origin) for a in audiences):
            raise StopRefused("wrong_audience", "this origin is not in audiences")
        key = self.gateway.directory.key_for(b.get("signer", ""))
        if key is None or not ta.verify_body(b, notice.get("sig", ""), key):
            raise StopRefused("bad_signature", "not signed by the key in effect for the signer")
        at = b.get("at")
        if not isinstance(at, int) or isinstance(at, bool) or at > now + skew or at < now - DAY_MS:
            raise StopRefused("stale", "at is too far ahead or more than 24 hours behind")
        nk = (b["signer"], str(b.get("nonce")))
        if nk in self._nonces:
            raise StopRefused("replayed", "this nonce was already received")
        self._nonces.add(nk)
        cutoff = now + skew
        self.stops.append({"notice": ta.record_id(notice), "kind": kind, "value": b["target"][kind],
                           "signer": b["signer"], "cutoff": cutoff})
        self._sync_log()
        ack = self.gateway.signer.sign_body({
            "typ": "tip-stop-ack/1", "v": 1, "site": self.gateway.site_identity, "origin": self.origin,
            "notice": ta.record_id(notice), "received_at": now, "cutoff": cutoff,
            "log_size": len(self.log), "log_root": self.log.head().hex(),
            "receipt_key": self.gateway.signer.public_key_hex,
            "receipt_key_id": rfc9162.receipt_key_id(self.gateway.signer.public_key_hex)})
        self.log.append(bytes.fromhex(ta.record_id(ack)))   # the ack joins the receipt log
        return ack

    def covers(self, chain: list[dict]) -> str | None:
        """Check 12: the first stop that covers this chain of mandates, or None."""
        for s in self.stops:
            for d in chain:
                db = d.get("body", {})
                if db.get("issuer") != s["signer"] or db.get("issued_at", 0) > s["cutoff"]:
                    continue
                if (s["kind"] == "all"
                        or (s["kind"] == "mandate_id" and ta.record_id(d) == s["value"])
                        or (s["kind"] == "agent_key" and db.get("subject_key") == s["value"])):
                    return f"stop notice {s['notice'][:16]} from {s['signer']}"
        return None


def signer_must_refuse(notice: dict, mandate: dict, directory: ta.IdentityDirectory) -> bool:
    """Item 7: a conforming agent signer that receives a valid stop notice
    refuses at once to sign under the mandates it covers (no cutoff applies
    on the signer's side: it holds the notice itself)."""
    b = notice.get("body", {})
    key = directory.key_for(b.get("signer", ""))
    if b.get("typ") != "tip-stop/1" or key is None or not ta.verify_body(b, notice.get("sig", ""), key):
        return False
    mb = mandate.get("body", {})
    if mb.get("issuer") != b["signer"]:
        return False
    t = b.get("target", {})
    return bool(t.get("all") is True or t.get("mandate_id") == ta.record_id(mandate)
                or t.get("agent_key") == mb.get("subject_key"))


def accept_ack(ack: dict, notice: dict, origin: str, receipt_keys: Iterable[str]) -> bool:
    """The client accepts an acknowledgment only where the digest matches the
    notice it sent and the key is the origin's receipt key."""
    b = ack.get("body") if isinstance(ack, dict) else None
    return (isinstance(b, dict) and b.get("typ") == "tip-stop-ack/1" and b.get("origin") == origin
            and b.get("notice") == ta.record_id(notice) and b.get("receipt_key") in set(receipt_keys)
            and ta._verify_record(ack, "receipt_key"))


class StopSender:
    """The client side: send to every site, repeat at least once a minute
    until each acknowledges or the mandates expire, and show which have."""

    def __init__(self, notice: dict, sites: dict[str, tuple[Callable[[dict, str], dict], list[str]]],
                 clock: Callable[[], int], until: int) -> None:
        # sites: origin -> (post(notice, media_type) -> ack, the origin's receipt keys)
        self.notice, self.sites, self.clock, self.until = notice, sites, clock, until
        self.acks: dict[str, dict] = {}
        self.attempts: dict[str, list[int]] = {o: [] for o in sites}

    def tick(self) -> None:
        now = self.clock()
        if now > self.until:
            return
        for origin, (post, keys) in self.sites.items():
            tried = self.attempts[origin]
            if origin in self.acks or (tried and now - tried[-1] < REPEAT_MS):
                continue
            tried.append(now)
            try:
                ack = post(self.notice, MEDIA_TYPE)
            except Exception:
                continue
            if accept_ack(ack, self.notice, origin, keys):
                self.acks[origin] = ack

    def status(self) -> dict[str, str]:
        return {o: ("acknowledged" if o in self.acks else "not yet") for o in self.sites}
