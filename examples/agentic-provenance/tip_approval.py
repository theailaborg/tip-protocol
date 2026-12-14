"""
TIP Approval under the interim profile of TIP for AI Agents 1.11 and 1.12
(Section 23.2 item 16, Section 12.13), with a WebAuthn assertion from a
second device that an interim device record names (item 18, from 1.12; see
interim_devices.py).

Flow, for the five approval verbs (this example's endpoints grant only
delete; transfer, purchase, send_message and publish have no endpoint here,
so make_scope refuses them):

1. The site signs a challenge (tip-challenge/1) with its receipt
   key: the exact request digest, what the person must see (action and
   resource), a single-use challenge_id, receipt_key_id, expiry.
2. The approver's second device or roaming authenticator signs a WebAuthn
   assertion over the challenge digest. user presence and user verification
   must both be set; the class is separate_device or roaming.
3. The approver's client builds tip-approval/1 {approver, request,
   challenge, authenticator_class, webauthn, device_chain, issued_at,
   expires_at} and
   registers its digest on TIP. That registration's one signature, under the
   approver's TIP-ID, is the approval's signature: the object carries no
   other signature.
4. The agent sends the approval and the registration's CTID. The site checks
   the challenge is its own, unused and unexpired, the device chain and the
   assertion under the approving device's recorded key (device_not_usable
   otherwise), then that the registration is
   committed, by the approver, of this digest, inside the window
   (anchor_unavailable otherwise), and consumes the challenge in the same
   atomic step as its decision.

WebAuthn here is ES256 (P-256, ECDSA with SHA-256): authenticatorData flags
UP (0x01) and UV (0x04) set and BE (0x08, backup eligible) clear, clientDataJSON {type: "webauthn.get", challenge,
origin}, signature over authenticatorData || SHA-256(clientDataJSON).

License: TIPCL-1.0 (see ../../LICENSE.txt).
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from typing import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import tip_agentic as ta

CLASSES = ("separate_device", "roaming")
CHALLENGE_TTL_MS = 5 * 60_000
# Section 9.1: challenges count against a rate limit, and open challenges are
# capped per root issuer, so an agent cannot flood a person with prompts.
MAX_CHALLENGES_PER_WINDOW = 5
CHALLENGE_WINDOW_MS = 10 * 60_000
MAX_OPEN_CHALLENGES = 5


class ChallengeRefused(ValueError):
    """The site will not issue another approval challenge right now."""
UP, UV, BE = 0x01, 0x04, 0x08
# The relying party and origin this example's approval client runs on. A
# deployment sets its own; an assertion made for any other is refused.
RP_ID = "approve.example"
ORIGINS = ("https://approve.example",)


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class Authenticator:
    """A software stand-in for a second device (tests only): an ES256
    credential that signs WebAuthn assertions."""

    def __init__(self, rp_id: str = "approve.example", user_verified: bool = True,
                 backup_eligible: bool = False, private_value: int | None = None) -> None:
        # private_value fixes the key, for test vectors only.
        self._sk = (ec.derive_private_key(private_value, ec.SECP256R1()) if private_value
                    else ec.generate_private_key(ec.SECP256R1()))
        self.credential_id = b64u(hashlib.sha256(b"cred" + private_value.to_bytes(32, "big")).digest()[:16]
                                  if private_value else secrets.token_bytes(16))
        self.rp_id, self.user_verified = rp_id, user_verified
        self.backup_eligible = backup_eligible   # a synced passkey sets this
        self.sign_count = 0

    @property
    def public_key_pem(self) -> str:
        return self._sk.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def assert_(self, challenge: bytes, origin: str = "https://approve.example") -> dict:
        self.sign_count += 1
        flags = UP | (UV if self.user_verified else 0) | (BE if self.backup_eligible else 0)
        auth_data = hashlib.sha256(self.rp_id.encode()).digest() + bytes([flags]) + self.sign_count.to_bytes(4, "big")
        client = json.dumps({"type": "webauthn.get", "challenge": b64u(challenge), "origin": origin},
                            separators=(",", ":")).encode()
        sig = self._sk.sign(auth_data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {"credential_id": self.credential_id, "authenticator_data": b64u(auth_data),
                "client_data_json": b64u(client), "signature": b64u(sig)}


def verify_assertion(assertion: dict, challenge: bytes, public_key_pem: str,
                     rp_id: str = RP_ID, origins: tuple[str, ...] = ORIGINS,
                     prior_sign_count: int | None = None) -> str | None:
    """None when the assertion is a valid, user-verified ES256 WebAuthn
    assertion over `challenge`, made for this relying party (rpIdHash) at one
    of `origins`, with a sign count that moved forward; else the reason.

    The sign count follows WebAuthn: when the stored count or the new one is
    non-zero, the new one must be greater, or the credential may be cloned."""
    try:
        auth = unb64u(assertion["authenticator_data"])
        client_raw = unb64u(assertion["client_data_json"])
        client = json.loads(client_raw)
        key = serialization.load_pem_public_key(public_key_pem.encode())
        key.verify(unb64u(assertion["signature"]), auth + hashlib.sha256(client_raw).digest(),
                   ec.ECDSA(hashes.SHA256()))
    except (KeyError, ValueError, TypeError, InvalidSignature):
        return "the WebAuthn assertion does not verify"
    if client.get("type") != "webauthn.get" or client.get("challenge") != b64u(challenge):
        return "the WebAuthn assertion is for another challenge"
    if len(auth) < 37:
        return "the WebAuthn assertion does not verify"
    if auth[:32] != hashlib.sha256(rp_id.encode()).digest():
        return "the WebAuthn assertion was made for another relying party"
    if client.get("origin") not in origins:
        return "the WebAuthn assertion was made at another origin"
    if not auth[32] & UP or not auth[32] & UV:
        return "the authenticator did not verify the user (UP and UV flags)"
    if auth[32] & BE:
        return "the credential is backup eligible (a synced credential never counts)"
    count = int.from_bytes(auth[33:37], "big")
    if prior_sign_count is not None and (count or prior_sign_count) and count <= prior_sign_count:
        return "the authenticator's sign count did not move forward (possible cloned credential)"
    return None


def sign_count(assertion: dict) -> int:
    return int.from_bytes(unb64u(assertion["authenticator_data"])[33:37], "big")


def challenge_digest(challenge: dict) -> bytes:
    return bytes.fromhex(ta.record_id(challenge))


action_binding = ta.action_binding


def _for_this_action(challenge_body: dict, approval: dict, request: dict) -> bool:
    """A challenge with a binding matches any request for the same action; an
    older challenge without one matches only the exact request it named."""
    if "binding" in challenge_body:
        return challenge_body["binding"] == action_binding(request)
    rid = ta.record_id(request)
    return challenge_body.get("request") == rid and approval.get("request") == rid


class ApprovalDesk:
    """The site's side of TIP Approval: issues challenges, checks approvals."""

    def __init__(self, site_signer: ta.Signer, clock: Callable[[], int],
                 devices, anchor: Callable[[dict, str], tuple[bool, str, int | None]],
                 rp_id: str = RP_ID, origins: tuple[str, ...] = ORIGINS) -> None:
        self.site_signer, self.clock = site_signer, clock
        # rp_id is the default for an Authenticator; each assertion is checked
        # against its device record's rp_id and these origins (item 18).
        self.rp_id, self.origins = rp_id, tuple(origins)
        self._sign_counts: dict[str, int] = {}   # device public key (COSE) -> last sign count seen
        self.devices = devices                   # interim_devices.DeviceLedger (item 18)
        self.anchor = anchor                     # (approval, ctid) -> (ok, reason, ledger time)
        self._open: dict[str, dict] = {}         # challenge_id -> challenge
        self._used: set[str] = set()
        self._issuer_of: dict[str, str] = {}     # challenge_id -> root issuer
        self._issued: dict[str, list[int]] = {}  # root issuer -> times challenges were issued
        self.max_per_window, self.window_ms = MAX_CHALLENGES_PER_WINDOW, CHALLENGE_WINDOW_MS
        self.max_open = MAX_OPEN_CHALLENGES

    def challenge(self, request: dict, issuer: str | None = None) -> dict:
        """Issue a challenge for `request`, counted against `issuer` (the root
        mandate's issuer; the agent key when not given). Raises
        ChallengeRefused past MAX_CHALLENGES_PER_WINDOW in CHALLENGE_WINDOW_MS
        or past MAX_OPEN_CHALLENGES open at once."""
        b = request["body"]
        now = self.clock()
        who = issuer or b.get("agent_key", "")
        for cid_, ch_ in list(self._open.items()):           # expired challenges close
            if now > ch_["body"]["expires_at"]:
                self._open.pop(cid_, None)
                self._issuer_of.pop(cid_, None)
        recent = [t for t in self._issued.get(who, []) if now - t < self.window_ms]
        self._issued[who] = recent
        if len(recent) >= self.max_per_window:
            raise ChallengeRefused("rate_limited: too many approval challenges for this issuer; try later")
        if sum(1 for c in self._issuer_of.values() if c == who) >= self.max_open:
            raise ChallengeRefused("rate_limited: too many open approval challenges for this issuer")
        recent.append(now)
        cid = secrets.token_hex(16)
        ch = self.site_signer.sign_body({
            "typ": "tip-challenge/1", "v": 1, "challenge_id": cid, "request": ta.record_id(request),
            "binding": action_binding(request),
            "display": {"action": b["action"], "resource": b["resource"]},
            "receipt_key_id": ta.shake256(bytes.fromhex(self.site_signer.public_key_hex)),
            "receipt_key": self.site_signer.public_key_hex, "issued_at": now, "expires_at": now + CHALLENGE_TTL_MS})
        self._open[cid] = ch
        self._issuer_of[cid] = who
        return ch

    def check(self, approval: dict | None, request: dict, root: dict, ctid: str | None) -> tuple[str | None, dict]:
        """(refusal or None, receipt fields). Does not consume; call consume()
        in the same atomic step as the decision."""
        if not isinstance(approval, dict) or approval.get("typ") != "tip-approval/1":
            return "approval_required: no tip-approval/1 was sent", {}
        if approval.get("approver") != root["body"]["issuer"]:
            return "approval_required: only the root mandate's issuer may approve", {}
        ch = approval.get("challenge")
        cb = ch.get("body", {}) if isinstance(ch, dict) else {}
        if not _for_this_action(cb, approval, request):
            return "approval_required: the approval is for another action", {}
        cid = cb.get("challenge_id")
        if cid in self._used:
            return "approval_required: this challenge was already used", {}
        if self._open.get(cid) != ch or not ta._verify_record(ch, "receipt_key") \
                or cb.get("receipt_key") != self.site_signer.public_key_hex:
            return "approval_required: the challenge is not one this site issued", {}
        if cb["display"] != {"action": request["body"]["action"], "resource": request["body"]["resource"]}:
            return "approval_required: the challenge does not show this action", {}
        now = self.clock()
        if now > cb["expires_at"]:
            return "approval_required: the challenge expired", {}
        if approval.get("authenticator_class") not in CLASSES:
            return "approval_required: approval_authenticator_class must be separate_device or roaming", {}
        # Item 18 (1.12): the device must be one an interim device record names,
        # in effect, unwithdrawn and past its wait; the assertion is verified
        # under that record's key. The UV flag alone is never enough.
        import interim_devices
        chain = approval.get("device_chain")
        try:
            prior = self._sign_counts.get(chain[0]["record"]["body"]["public_key"])
        except (TypeError, KeyError, IndexError):
            prior = None
        why, device = interim_devices.check_chain(chain, approval["approver"], now, self.devices, self.origins,
                                                  approval.get("webauthn") or {}, challenge_digest(ch), prior)
        if why:
            return f"device_not_usable: {why}", {}
        if device["class"] != approval["authenticator_class"]:
            return "device_not_usable: the approval states a class its device record does not", {}
        if not isinstance(ctid, str):
            return "anchor_unavailable: no registration CTID was sent", {}
        ok, why, ledger_time = self.anchor(approval, ctid)
        if not ok:
            return f"anchor_unavailable: {why}", {}
        return None, {"approval": approval_digest(approval), "anchor_ctid": ctid, "anchor_ledger_time": ledger_time,
                      "approval_authenticator_class": approval["authenticator_class"],
                      "approval_device": device["ctid"]}

    def consume(self, approval: dict) -> None:
        cid = approval["challenge"]["body"]["challenge_id"]
        self._used.add(cid)
        self._open.pop(cid, None)
        self._issuer_of.pop(cid, None)
        key = approval["device_chain"][0]["record"]["body"]["public_key"]
        self._sign_counts[key] = sign_count(approval["webauthn"])


def approval_digest(approval: dict) -> str:
    return ta.shake256(ta.canonical_json(approval))


def make_approval(approver_id: str, request: dict, challenge: dict, authenticator: Authenticator,
                  issued_at: int, expires_at: int, authenticator_class: str = "separate_device",
                  device_chain: list | None = None) -> dict:
    """The approver's client: the person approves on the second device. The
    approval carries device_chain (item 18): the device's record and every
    record back to a first device. The result is registered on TIP (its one
    signature) before it is returned."""
    return {"typ": "tip-approval/1", "v": 1, "approver": approver_id, "request": ta.record_id(request),
            "challenge": challenge, "authenticator_class": authenticator_class,
            "webauthn": authenticator.assert_(challenge_digest(challenge)),
            "device_chain": list(device_chain or []), "issued_at": issued_at, "expires_at": expires_at}


def verify_recorded(approval: dict, request: dict, receipt: dict, principal: str,
                    devices=None, skew_ms: int = 300_000, origins: tuple[str, ...] = ORIGINS
                    ) -> tuple[str | None, list[str]]:
    """For a verifier reading a receipt later: the TIP Approval the receipt
    names, for this request, by the root issuer, on a challenge the site
    signed with the key that signed the receipt, anchored, from a device its
    chain shows usable (item 18).

    Returns (problem, not_checked). A problem means the approval is invalid.
    Without ledger reads (`devices`, an interim_devices.DeviceLedger) the
    device chain and the assertion cannot be checked, so they are listed in
    not_checked and the verdict can be no better than indeterminate
    (Appendix B); they never pass unchecked. The wait is compared with
    decided_at less the allowed skew."""
    if approval_digest(approval) != receipt.get("approval"):
        return "approval differs from the one the Receipt names", []
    ch = approval.get("challenge") or {}
    if approval.get("approver") != principal or not isinstance(ch.get("body"), dict) \
            or not _for_this_action(ch["body"], approval, request):
        return "the approval is not the root issuer's approval of this action", []
    if not ta._verify_record(ch, "receipt_key") or ch["body"].get("receipt_key") != receipt.get("site_key"):
        return "the approval's challenge was not signed by this site for this request", []
    if not receipt.get("anchor_ctid") or receipt.get("anchor_ledger_time") is None:
        return "the approval was not anchored before the action", []
    if devices is None:
        return None, ["approval_device"]
    import interim_devices
    why, device = interim_devices.check_chain(approval.get("device_chain"), principal,
                                              receipt["decided_at"] - skew_ms, devices, origins,
                                              approval.get("webauthn") or {}, challenge_digest(ch))
    if why:
        return f"device_not_usable: {why}", []
    if receipt.get("approval_device") not in (None, device["ctid"]):
        return "the receipt names another approval device", []
    return None, []


def anchor_check(node_url: str, skew_ms: int = 300_000) -> Callable[[dict, str], tuple[bool, str, int | None]]:
    """The registration must be committed, by the approver, of this approval's
    digest, inside its window."""
    import seal_anchor as sa

    def check(approval: dict, ctid: str) -> tuple[bool, str, int | None]:
        ok, why, at = sa.read_digest_anchor(node_url, approval_digest(approval), ctid, approval["approver"])
        if not ok:
            return ok, why, None
        if not approval["issued_at"] - skew_ms <= at <= approval["expires_at"]:
            return False, "the registration is outside the approval's window", None
        return True, "", at
    return check


def fresh_biometric(authenticator: Authenticator, pem: str, purpose: bytes) -> bool:
    """Item 17: the client asks for a fresh user-verified assertion before the
    principal signs an emergency stop."""
    challenge = hashlib.sha256(b"tip-emergency-stop|" + purpose).digest()
    return verify_assertion(authenticator.assert_(challenge), challenge, pem) is None
