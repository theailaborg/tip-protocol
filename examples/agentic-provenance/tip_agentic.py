"""
Agentic provenance on TIP primitives: a reference demo.

Answers three questions about an AI agent's action on someone else's
system, using evidence anyone can check with public keys alone:

  1. Which agent acted?           (agent identity provenance)
  2. On whose authority?          (signed delegation chain to a TIP-ID)
  3. What exactly did it do?      (signed request + receiver's receipt,
                                   kept in an append-only Merkle log)

It reuses TIP's existing conventions rather than inventing new ones:

  - ML-DSA-65 (FIPS 204) signatures and SHAKE-256 hashing
  - canonical JSON with recursively sorted keys (shared/crypto.js canonicalJson)
  - the signBody convention: sign(shake256(canonicalJson(fields)))
  - TIP-ID derivation: tip://id/<REGION>-<shake256(pubkey_hex)[:16]>
  - the Merkle construction in shared/merkle.js (L/N prefixes, odd node promoted)

Nothing here changes TIP's DAG, transaction format or consensus. Records live
off-ledger; the receiver's signed log checkpoint is the natural thing to
anchor in TIP. A protocol-level version would go through the RFC process.

License: TIPCL-1.0 (see LICENSE.txt at the repository root).
"""

from __future__ import annotations

import hashlib
import hmac
import copy
import json
import secrets
import threading
from fractions import Fraction
from dataclasses import dataclass, field
from collections.abc import Sequence
from typing import Any, Callable, Iterable

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.mldsa import (
        MLDSA65PrivateKey,
        MLDSA65PublicKey,
    )
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "This demo needs a 'cryptography' release with ML-DSA and ML-KEM support "
        "(cryptography.hazmat.primitives.asymmetric.mldsa and .mlkem); tested with 50.0.1."
    ) from exc


SCHEMA = "tip-agentic-provenance/v1"
ACTIONS = ("read", "create", "edit", "delete", "grade_change", "issue_certificate")
# Education actions behave like their general forms: a grade change edits an
# existing record from a signed base; issuing a certificate creates a new one.
CREATE_ACTIONS = ("create", "issue_certificate")
EDIT_ACTIONS = ("edit", "grade_change")
WRITE_ACTIONS = CREATE_ACTIONS + EDIT_ACTIONS
MAX_CHAIN_DEPTH = 4
MLDSA65_PUBKEY_BYTES = 1952
IDENTITY_ROLES = ("principal", "site", "person")
# Content provenance vocabulary. Origin Codes are TIP's closed enumeration
# (TIP Protocol Specification v5.0, Section 17; shared/constants.js ORIGIN).
# Digital source types are IPTC NewsCodes URLs, as C2PA's c2pa.actions.v2
# `digitalSourceType` uses them. Only the two AI source types confirmed in
# the research notes are mapped; an agent may instead state an Origin Code.
ORIGIN_CODES = ("OH", "AA", "AG", "MX")
IPTC_DIGITAL_SOURCE_TYPE = "http://cv.iptc.org/newscodes/digitalsourcetype/"
DIGITAL_SOURCE_ORIGIN = {
    IPTC_DIGITAL_SOURCE_TYPE + "trainedAlgorithmicMedia": "AG",               # fully AI-generated
    IPTC_DIGITAL_SOURCE_TYPE + "compositeWithTrainedAlgorithmicMedia": "MX",  # contains AI elements
}
# C2PA ingredient relationships: inputTo is content given to a model as input.
INGREDIENT_RELATIONSHIPS = ("parentOf", "componentOf", "inputTo")
SIG_ALG = "ML-DSA-65"      # NIST FIPS 204
HASH_ALG = "SHAKE-256"     # NIST FIPS 202

VALID = "valid"
INVALID = "invalid"
# Evidence needed to judge is absent: never reported as valid. INDETERMINATE
# is kept as an alias so existing callers keep working.
UNKNOWN = "unknown"
INDETERMINATE = UNKNOWN


# --- Hashing and canonical form (mirrors shared/crypto.js) -----------------

def shake256(data: bytes | str, output_bytes: int = 32) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.shake_256(data).hexdigest(output_bytes)


def _utf16_key(k: str) -> bytes:
    # JS Array.prototype.sort() orders strings by UTF-16 code units.
    return k.encode("utf-16-be", "surrogatepass")


def canonical_json(obj: Any) -> str:
    """Byte-for-byte mirror of canonicalJson() in shared/crypto.js.

    Records in this demo hold only strings, integers, booleans, null, lists
    and objects. Floats are refused because JS and Python print some of them
    differently, which would silently break cross-language verification.
    """
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, int):
        if abs(obj) > 2**53 - 1:
            raise ValueError("integer outside the JS safe range")
        return str(obj)
    if isinstance(obj, float):
        raise TypeError("floats are not allowed in signed records")
    if isinstance(obj, str):
        return json.dumps(obj, ensure_ascii=False)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(canonical_json(v) for v in obj) + "]"
    if isinstance(obj, dict):
        for k in obj:
            if not isinstance(k, str):
                raise TypeError("object keys must be strings")
        keys = sorted(obj, key=_utf16_key)
        return "{" + ",".join(
            json.dumps(k, ensure_ascii=False) + ":" + canonical_json(obj[k]) for k in keys
        ) + "}"
    raise TypeError(f"unsupported type in signed record: {type(obj).__name__}")


def content_hash(content: bytes) -> str:
    """Exact-bytes commitment (full 256-bit SHAKE-256).

    Deliberately NOT TIP's CNA-2 hashContent(): CNA-2 normalizes text so a
    published post still matches its registered draft (it lower-cases and
    drops punctuation, so 'balance=+100' and 'balance=-100' share a CNA-2
    hash). That is right for content matching and wrong for authorizing an
    action, where one changed character must change the commitment.
    """
    return shake256(content)


def tip_id(region: str, public_key_hex: str) -> str:
    """Same derivation as generateTIPID() in shared/crypto.js."""
    return f"tip://id/{region.upper()}-{shake256(public_key_hex)[:16]}"


def agent_id(public_key_hex: str) -> str:
    # Illustrative identifier only. A real agent namespace in TIP URIs would
    # be an RFC decision; this demo does not mint one.
    return f"tip-agent:{shake256(public_key_hex)[:16]}"


def key_fingerprint(public_key_hex: str) -> str:
    return shake256(public_key_hex)[:16]


# --- Keys and signed records ------------------------------------------------

class Signer:
    """An ML-DSA-65 key that signs records with TIP's signBody convention."""

    def __init__(self, private_key: MLDSA65PrivateKey):
        self._sk = private_key
        self.public_key_hex = private_key.public_key().public_bytes_raw().hex()

    @classmethod
    def generate(cls) -> "Signer":
        return cls(MLDSA65PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> "Signer":
        return cls(MLDSA65PrivateKey.from_seed_bytes(seed))

    def sign_message(self, message: bytes) -> bytes:
        """Raw ML-DSA-65 signature over `message`, for envelopes such as
        DSSE that define their own signing input."""
        return self._sk.sign(message)

    def sign_body(self, body: dict) -> dict:
        # The algorithm labels sit inside the signed body, so they cannot be
        # swapped or stripped without breaking the signature.
        body = {**body, "sig_alg": SIG_ALG, "hash_alg": HASH_ALG}
        digest = shake256(canonical_json(body))
        return {"body": body, "sig": self._sk.sign(digest.encode("ascii")).hex()}


def _verify_mldsa65(public_key_hex: str, message: bytes, sig_hex: str) -> bool:
    try:
        raw = bytes.fromhex(public_key_hex)
        if len(raw) != MLDSA65_PUBKEY_BYTES:
            return False
        MLDSA65PublicKey.from_public_bytes(raw).verify(bytes.fromhex(sig_hex), message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# Crypto agility: a verifier accepts only the algorithms listed here. A later
# migration (for example to SLH-DSA for long-lived root keys) adds an entry;
# old records keep verifying under their own label, and anything unlisted,
# missing or downgraded is refused.
SIGNATURE_VERIFIERS = {SIG_ALG: _verify_mldsa65}
ACCEPTED_HASH_ALGS = {HASH_ALG}


def verify_body(body: dict, sig_hex: str, public_key_hex: str) -> bool:
    if not isinstance(body, dict) or not isinstance(sig_hex, str) or not isinstance(public_key_hex, str):
        return False
    verifier = SIGNATURE_VERIFIERS.get(body.get("sig_alg"))
    if verifier is None or body.get("hash_alg") not in ACCEPTED_HASH_ALGS:
        return False
    try:
        digest = shake256(canonical_json(body))
    except (TypeError, ValueError):
        return False
    return verifier(public_key_hex, digest.encode("ascii"), sig_hex)


def record_id(record: dict) -> str:
    """Content address of a signed record: hash of its canonical body."""
    return shake256(canonical_json(record["body"]))


def _verify_record(record: Any, key_field: str) -> bool:
    if not isinstance(record, dict) or not isinstance(record.get("body"), dict):
        return False
    body = record["body"]
    key = body.get(key_field)
    if not isinstance(key, str) or not isinstance(record.get("sig"), str):
        return False
    return verify_body(body, record["sig"], key)


# --- Post-quantum encryption of stored content (KEM-DEM hybrid) -------------
#
# ML-KEM (FIPS 203) only establishes a shared secret; it encrypts nothing.
# Content is sealed for a recipient by encapsulating to their ML-KEM-768
# key, deriving an AES-256-GCM key with HKDF-SHA256 from the shared secret,
# and encrypting with AES-256-GCM. The header, including a hash of the KEM
# ciphertext and the caller's context (for example site and resource), is
# both bound into the derived key and authenticated as associated data.

KEM_ALG = "ML-KEM-768"
KDF_ALG = "HKDF-SHA256"
AEAD_ALG = "AES-256-GCM"
SEAL_HEADER_FIELDS = ("kem_alg", "kdf", "aead", "key_id", "context", "kem_ciphertext_hash")


def kem_key_id(public_key: bytes) -> str:
    return shake256(public_key.hex())[:16]


def _seal_header(key_id: str, context: str, kem_ciphertext: bytes) -> dict:
    return {"kem_alg": KEM_ALG, "kdf": KDF_ALG, "aead": AEAD_ALG, "key_id": key_id,
            "context": context, "kem_ciphertext_hash": shake256(kem_ciphertext)}


def _seal_key(shared_secret: bytes, header: dict) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"tip-agentic-provenance/pq-seal/v1|" + canonical_json(header).encode("utf-8")
                ).derive(shared_secret)


def pq_seal(recipient_public_key: bytes, plaintext: bytes, context: str) -> dict:
    """Encrypt `plaintext` so only the holder of the ML-KEM-768 private key
    for `recipient_public_key` can read it."""
    shared_secret, kem_ciphertext = MLKEM768PublicKey.from_public_bytes(recipient_public_key).encapsulate()
    header = _seal_header(kem_key_id(recipient_public_key), context, kem_ciphertext)
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(_seal_key(shared_secret, header)).encrypt(
        nonce, plaintext, canonical_json(header).encode("utf-8"))
    return {**{k: header[k] for k in SEAL_HEADER_FIELDS if k != "kem_ciphertext_hash"},
            "kem_ciphertext": kem_ciphertext.hex(), "nonce": nonce.hex(), "ciphertext": ciphertext.hex()}


def pq_open(recipient_private_key: MLKEM768PrivateKey, envelope: dict, context: str) -> bytes:
    """Decrypt a sealed envelope. Raises ValueError for another recipient,
    algorithm or context, and InvalidTag for any change to the ciphertext."""
    public = recipient_private_key.public_key().public_bytes_raw()
    if (envelope.get("kem_alg"), envelope.get("kdf"), envelope.get("aead")) != (KEM_ALG, KDF_ALG, AEAD_ALG):
        raise ValueError("unsupported sealing algorithms")
    if envelope.get("key_id") != kem_key_id(public):
        raise ValueError("sealed for a different recipient key")
    if envelope.get("context") != context:
        raise ValueError("sealed for a different context")
    kem_ciphertext = bytes.fromhex(envelope["kem_ciphertext"])
    header = _seal_header(envelope["key_id"], context, kem_ciphertext)
    key = _seal_key(recipient_private_key.decapsulate(kem_ciphertext), header)
    return AESGCM(key).decrypt(bytes.fromhex(envelope["nonce"]), bytes.fromhex(envelope["ciphertext"]),
                               canonical_json(header).encode("utf-8"))


def envelope_hash(envelope: dict) -> str:
    return shake256(canonical_json(envelope))


def check_sealed(receipt: dict, envelope: dict, recipient_private_key: MLKEM768PrivateKey) -> bool:
    """Recipient's check: this envelope is the one the Receipt names, and it
    opens to exactly the content the Receipt committed."""
    rb = receipt["body"]
    sealed = rb.get("sealed")
    if not isinstance(sealed, dict) or sealed.get("ciphertext_hash") != envelope_hash(envelope):
        return False
    plaintext = pq_open(recipient_private_key, envelope, envelope.get("context"))
    return content_hash(plaintext) == rb.get("after_hash")


# --- Identity directory (stand-in for TIP identity records) ----------------

# Caps on what one issuer can put in the revocation registry.
MAX_REVOCATION_BYTES = 16384  # an ML-DSA-65 revocation is about 11 KB of JSON
MAX_REVOCATIONS_PER_ISSUER = 1000


class IdentityDirectory:
    """Maps TIP-IDs to their registered public keys.

    In production this lookup is the TIP identity record on the DAG. The
    demo keeps it in memory so the evidence flow can be shown offline.
    """

    def __init__(self) -> None:
        self._keys: dict[str, str] = {}
        # Every TIP-ID's keys, oldest first, each with the period it was in
        # effect: {"key", "from", "until"} (until None while current).
        self._key_history: dict[str, list[dict]] = {}
        self._agent_records: dict[str, list[dict]] = {}
        self._revocations: dict[str, tuple[dict, int]] = {}
        self._revocation_counts: dict[str, int] = {}
        self._roles: dict[str, str] = {}
        self._stops: dict[str, tuple[dict, int]] = {}
        self._deadlines: dict[str, tuple[dict, int]] = {}
        # Each site's published receipt keys, oldest first, with the period
        # each key was the site's key: {"key", "published_from", "published_until"}.
        self._site_keys: dict[str, list[dict]] = {}
        # False when this copy holds identity keys but not the revocation
        # registry, so it cannot show that nothing was revoked.
        self.registry_available = True
        # Item 18 (1.12): ledger reads for interim device records
        # (interim_devices.DeviceLedger), so a verifier can check a TIP
        # Approval's device chain; None leaves it not_checked.
        self.approval_devices = None

    def without_registry(self) -> "IdentityDirectory":
        """A copy with identity keys only, as a verifier holding an identity
        snapshot but no revocation registry would have."""
        snapshot = copy.deepcopy(self)
        snapshot._revocations = {}
        snapshot._stops = {}
        snapshot._deadlines = {}
        snapshot.registry_available = False
        return snapshot

    def publish_revocation(self, record: dict, at_ms: int, mandates: Iterable[dict] = ()) -> str | None:
        """Accept a signed revocation into the trusted registry.

        The registry, not the submitter, decides which revocations exist, so
        an agent cannot escape one by leaving it out of its request. The first
        publication time is kept: a revocation takes effect at the later of
        its declared time and that publication time, so a back-dated
        revocation cannot rewrite earlier history. In production this is a
        TIP transaction ordered by the DAG; here it is an in-memory stand-in.

        Only a known issuer can publish, and each issuer is capped, so nobody
        can fill the registry. A TIP-ID issuer must sign with the key
        registered for it at `at_ms`, as publish_stop requires. An agent
        issuer must be named by its own key and either hold a registered
        Agent Record or be a delegate, down the signed `mandates` presented
        with the revocation, of a registered TIP-ID. Records over MAX_REVOCATION_BYTES and issuers
        past MAX_REVOCATIONS_PER_ISSUER are refused.
        """
        if not _verify_record(record, "issuer_key"):
            return None
        body = record["body"]
        if (body.get("schema") != SCHEMA or body.get("type") != "revocation"
                or not isinstance(body.get("target"), str) or not _amount(body.get("revoked_at"))
                or not _amount(at_ms)):
            return None
        rid = record_id(record)
        if rid in self._revocations:
            return rid
        if len(canonical_json(record).encode()) > MAX_REVOCATION_BYTES:
            return None
        issuer, key = body.get("issuer"), body.get("issuer_key")
        if not isinstance(issuer, str) or not isinstance(key, str):
            return None
        if issuer.startswith("tip://id/"):
            if self.key_valid_at(issuer, key, at_ms) is not True:
                return None
        elif issuer == agent_id(key):
            if self.agent_record_at(key, at_ms) is None and key not in self._delegated_keys(mandates, at_ms):
                return None
        else:
            return None
        if self._revocation_counts.get(issuer, 0) >= MAX_REVOCATIONS_PER_ISSUER:
            return None
        self._revocation_counts[issuer] = self._revocation_counts.get(issuer, 0) + 1
        self._revocations[rid] = (copy.deepcopy(record), at_ms)
        return rid

    def _delegated_keys(self, mandates: Iterable[dict], at_ms: int) -> set[str]:
        """Agent keys that a registered TIP-ID delegated to, directly or down a
        chain of signed Mandates, as of `at_ms`. Self-made keys with
        self-signed Mandates are not included, so a fresh key cannot vouch
        for itself.

        A Mandate counts as proof only while it is in force at `at_ms`: inside
        its not_before/expires_at window, not revoked by a published
        revocation signed by its issuer or by an issuer above it, not ended by
        its principal's Stop All, and with the principal's TIP-ID not revoked.
        An expired, revoked or stopped Mandate cannot be used to publish
        revocations.
        """
        signed = [m for m in mandates if isinstance(m, dict) and isinstance(m.get("body"), dict)
                  and m["body"].get("schema") == SCHEMA and m["body"].get("type") == "delegation"
                  and isinstance(m["body"].get("issuer_key"), str)
                  and isinstance(m["body"].get("subject_key"), str)
                  and _amount(m["body"].get("not_before")) and _amount(m["body"].get("expires_at"))
                  and m["body"]["not_before"] <= at_ms < m["body"]["expires_at"]
                  and _verify_record(m, "issuer_key")]
        # Published revocations in effect at at_ms: target -> signing keys.
        revoked_by: dict[str, set[str]] = {}
        for record, published_at in self._revocations.values():
            r = record["body"]
            if _amount(r.get("revoked_at")) and max(r["revoked_at"], published_at) <= at_ms:
                revoked_by.setdefault(r.get("target"), set()).add(r.get("issuer_key"))

        def revoked(m: dict, above: set[str]) -> bool:
            return bool(revoked_by.get(record_id(m), set()) & above)

        # Each delegated key remembers the keys above it, so a revocation by
        # any issuer up the chain ends the links below it.
        above_of: dict[str, set[str]] = {}
        for m in signed:
            b = m["body"]
            issuer = str(b.get("issuer", ""))
            if not issuer.startswith("tip://id/"):
                continue
            if self.key_valid_at(issuer, b["issuer_key"], at_ms) is not True:
                continue
            gone = self.identity_revoked_at(issuer)
            if gone is not None and gone <= at_ms:
                continue
            issued = b.get("issued_at", b["not_before"])
            if self.stop_in_effect(issuer, at_ms, issued if _amount(issued) else None) is not None:
                continue
            above = {b["issuer_key"]}
            if revoked(m, above):
                continue
            above_of.setdefault(b["subject_key"], above)
        grew = True
        while grew:
            grew = False
            for m in signed:
                b = m["body"]
                if b["issuer_key"] in above_of and b["subject_key"] not in above_of:
                    above = above_of[b["issuer_key"]] | {b["issuer_key"]}
                    if revoked(m, above):
                        continue
                    above_of[b["subject_key"]] = above
                    grew = True
        return set(above_of)

    def publish_stop(self, record: dict, at_ms: int) -> str | None:
        """Accept a principal's signed Stop All record.

        The record must be signed by the key registered for the principal's
        TIP-ID. As with revocations, the first publication time is kept and
        the record takes effect at max(declared time, publication time), so a
        back-dated stop cannot rewrite what was decided earlier. There is no
        resume record: a stop ends every Mandate issued before it for good,
        and the principal signs new Mandates afterward (TIP for AI Agents
        1.11, Section 23.2, item 17). A stop is often pressed because a key or
        device may be stolen, and that same key could sign a resume.
        """
        if not _verify_record(record, "issuer_key"):
            return None
        body = record["body"]
        issuer = body.get("issuer")
        if (body.get("schema") != SCHEMA or body.get("type") != "stop_all"
                or not isinstance(issuer, str) or not issuer.startswith("tip://id/")
                or not _amount(body.get("declared_at")) or not _amount(at_ms)
                or self.key_valid_at(issuer, body.get("issuer_key"), at_ms) is not True):
            return None
        rid = record_id(record)
        self._stops.setdefault(rid, (copy.deepcopy(record), at_ms))
        return rid

    def publish_deadline(self, record: dict, at_ms: int) -> str | None:
        """Accept a site's signed deadline (for example results publication).
        It must be signed by the key registered for the site's TIP-ID and takes
        effect at max(declared time, first publication), so a deadline cannot
        be back-dated over actions already taken."""
        if not _verify_record(record, "issuer_key"):
            return None
        body = record["body"]
        scope = body.get("scope")
        if (body.get("schema") != SCHEMA or body.get("type") != "deadline"
                or not isinstance(body.get("issuer"), str) or not _amount(at_ms)
                or self.key_valid_at(body["issuer"], body.get("issuer_key"), at_ms) is not True
                or self.role_of(body["issuer"]) not in (None, "site")
                or not isinstance(scope, dict) or not isinstance(scope.get("actions"), list)
                or not isinstance(scope.get("resources"), list)
                or not _amount(body.get("declared_at")) or not _amount(at_ms)):
            return None
        rid = record_id(record)
        self._deadlines.setdefault(rid, (copy.deepcopy(record), at_ms))
        return rid

    def deadline_in_effect(self, site: str, action: str, resource: str, at_ms: int) -> tuple[str, int] | None:
        """The earliest deadline of `site` covering this action and resource
        that is in effect at `at_ms`, as (record id, effective time)."""
        found = None
        for rid, (record, published_at) in self._deadlines.items():
            body = record["body"]
            effective = max(body["declared_at"], published_at)
            if body["issuer"] == site and effective <= at_ms and _scope_allows(body["scope"], action, resource):
                if found is None or effective < found[1]:
                    found = (rid, effective)
        return found

    def stop_in_effect(self, principal: str, at_ms: int,
                       issued_at: int | None = None) -> tuple[str, int] | None:
        """The principal's Stop All that ends a Mandate chain at `at_ms`, as
        (record id, effective time), or None.

        A stop in effect at `at_ms` ends every Mandate issued at or before its
        effective time, for good. `issued_at` is the earliest issue time in
        the chain; a chain issued entirely after the stop is new authority
        and is not affected. Without `issued_at` every stop in effect counts.
        """
        found = None
        for rid, (record, published_at) in self._stops.items():
            body = record["body"]
            if body["issuer"] != principal or body["type"] != "stop_all":
                continue
            effective = max(body["declared_at"], published_at)
            if effective > at_ms:
                continue
            if issued_at is not None and issued_at > effective:
                continue
            if found is None or effective > found[1]:
                found = (rid, effective)
        return found

    def published_revocations(self) -> list[dict]:
        return [copy.deepcopy(record) for record, _ in self._revocations.values()]

    def revocation_published_at(self, rid: str) -> int | None:
        entry = self._revocations.get(rid)
        return None if entry is None else entry[1]

    def register(self, tip_identity: str, public_key_hex: str, role: str | None = None,
                 valid_from: int | None = None) -> None:
        """Register a TIP-ID's key. `role` ("principal", "site" or "person")
        is optional for compatibility; once given it cannot change. A site
        registered with role "site" publishes this key as its receipt key.

        Keys are never replaced in place. The first key is in effect from
        `valid_from` (0 when omitted). A different key later is a key change:
        it needs `valid_from`, later than the current key's start, and ends
        the current key at that time. Each signature is then judged by the key
        in effect when it was made (TIP for AI Agents 1.11, Section 23.2,
        item 15), so records signed before a key change keep verifying."""
        history = self._key_history.get(tip_identity)
        if history and history[-1]["key"] != public_key_hex and role != "site":
            if valid_from is None or not _amount(valid_from):
                raise ValueError("a key change needs the time it takes effect (valid_from)")
            if valid_from <= history[-1]["from"]:
                raise ValueError("a key change must move forward in time")
        if role is not None:
            if role not in IDENTITY_ROLES:
                raise ValueError(f"unknown identity role {role!r}")
            if self._roles.get(tip_identity, role) != role:
                raise ValueError("identity is already registered with a different role")
            self._roles[tip_identity] = role
        if role == "site":
            site_history = self._site_keys.get(tip_identity)
            if not site_history:
                self.publish_site_key(tip_identity, public_key_hex, 0)
            elif site_history[-1]["key"] != public_key_hex:
                raise ValueError("rotate a site key with publish_site_key, which records when")
        if not history:
            start = 0 if valid_from is None else valid_from
            if not _amount(start):
                raise ValueError("valid_from must be a time in ms")
            self._key_history[tip_identity] = [{"key": public_key_hex, "from": start, "until": None}]
        elif history[-1]["key"] != public_key_hex:
            history[-1]["until"] = valid_from
            history.append({"key": public_key_hex, "from": valid_from, "until": None})
        self._keys[tip_identity] = public_key_hex

    def key_history(self, tip_identity: str) -> list[dict]:
        """A TIP-ID's keys, oldest first, with the period each was in effect."""
        return copy.deepcopy(self._key_history.get(tip_identity, []))

    def role_of(self, tip_identity: str) -> str | None:
        return self._roles.get(tip_identity)

    def publish_site_key(self, site: str, public_key_hex: str, published_from: int | None) -> None:
        """Publish a site's receipt key from a time on. Publishing a new key
        ends the previous one at that time (rotation); earlier receipts keep
        verifying under the key that was published when they were signed."""
        if self._roles.get(site, "site") != "site":
            raise ValueError("only a site identity can publish a receipt key")
        history = self._site_keys.setdefault(site, [])
        if published_from is None or not _amount(published_from):
            raise ValueError("a published site key needs a start time")
        if history and published_from <= history[-1]["published_from"]:
            raise ValueError("a site key rotation must move forward in time")
        if history:
            history[-1]["published_until"] = published_from
        history.append({"key": public_key_hex, "published_from": published_from, "published_until": None})
        self._roles[site] = "site"
        self._keys[site] = public_key_hex
        keys = self._key_history.setdefault(site, [])
        if keys and keys[-1]["key"] != public_key_hex:
            keys[-1]["until"] = published_from
        if not keys or keys[-1]["key"] != public_key_hex:
            keys.append({"key": public_key_hex, "from": published_from, "until": None})

    def site_key_history(self, site: str) -> list[dict]:
        return copy.deepcopy(self._site_keys.get(site, []))

    def register_agent(self, record: dict) -> str:
        """Accept a principal-signed Agent Record into the local trusted registry.

        This is an in-memory stand-in for enrolment, not remote attestation or
        a new TIP transaction. Keep history so later registration does not
        rewrite verification of earlier actions.
        """
        body = record.get("body", {})
        if (body.get("schema") != SCHEMA or body.get("type") != "agent_record"
                or not _amount(body.get("registered_at"))
                or self.key_valid_at(body.get("principal"), body.get("principal_key"),
                                     body["registered_at"]) is not True
                or not _verify_record(record, "principal_key")
                or not isinstance(body.get("agent_key"), str)
                or body.get("agent") != agent_id(body["agent_key"])
                or not _valid_runtime_hashes({k: body.get(k) for k in RUNTIME_HASH_FIELDS})
                or not _amount(body.get("registered_at"))):
            raise ValueError("invalid or unauthorized Agent Record")
        history = self._agent_records.get(body["agent_key"], [])
        rid = record_id(record)
        if history:
            previous = history[-1]["body"]
            if previous["principal"] != body["principal"]:
                raise ValueError("Agent Record principal cannot be replaced")
            if rid == record_id(history[-1]):
                return rid
            if body["registered_at"] <= previous["registered_at"]:
                raise ValueError("Agent Record registration must move forward in time")
        self._agent_records.setdefault(body["agent_key"], []).append(copy.deepcopy(record))
        return rid

    def agent_record_at(self, key: str, at_ms: int) -> dict | None:
        for record in reversed(self._agent_records.get(key, [])):
            if record["body"]["registered_at"] <= at_ms:
                return copy.deepcopy(record)
        return None

    def key_for(self, tip_identity: str) -> str | None:
        return self._keys.get(tip_identity)

    def key_valid_at(self, tip_identity: str, key: str, at_ms: int) -> bool | None:
        """Was `key` this TIP-ID's key at `at_ms`? None when the identity is
        unknown. Answered from the dated key history, so a key counts only
        inside its own period."""
        history = self._key_history.get(tip_identity)
        if not history:
            current = self.key_for(tip_identity)
            return None if current is None else current == key
        return any(r["key"] == key and r["from"] <= at_ms and (r["until"] is None or at_ms < r["until"])
                   for r in history)

    def registry_check(self) -> dict | None:
        """What a node-backed copy can say about how it was read (see
        TipNodeDirectory). The in-memory copy reads no nodes: None."""
        return None

    def disputed(self, tip_identity: str) -> list[dict]:
        """Unverified refusals about this TIP-ID that still stop its chains
        (item 6). The in-memory copy has none; TipNodeDirectory keeps them."""
        return []

    def dissent(self) -> list[dict]:
        return []

    def identity_inactive(self, tip_identity: str) -> bool:
        return False

    def identity_revoked_at(self, tip_identity: str) -> int | None:
        """When the TIP-ID itself was revoked on TIP, or None. The in-memory
        copy has no TIP-ID revocations; a node-backed directory does."""
        return None


def check_site_key(directory: IdentityDirectory, site: Any, key: Any, at_ms: Any) -> "Authority":
    """Was `key` the published receipt key of `site` at `at_ms`?

    Identities registered without a role and without published site keys keep
    the earlier rule (the registered key) for compatibility.
    """
    if not isinstance(site, str) or not isinstance(key, str):
        return Authority(INVALID, "names no site or key")
    role = directory.role_of(site)
    if role is not None and role != "site":
        return Authority(INVALID, f"signed by {site}, which is registered as a {role}, not a site")
    history = directory.site_key_history(site)
    if history:
        if not _amount(at_ms):
            return Authority(INVALID, "has no valid time to check the site key against")
        for entry in history:
            if entry["key"] == key:
                until = entry["published_until"]
                if entry["published_from"] <= at_ms and (until is None or at_ms < until):
                    return Authority(VALID)
                return Authority(INVALID, f"signed by a key that was not the site's published key at {at_ms}")
        return Authority(INVALID, "not signed by the site's published key")
    registered = directory.key_for(site)
    if registered is None:
        return Authority(UNKNOWN, f"no TIP identity record for site {site}")
    if registered != key:
        return Authority(INVALID, "not signed by the site's registered key")
    return Authority(VALID)


# --- Mandate scopes -----------------------------------------------------------------

def _plain_resource(resource: str) -> bool:
    # Dot segments, percent-encoding and backslashes could make a string that
    # starts with ".../docs/" resolve outside it; refuse them instead of guessing.
    if "%" in resource or "\\" in resource:
        return False
    path = resource.split("?", 1)[0].split("#", 1)[0]
    return not any(segment in (".", "..") for segment in path.split("/"))


def _resource_matches(resource: str, prefix: str) -> bool:
    # Exact match, or a prefix ending in "/" so ".../docs/" never matches ".../docs-evil".
    if not isinstance(resource, str) or not _plain_resource(resource):
        return False
    return resource == prefix or (prefix.endswith("/") and resource.startswith(prefix))


def _scope_allows(scope: dict, action: str, resource: str) -> bool:
    return action in scope.get("actions", []) and any(
        _resource_matches(resource, p) for p in scope.get("resources", [])
    )


def _scope_within(child: dict, parent: dict) -> bool:
    if not set(child.get("actions", [])) <= set(parent.get("actions", [])):
        return False
    return all(
        any(_resource_matches(r, p) for p in parent.get("resources", []))
        for r in child.get("resources", [])
    )


def make_scope(actions: Iterable[str], resources: Iterable[str]) -> dict:
    actions = sorted(set(actions))
    for a in actions:
        if a not in ACTIONS:
            raise ValueError(f"unknown action {a!r}")
    return {"actions": actions, "resources": sorted(set(resources))}


# --- Record builders -------------------------------------------------------

RUNTIME_HASH_FIELDS = ("code_hash", "model_hash", "prompt_hash")


def _valid_runtime_hashes(hashes) -> bool:
    return (isinstance(hashes, dict) and set(hashes) == set(RUNTIME_HASH_FIELDS)
            and all(isinstance(value, str) and len(value) == 64
                    and all(c in "0123456789abcdef" for c in value) for value in hashes.values()))


def issue_agent_record(principal: Signer, principal_identity: str, agent_key: str,
                       code_hash: str, model_hash: str, prompt_hash: str, registered_at: int) -> dict:
    """Principal-signed registration of declared code/model/prompt commitments."""
    hashes = dict(zip(RUNTIME_HASH_FIELDS, (code_hash, model_hash, prompt_hash)))
    if not _valid_runtime_hashes(hashes):
        raise ValueError("Agent Record requires three full SHAKE-256 digests")
    return principal.sign_body({"schema": SCHEMA, "type": "agent_record",
        "principal": principal_identity, "principal_key": principal.public_key_hex,
        "agent": agent_id(agent_key), "agent_key": agent_key,
        **hashes, "registered_at": registered_at})


def check_agent_record(body: dict, directory: IdentityDirectory, principal: str, at_ms: int) -> Authority:
    enrolled = directory.agent_record_at(body["agent_key"], at_ms)
    if enrolled is None:
        if "agent_record" in body or "runtime_hashes" in body:
            return Authority(INDETERMINATE, "Agent Record is not registered")
        return Authority(VALID)  # backwards-compatible, unenrolled example agents
    registration = enrolled["body"]
    if (registration["principal"] != principal
            or directory.key_valid_at(principal, registration["principal_key"], at_ms) is not True
            or not _verify_record(enrolled, "principal_key")):
        return Authority(INVALID, "Agent Record principal does not match the root Mandate")
    if body.get("agent_record") != record_id(enrolled):
        return Authority(INVALID, "Action Request does not reference the current Agent Record")
    hashes = body.get("runtime_hashes")
    if not _valid_runtime_hashes(hashes) or any(hashes[k] != registration[k] for k in RUNTIME_HASH_FIELDS):
        return Authority(INVALID, "runtime hashes differ from the registered Agent Record")
    return Authority(VALID)


def issue_delegation(
    issuer: Signer,
    issuer_identity: str,
    subject_key_hex: str,
    scope: dict,
    not_before: int,
    expires_at: int,
    parent: str | None = None,
    issued_at: int | None = None,
    budget: dict | None = None,
    exposure: dict | None = None,
    approval_required: list[str] | None = None,
    purpose: str | None = None,
    profile_fields: dict | None = None,
) -> dict:
    """Sign a Mandate authorizing an agent key (wire type remains delegation).

    `exposure` = {id, purpose, max_subjects} caps how many distinct data
    subjects (for example patients) all agents acting for the principal may
    touch together under this purpose. Sub-Mandates can only narrow it.
    `approval_required` lists actions that also need a separately signed
    human approval; sub-Mandates may add actions to it, never remove them.
    `purpose` states what the permission is for; every request under it must
    name the same purpose, and sub-Mandates cannot change it.
    """
    return issuer.sign_body({
        "schema": SCHEMA,
        "type": "delegation",
        "issuer": issuer_identity,
        "issuer_key": issuer.public_key_hex,
        "subject": agent_id(subject_key_hex),
        "subject_key": subject_key_hex,
        "scope": scope,
        "not_before": not_before,
        "expires_at": expires_at,
        "parent": parent,
        "issued_at": not_before if issued_at is None else issued_at,
        "nonce": secrets.token_hex(16),
        **({"budget": copy.deepcopy(budget)} if budget is not None else {}),
        **({"exposure": copy.deepcopy(exposure)} if exposure is not None else {}),
        **({"approval_required": sorted(approval_required)} if approval_required is not None else {}),
        **({"purpose": purpose} if purpose is not None else {}),
        # Fields of the TIP for AI Agents interim profile (Section 23.2), such
        # as profile, issuer_epoch, max_depth, max_status_age and live; see
        # interim_profile.py. They are signed with the rest of the Mandate.
        **(copy.deepcopy(profile_fields) if profile_fields else {}),
    })


def issue_revocation(issuer: Signer, issuer_identity: str, target: str, revoked_at: int) -> dict:
    return issuer.sign_body({
        "schema": SCHEMA,
        "type": "revocation",
        "issuer": issuer_identity,
        "issuer_key": issuer.public_key_hex,
        "target": target,
        "revoked_at": revoked_at,
    })


def issue_approval(approver: Signer, approver_identity: str, request: dict,
                   issued_at: int, expires_at: int) -> dict:
    """A person's signed approval of one exact Action Request, until expiry."""
    return approver.sign_body({"schema": SCHEMA, "type": "approval", "approver": approver_identity,
        "approver_key": approver.public_key_hex, "request": record_id(request),
        "issued_at": issued_at, "expires_at": expires_at})


def check_approval(approval: Any, request: dict, agent_keys: Iterable[str],
                   directory: IdentityDirectory, at_ms: int) -> "Authority":
    """Is `approval` a valid human approval of exactly this request at `at_ms`?"""
    if approval is None:
        return Authority(UNKNOWN, "approval record not provided")
    if not _verify_record(approval, "approver_key"):
        return Authority(INVALID, "approval signature invalid")
    a = approval["body"]
    approver = a.get("approver")
    if (a.get("schema") != SCHEMA or a.get("type") != "approval" or not isinstance(approver, str)
            or not _amount(a.get("issued_at")) or not _amount(a.get("expires_at"))):
        return Authority(INVALID, "malformed approval")
    # Like a root Mandate, the approver's key must be in effect both when the
    # approval was made and when it is used, so a retired key cannot back-date
    # a new approval into its old period.
    made = directory.key_valid_at(approver, a["approver_key"], a["issued_at"])
    used = directory.key_valid_at(approver, a["approver_key"], at_ms)
    if made is None or used is None:
        return Authority(UNKNOWN, f"no TIP identity record for approver {approver}")
    if not made or not used:
        return Authority(INVALID, "approval not signed by the approver's key in effect when it was made and used")
    role = directory.role_of(approver)
    if role not in (None, "person"):
        return Authority(INVALID, f"approver is registered as a {role}, not a person")
    if a.get("request") != record_id(request):
        return Authority(INVALID, "approval is for a different request")
    if not a["issued_at"] <= at_ms < a["expires_at"]:
        return Authority(INVALID, f"approval not valid at {at_ms}")
    body = request["body"]
    if a["approver_key"] in set(agent_keys) | {body.get("agent_key")} or approver == body.get("agent"):
        return Authority(INVALID, "an agent cannot approve its own action")
    return Authority(VALID)


def issue_deadline(site: Signer, site_identity: str, scope: dict, declared_at: int) -> dict:
    """A site's signed deadline: after it, actions in `scope` need a separately
    signed approval by a person (for example grade changes after results)."""
    return site.sign_body({"schema": SCHEMA, "type": "deadline", "issuer": site_identity,
        "issuer_key": site.public_key_hex, "scope": scope, "declared_at": declared_at})


def issue_stop_all(principal: Signer, principal_identity: str, declared_at: int) -> dict:
    """A principal's signed instruction that every agent acting for it stops."""
    return principal.sign_body({"schema": SCHEMA, "type": "stop_all", "issuer": principal_identity,
        "issuer_key": principal.public_key_hex, "declared_at": declared_at, "nonce": secrets.token_hex(16)})


def action_binding(request: dict) -> str:
    """What a TIP Approval and an idempotency key lock: the action, not the
    signed request. The site (audience), action, resource, body hash, the
    Mandate chain, the purpose and the text the person saw. The nonce, issue
    time and the agent's signature are not part of it, so a retry after a
    refusal before the final step can carry a new nonce and signature."""
    b = request.get("body", {}) if isinstance(request, dict) else {}
    return shake256(canonical_json({
        "audience": b.get("audience"), "action": b.get("action"), "resource": b.get("resource"),
        "content_hash": b.get("content_hash"), "chain": list(b.get("chain") or []),
        "purpose": b.get("purpose"),
        "display": {"action": b.get("action"), "resource": b.get("resource")}}))


def make_request(
    agent: Signer,
    chain: list[str],
    action: str,
    resource: str,
    issued_at: int,
    content: bytes | None = None,
    base: bytes | None = None,
    nonce: str | None = None,
    spend: dict | None = None,
    inputs: list[dict] | None = None,
    agent_record: dict | None = None,
    runtime_hashes: dict | None = None,
    audience: str | None = None,
    purpose: str | None = None,
    ingredients: list[dict] | None = None,
    digital_source_type: str | None = None,
    origin_code: str | None = None,
    retention: dict | None = None,
    claimed_at: int | None = None,
    reissue_of: str | None = None,
    run_ref: dict | None = None,
    idempotency_key: str | None = None,
) -> dict:
    """Sign an Action Request committing to the exact intended action.

    `audience` names the receiving site's TIP-ID, so the same signed request
    cannot be replayed at a different site. `ingredients` lists fingerprints
    of content the agent read (see `ingredient`), like C2PA ingredients;
    `digital_source_type` and `origin_code` declare how the output was made.
    These are separate from `inputs`, which name upstream Receipts.
    """
    return agent.sign_body({
        "schema": SCHEMA,
        "type": "action",
        "agent": agent_id(agent.public_key_hex),
        "agent_key": agent.public_key_hex,
        **({"audience": audience} if audience is not None else {}),
        **({"purpose": purpose} if purpose is not None else {}),
        **({"run_ref": copy.deepcopy(run_ref)} if run_ref is not None else {}),
        **({"idempotency_key": idempotency_key} if idempotency_key is not None else {}),
        "chain": list(chain),
        "action": action,
        "resource": resource,
        "content_hash": None if content is None else content_hash(content),
        "base_hash": None if base is None else content_hash(base),
        "nonce": nonce or secrets.token_hex(16),
        "issued_at": issued_at,
        **({"spend": copy.deepcopy(spend)} if spend is not None else {}),
        **({"inputs": copy.deepcopy(inputs)} if inputs is not None else {}),
        **({"ingredients": copy.deepcopy(ingredients)} if ingredients is not None else {}),
        **({"digital_source_type": digital_source_type} if digital_source_type is not None else {}),
        **({"origin_code": origin_code} if origin_code is not None else {}),
        **({"retention": copy.deepcopy(retention)} if retention is not None else {}),
        **({"claimed_at": claimed_at} if claimed_at is not None else {}),
        **({"reissue_of": reissue_of} if reissue_of is not None else {}),
        **({"agent_record": record_id(agent_record),
            "runtime_hashes": copy.deepcopy(runtime_hashes) if runtime_hashes is not None else
                {k: agent_record["body"][k] for k in RUNTIME_HASH_FIELDS}} if agent_record is not None else
           ({"runtime_hashes": copy.deepcopy(runtime_hashes)} if runtime_hashes is not None else {})),
    })


def ingredient(content: bytes, relationship: str = "inputTo") -> dict:
    """Fingerprint of content an agent read: an {alg, hash} pair over the
    exact bytes, plus the C2PA ingredient relationship."""
    if relationship not in INGREDIENT_RELATIONSHIPS:
        raise ValueError(f"unknown ingredient relationship {relationship!r}")
    return {"alg": HASH_ALG, "hash": content_hash(content), "relationship": relationship}


def _valid_ingredients(items) -> bool:
    if not isinstance(items, list) or len(items) > MAX_LINEAGE_RECEIPTS:
        return False
    seen = set()
    for item in items:
        if (not isinstance(item, dict) or set(item) != {"alg", "hash", "relationship"}
                or item["alg"] != HASH_ALG or item["relationship"] not in INGREDIENT_RELATIONSHIPS
                or not isinstance(item["hash"], str) or len(item["hash"]) != 64
                or any(c not in "0123456789abcdef" for c in item["hash"])):
            return False
        key = (item["hash"], item["relationship"])
        if key in seen:
            return False
        seen.add(key)
    return True


def declared_origin(body: dict) -> tuple[str | None, str | None, str]:
    """(digital_source_type, origin_code, error) declared by a request.
    A source type fixes the Origin Code; a stated code must agree with it."""
    dst, code = body.get("digital_source_type"), body.get("origin_code")
    if dst is not None:
        if dst not in DIGITAL_SOURCE_ORIGIN:
            return None, None, "unknown digital source type"
        if code is not None and code != DIGITAL_SOURCE_ORIGIN[dst]:
            return None, None, "origin code does not match the digital source type"
        return dst, DIGITAL_SOURCE_ORIGIN[dst], ""
    if code is not None and code not in ORIGIN_CODES:
        return None, None, "unknown origin code"
    return None, code, ""


PROVENANCE_FIELDS = ("ingredients", "digital_source_type", "origin_code")


# --- Authority check (used by the receiver and by independent verifiers) ---

def _well_formed_delegation(d: dict) -> bool:
    scope = d.get("scope")
    return (
        all(isinstance(d.get(k), str) for k in ("issuer", "issuer_key", "subject", "subject_key"))
        and all(isinstance(d.get(k), int) and not isinstance(d.get(k), bool) for k in ("not_before", "expires_at"))
        and isinstance(scope, dict)
        and isinstance(scope.get("actions"), list)
        and isinstance(scope.get("resources"), list)
        and all(isinstance(x, str) for x in scope["actions"] + scope["resources"])
    )


@dataclass
class Authority:
    status: str
    reason: str = ""
    principal: str | None = None
    issuers: list[str] = field(default_factory=list)
    scope: dict | None = None
    budget: dict | None = None
    root_budget: dict | None = None
    exposure: dict | None = None
    root_exposure: dict | None = None
    approval_required: list[str] = field(default_factory=list)
    agent_keys: list[str] = field(default_factory=list)
    purpose: str | None = None           # the root Mandate's stated purpose
    mandate_purpose: str | None = None   # set only when stated as `purpose`
    earliest_issued_at: int | None = None  # earliest issue time in the chain


def _amount(value) -> bool:
    return type(value) is int and 0 <= value <= 2**53 - 1


def _valid_exposure(exposure) -> bool:
    return (isinstance(exposure, dict)
            and set(exposure) == {"id", "purpose", "max_subjects"}
            and all(isinstance(exposure[k], str) and exposure[k] for k in ("id", "purpose"))
            and _amount(exposure["max_subjects"]) and exposure["max_subjects"] > 0)


def _valid_approval_required(actions) -> bool:
    return (isinstance(actions, list) and len(set(actions)) == len(actions)
            and all(isinstance(a, str) and a in ACTIONS for a in actions))


def _valid_budget(budget) -> bool:
    return (isinstance(budget, dict)
            and set(budget) == {"id", "unit", "total", "per_action"}
            and all(isinstance(budget[k], str) and budget[k] for k in ("id", "unit"))
            and _amount(budget["total"]) and _amount(budget["per_action"])
            and budget["per_action"] <= budget["total"])


def check_authority(
    request_body: dict,
    delegations: dict[str, dict],
    revocations: Iterable[dict],
    directory: IdentityDirectory,
    at_ms: int,
) -> Authority:
    chain = request_body.get("chain") or []
    if not isinstance(chain, list) or not chain or not all(isinstance(c, str) for c in chain):
        return Authority(INVALID, "no delegation chain presented")
    if len(chain) > MAX_CHAIN_DEPTH:
        return Authority(INVALID, f"delegation chain longer than {MAX_CHAIN_DEPTH}")
    if len(set(chain)) != len(chain):
        return Authority(INVALID, "delegation chain repeats a link (cycle)")

    bodies: list[dict] = []
    visited_keys: set[str] = set()
    for i, did in enumerate(chain):
        rec = delegations.get(did)
        if rec is None:
            return Authority(INDETERMINATE, f"delegation {did[:12]} not provided")
        if record_id(rec) != did:
            return Authority(INVALID, f"delegation {did[:12]} does not match its id")
        if not _verify_record(rec, "issuer_key"):
            return Authority(INVALID, f"delegation {did[:12]} signature invalid")
        d = rec["body"]
        if d.get("schema") != SCHEMA or d.get("type") != "delegation" or not _well_formed_delegation(d):
            return Authority(INVALID, f"record {did[:12]} is not a well-formed delegation")
        if d["subject"] != agent_id(d["subject_key"]):
            return Authority(INVALID, f"delegation {did[:12]} subject id does not match its key")
        if i == 0:
            if d.get("parent") is not None:
                return Authority(INVALID, "root delegation claims a parent")
            if not str(d["issuer"]).startswith("tip://id/"):
                return Authority(INVALID, "root issuer is not a TIP identity")
            # The root key must be the issuer's TIP key both when the Mandate
            # was issued and when the agent acts. After a key rotation, a
            # Mandate signed with the retired key stops authorizing new
            # actions (it cannot be back-dated past the rotation either), while
            # actions taken before the rotation still verify at their own time.
            issued = d.get("issued_at", d["not_before"])
            then = directory.key_valid_at(d["issuer"], d["issuer_key"], issued if _amount(issued) else at_ms)
            now_ok = directory.key_valid_at(d["issuer"], d["issuer_key"], at_ms)
            if then is None or now_ok is None:
                return Authority(INDETERMINATE, f"no TIP identity record for {d['issuer']}")
            if not then or not now_ok:
                return Authority(
                    INVALID,
                    f"root delegation not signed by the key registered for {d['issuer']}",
                )
            revoked_at = directory.identity_revoked_at(d["issuer"])
            if revoked_at is not None and revoked_at <= at_ms:
                return Authority(INVALID, f"principal TIP-ID {d['issuer']} was revoked at {revoked_at}")
        else:
            p = bodies[-1]
            if d.get("parent") != chain[i - 1]:
                return Authority(INVALID, f"delegation {did[:12]} does not point at its parent")
            if d["issuer"] != p["subject"] or d["issuer_key"] != p["subject_key"]:
                return Authority(INVALID, f"delegation {did[:12]} issued by a key that was never delegated to")
            if not _scope_within(d["scope"], p["scope"]):
                return Authority(INVALID, f"sub-delegation {did[:12]} is wider than its parent")
            if d["not_before"] < p["not_before"] or d["expires_at"] > p["expires_at"]:
                return Authority(INVALID, f"sub-delegation {did[:12]} outlives its parent")
        if not (d["not_before"] <= at_ms < d["expires_at"]):
            return Authority(INVALID, f"delegation {did[:12]} not valid at {at_ms}")
        if i == 0:
            visited_keys.add(d["issuer_key"])
        if d["subject_key"] in visited_keys:
            return Authority(INVALID, "Mandate chain revisits an identity key (cycle)")
        visited_keys.add(d["subject_key"])
        bodies.append(d)

    # A principal budget is signed into the root Mandate. Omission in a
    # sub-Mandate inherits it; an explicit child budget can only narrow it.
    root_budget = bodies[0].get("budget")
    budget = root_budget
    if "budget" in bodies[0] and not _valid_budget(budget):
        return Authority(INVALID, "malformed root Mandate budget")
    for child in bodies[1:]:
        if "budget" not in child:
            continue
        narrowed = child["budget"]
        if (budget is None or not _valid_budget(narrowed)
                or narrowed["id"] != budget["id"] or narrowed["unit"] != budget["unit"]
                or narrowed["total"] > budget["total"]
                or narrowed["per_action"] > budget["per_action"]):
            return Authority(INVALID, "sub-Mandate budget changes identity or widens its parent")
        budget = narrowed

    # The same rule for data exposure: the root Mandate sets how many distinct
    # data subjects all agents together may touch for one purpose.
    root_exposure = bodies[0].get("exposure")
    exposure = root_exposure
    if "exposure" in bodies[0] and not _valid_exposure(exposure):
        return Authority(INVALID, "malformed root Mandate exposure limit")
    for child in bodies[1:]:
        if "exposure" not in child:
            continue
        narrowed = child["exposure"]
        if (exposure is None or not _valid_exposure(narrowed)
                or narrowed["id"] != exposure["id"] or narrowed["purpose"] != exposure["purpose"]
                or narrowed["max_subjects"] > exposure["max_subjects"]):
            return Authority(INVALID, "sub-Mandate exposure limit changes identity or widens its parent")
        exposure = narrowed

    # Purpose belongs to the root Mandate. A sub-Mandate may repeat it but not
    # change it, and it must agree with a personal-data exposure purpose.
    mandate_purpose = bodies[0].get("purpose")
    if "purpose" in bodies[0] and not (isinstance(mandate_purpose, str) and mandate_purpose):
        return Authority(INVALID, "malformed root Mandate purpose")
    if mandate_purpose is not None and root_exposure is not None and root_exposure["purpose"] != mandate_purpose:
        return Authority(INVALID, "root Mandate purpose differs from its exposure purpose")
    if any("purpose" in child and child["purpose"] != mandate_purpose for child in bodies[1:]):
        return Authority(INVALID, "sub-Mandate cannot change the purpose")
    purpose = mandate_purpose if mandate_purpose is not None else (
        root_exposure["purpose"] if root_exposure is not None else None)

    # Actions that need a separate human approval: set by any link, inherited
    # when omitted, and never removed by a sub-Mandate.
    approval_required: set[str] = set()
    for link in bodies:
        if "approval_required" not in link:
            continue
        listed = link["approval_required"]
        if not _valid_approval_required(listed):
            return Authority(INVALID, "malformed Mandate approval requirement")
        if not approval_required <= set(listed):
            return Authority(INVALID, "sub-Mandate drops an approval requirement")
        approval_required = set(listed)

    leaf = bodies[-1]
    if leaf["subject"] != request_body.get("agent") or leaf["subject_key"] != request_body.get("agent_key"):
        return Authority(INVALID, "acting key is not the key the chain delegates to")
    if not _scope_allows(leaf["scope"], request_body.get("action"), request_body.get("resource")):
        return Authority(
            INVALID,
            f"'{request_body.get('action')}' on {request_body.get('resource')} is outside the delegated scope",
        )

    # A revocation counts only if correctly signed by the issuer of the revoked
    # link or of any link above it; unsigned or third-party revocations are ignored.
    # Revocations come from the trusted registry as well as the presenter, and
    # only registry-published ones count: an unpublished revocation cannot be
    # dated. Each takes effect at max(declared time, first publication time).
    position = {did: i for i, did in enumerate(chain)}
    candidates = {}
    for rv in list(revocations) + directory.published_revocations():
        if _verify_record(rv, "issuer_key"):
            candidates.setdefault(record_id(rv), rv)
    for rid, rv in candidates.items():
        published_at = directory.revocation_published_at(rid)
        if published_at is None:
            continue
        r = rv["body"]
        if r.get("type") != "revocation" or r.get("target") not in position:
            continue
        if not _amount(r.get("revoked_at")):
            continue
        upto = position[r["target"]]
        allowed = {(bodies[j]["issuer"], bodies[j]["issuer_key"]) for j in range(upto + 1)}
        if (r.get("issuer"), r.get("issuer_key")) not in allowed:
            continue
        effective = max(r["revoked_at"], published_at)
        if effective <= at_ms:
            return Authority(INVALID, f"delegation {r['target'][:12]} revoked at {effective}")

    return Authority(
        VALID,
        principal=bodies[0]["issuer"],
        issuers=[b["issuer"] for b in bodies],
        scope=leaf["scope"],
        budget=copy.deepcopy(budget),
        root_budget=copy.deepcopy(root_budget),
        exposure=copy.deepcopy(exposure),
        root_exposure=copy.deepcopy(root_exposure),
        approval_required=sorted(approval_required),
        agent_keys=[b["subject_key"] for b in bodies],
        purpose=purpose,
        mandate_purpose=mandate_purpose,
        earliest_issued_at=min(
            (b.get("issued_at", b["not_before"]) for b in bodies), default=None),
    )


# --- Append-only log (same construction as shared/merkle.js) ---------------

def _leaf_hash(data: str) -> str:
    return shake256("L" + data)


def _node_hash(left: str, right: str) -> str:
    return shake256("N" + left + right)


@dataclass(frozen=True, slots=True)
class _MerkleNode:
    size: int
    digest: str
    left: _MerkleNode | None = None
    right: _MerkleNode | None = None
    item: str | None = None


def _join(left: _MerkleNode, right: _MerkleNode) -> _MerkleNode:
    return _MerkleNode(left.size + right.size, _node_hash(left.digest, right.digest), left, right)


def _append_tree(root: _MerkleNode | None, leaf: _MerkleNode) -> _MerkleNode:
    if root is None:
        return leaf
    if root.size & (root.size - 1) == 0:
        return _join(root, leaf)
    return _join(root.left, _append_tree(root.right, leaf))


def _tree_proof(root: _MerkleNode | None, index: int) -> list[dict] | None:
    if root is None or not 0 <= index < root.size:
        return None
    proof = []
    while root.left is not None:
        if index < root.left.size:
            proof.append({"hash": root.right.digest, "position": "right"})
            root = root.left
        else:
            proof.append({"hash": root.left.digest, "position": "left"})
            index -= root.left.size
            root = root.right
    return proof[::-1]


class IncrementalMerkleLog(Sequence):
    """Cached TIP Merkle tree: O(log n) append/proof, O(1) current root.

    Immutable nodes share unchanged subtrees, so preparing a Receipt/Seal can
    fail without publishing a partial log. Odd subtrees promote unchanged,
    exactly as in shared/merkle.js. The live tree occupies O(n) memory.
    Bulk restoration is O(n); iteration/serialization is deliberately O(n).
    """

    def __init__(self, items=()):
        items = list(items)
        def build(start, size):
            if size == 0:
                return None
            if size == 1:
                return _MerkleNode(1, _leaf_hash(items[start]), item=items[start])
            split = 1 << ((size - 1).bit_length() - 1)
            return _join(build(start, split), build(start + split, size - split))
        self._root = build(0, len(items))

    @property
    def root(self):
        return self._root.digest if self._root else shake256("tip-merkle-empty-tree")

    def prepare_append(self, item):
        return _append_tree(self._root, _MerkleNode(1, _leaf_hash(item), item=item))

    def append(self, item):
        self.commit(self.prepare_append(item))

    def commit(self, prepared_root):
        """Publish a root returned by prepare_append, if it extends this log by one."""
        if prepared_root.size != len(self) + 1:
            raise ValueError("prepared root does not extend the current log by one")
        self._root = prepared_root

    def proof(self, index):
        return _tree_proof(self._root, index)

    def __len__(self):
        return self._root.size if self._root else 0

    def __getitem__(self, index):
        if isinstance(index, slice):
            return list(self)[index]
        if index < 0:
            index += len(self)
        if not 0 <= index < len(self):
            raise IndexError(index)
        node = self._root
        while node.left is not None:
            if index < node.left.size:
                node = node.left
            else:
                index -= node.left.size
                node = node.right
        return node.item

    def __iter__(self):
        stack = [self._root] if self._root else []
        while stack:
            node = stack.pop()
            if node.left is None:
                yield node.item
            else:
                stack.extend((node.right, node.left))

    def __eq__(self, other):
        if isinstance(other, IncrementalMerkleLog):
            return list(self) == list(other)
        return list(self) == other


def _levels(leaves: list[str]) -> list[list[str]]:
    if not leaves:
        return []
    levels = [list(leaves)]
    level = levels[0]
    while len(level) > 1:
        nxt = [_node_hash(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2 == 1:
            nxt.append(level[-1])  # odd node promoted, never duplicated
        levels.append(nxt)
        level = nxt
    return levels


def merkle_root(items: list[str]) -> str:
    if isinstance(items, IncrementalMerkleLog):
        return items.root
    if not items:
        return shake256("tip-merkle-empty-tree")
    return _levels([_leaf_hash(x) for x in items])[-1][0]


def merkle_proof(items: list[str], index: int) -> list[dict] | None:
    if isinstance(items, IncrementalMerkleLog):
        return items.proof(index)
    levels = _levels([_leaf_hash(x) for x in items])
    if not levels or not (0 <= index < len(levels[0])):
        return None
    proof, idx = [], index
    for level in levels[:-1]:
        if len(level) % 2 == 1 and idx == len(level) - 1:
            idx = len(level) // 2
            continue
        sib = idx + 1 if idx % 2 == 0 else idx - 1
        proof.append({"hash": level[sib], "position": "right" if idx % 2 == 0 else "left"})
        idx //= 2
    return proof


def _proof_sides(index: int, size: int) -> list[str] | None:
    """Sibling sides an inclusion proof must have for leaf `index` in a tree
    of `size` leaves, under TIP's construction (odd last node promoted)."""
    if type(index) is not int or type(size) is not int or not 0 <= index < size:
        return None
    sides, n = [], size
    while n > 1:
        if index % 2 == 1:
            sides.append("left")
        elif index + 1 < n:
            sides.append("right")
        index //= 2
        n = (n + 1) // 2
    return sides


def verify_merkle_proof_at(item: str, proof: Any, root: str, index: int, size: int) -> bool:
    """Inclusion proof bound to a log position: the path shape must be the one
    leaf `index` has in a log of `size`, so a receipt cannot claim one index
    while being proven at another."""
    sides = _proof_sides(index, size)
    if sides is None or not isinstance(proof, list) or len(proof) != len(sides):
        return False
    if any(not isinstance(step, dict) or step.get("position") != side for step, side in zip(proof, sides)):
        return False
    return verify_merkle_proof(item, proof, root)


def verify_merkle_proof(item: str, proof: Any, root: str) -> bool:
    if not isinstance(proof, list):
        return False
    h = _leaf_hash(item)
    for step in proof:
        if not isinstance(step, dict) or not isinstance(step.get("hash"), str):
            return False
        h = _node_hash(step["hash"], h) if step.get("position") == "left" else _node_hash(h, step["hash"])
    return h == root


# --- Retention by jurisdiction ----------------------------------------------

def add_months(at_ms: int, months: int) -> int:
    """Calendar months after `at_ms` (UTC), clamped to the end of a short month."""
    import calendar
    import datetime as _dt
    t = _dt.datetime.fromtimestamp(at_ms // 1000, tz=_dt.timezone.utc)
    month0 = t.month - 1 + months
    year, month = t.year + month0 // 12, month0 % 12 + 1
    day = min(t.day, calendar.monthrange(year, month)[1])
    return calendar.timegm(t.replace(year=year, month=month, day=day).timetuple()) * 1000 + at_ms % 1000


def _ist_midnight_ms(year: int, month: int, day: int) -> int:
    import datetime as _dt
    ist = _dt.timezone(_dt.timedelta(hours=5, minutes=30))
    return int(_dt.datetime(year, month, day, tzinfo=ist).timestamp() * 1000)


@dataclass(frozen=True)
class RetentionProfile:
    """A minimum retention rule. EXAMPLES ONLY: each figure comes from our
    research notes, is configurable, and must be checked against the
    official text before use. This is not legal advice."""
    name: str
    applies_to: tuple[str, ...]          # "content" (stored records) and/or "logs" (Receipts)
    min_months: int = 0                  # kept at least this long after the record or entry
    applies_from: int | None = None      # entries made before this time are not covered
    with_record: bool = False            # log entries about a record are kept while it exists
    basis: str = ""
    example: bool = True


RETENTION_PROFILES = {p.name: p for p in (
    RetentionProfile("eu-ai-act-high-risk-logs", ("logs",), min_months=6,
        basis="EU AI Act Art. 19(1) and 26(6): logs of high-risk systems kept at least six months; "
              "Annex III systems from 2 Dec 2027 (Reg. (EU) 2026/1744, secondary source)"),
    RetentionProfile("hipaa-documentation", ("content",), min_months=72,
        basis="45 CFR 164.316(b)(2)(i): required documentation kept 6 years from creation or last "
              "effective date; covers documentation, not all PHI"),
    RetentionProfile("india-dpdp-rules-2025", ("content", "logs"), min_months=12,
        applies_from=_ist_midnight_ms(2027, 5, 13),
        basis="DPDP Rules 2025 Rule 8(3), commencing 13 May 2027: personal data, traffic data and "
              "processing logs kept at least one year (law-firm summary; Gazette not read)"),
    RetentionProfile("ferpa-record-of-disclosures", ("logs",), with_record=True,
        basis="34 CFR 99.32(a): the record of each request and disclosure is kept with the education "
              "record as long as the record is maintained (eCFR not re-fetched)"),
)}


class RetentionError(ValueError):
    """An erasure that a retention profile does not yet allow."""


def _retention_problem(retention, now: int, current: dict | None) -> str:
    if (not isinstance(retention, dict) or set(retention) != {"profile", "retain_until"}
            or not _amount(retention.get("retain_until"))):
        return "malformed retention"
    profile = RETENTION_PROFILES.get(retention["profile"])
    if profile is None or "content" not in profile.applies_to:
        return "unknown content retention profile"
    if profile.applies_from is None or profile.applies_from <= now:
        floor = add_months(now, profile.min_months)
        if retention["retain_until"] < floor:
            return f"retain_until is earlier than the profile minimum ({floor})"
    if current is not None and retention["retain_until"] < current["retain_until"]:
        return "retention cannot be shortened"
    return ""


# --- Shared limits across sites (see shared_ledger.py) ---------------------

class LedgerUnavailable(ConnectionError):
    """The shared limit service cannot be reached."""


class LimitExceeded(Exception):
    """A shared limit has no room for the request; carries the ledger state."""

    def __init__(self, state: dict) -> None:
        super().__init__("shared limit exceeded")
        self.state = state


class _SharedRefusal(Exception):
    def __init__(self, reason: str, before: int | None = None) -> None:
        super().__init__(reason)
        self.reason, self.before = reason, before


def shared_limit_id(principal: str, kind: str, name: str) -> str:
    """Ledger name of a principal's shared limit: kind is budget or exposure."""
    if kind not in ("budget", "exposure"):
        raise ValueError("shared limits are budgets or exposure limits")
    return f"{principal}#{kind}#{name}"


# --- The receiving side: a website or API that agents act on ---------------

class SiteGateway:
    """Checks each Action Request against its Mandates before acting, then
    signs a Receipt for each decision and a log Seal (wire type checkpoint)."""

    def __init__(
        self,
        signer: Signer,
        site_identity: str,
        directory: IdentityDirectory,
        clock: Callable[[], int],
        max_skew_ms: int = 300_000,
        evidence_sink: Callable[[dict], bool] | None = None,
        require_audience: bool = False,
        resource_pepper: bytes | None = None,
        require_purpose: bool = False,
        warn_ratio: float = 0.8,
        shared_ledger=None,
        budget_outage: str = "closed",
        log_retention: Iterable[str] = (),
        seal_for: bytes | None = None,
        max_backdate_ms: int | None = None,
        safe_state_actions: Iterable[tuple[str, str]] = (),
        profile: str | None = None,
        stop_uri: str | None = None,
    ) -> None:
        self.signer = signer
        # TIP for AI Agents 1.11, Section 23.2: a site that declares the
        # interim profile applies its rules (interim_profile.py) and states the
        # profile in its endpoint definitions and in every receipt.
        if profile not in (None, "interim"):
            raise ValueError("this example implements only the interim profile")
        self.profile = profile
        self.stop_uri = stop_uri
        self._approvals_used: set[str] = set()
        # A stop_notice.StopDesk, when the site accepts tip-stop/1 notices.
        self.stop_desk = None
        # Item 8: agent_record_check(subject_record, agent_key, now) -> refusal
        # or None, e.g. interim_records.subject_record_check.
        self.agent_record_check = None
        # Item 8: agent keys whose interim agent record was withdrawn.
        self.withdrawn_agent_keys: set[str] = set()
        # Item 16: which resources the site holds for which TIP-ID, as
        # {resource prefix: TIP-ID}. Approval verbs act only on these.
        self.held_for: dict[str, str] = {}
        # Item 13: a live_status.LiveCheck. Item 16: a tip_approval.ApprovalDesk.
        self.live_check = None
        self.approval_desk = None
        # Item 14: a run_profile.RunDesk.
        self.run_desk = None
        # Declared safe-state actions, as (action, resource prefix). While the
        # revocation registry cannot be read, only these stay available, on
        # the last good copy of the registry, and their Receipts are marked
        # degraded. They never touch a person's record or spend a shared limit.
        self.safe_state_actions: list[tuple[str, str]] = []
        for pair in safe_state_actions:
            if (not isinstance(pair, (tuple, list)) or len(pair) != 2
                    or not all(isinstance(x, str) and x for x in pair)):
                raise ValueError("a safe-state action is an (action, resource prefix) pair")
            self.safe_state_actions.append((pair[0], pair[1]))
        self.site_identity = site_identity
        self.directory = directory
        self.clock = clock
        self.max_skew_ms = max_skew_ms
        # When True, every request must name this site as its audience.
        # Requests that name a different site are refused either way.
        self.require_audience = require_audience
        # When True, every request must state the purpose of its root Mandate,
        # and Mandates without a purpose are refused.
        self.require_purpose = require_purpose
        # Early warning: when a committed action brings a shared limit (the
        # principal budget or a data-subject limit) to this share or more,
        # the Receipt carries a warning and the site records an alert.
        # Kept as an exact fraction: signed records refuse floats.
        ratio = Fraction(str(warn_ratio))
        if not 0 < ratio <= 1:
            raise ValueError("warn_ratio must be above 0 and at most 1")
        self.warn_ratio = ratio
        self.alerts: list[dict] = []
        # Optional synchronous evidence service. It must acknowledge the exact
        # outcome before this single-process demo changes content or its log.
        # This is not a distributed transaction or a durable crash-recovery log.
        self.evidence_sink = evidence_sink
        self.store: dict[str, bytes] = {}
        self.log = []
        # Every signed Receipt in log order, so the site can answer which
        # action produced a piece of content (`which_action_made`).
        self.receipts: list[dict] = []
        # Replay keys with their request time. Entries older than twice the
        # skew window are pruned: such requests are refused as stale anyway.
        self._seen: dict[tuple[str, str], int] = {}
        # Idempotency: (agent, idempotency_key) -> (action binding, the
        # committed outcome). A retry of an action that already went through
        # gets that Receipt back, never a second action.
        self._done: dict[tuple[str, str], tuple[str, dict]] = {}
        self._budget_spend: dict[tuple[str, str], int] = {}
        self._budget_limits: dict[tuple[str, str], tuple[str, int]] = {}
        # Which stored resources belong to which data subject (for example a
        # salted patient identifier). The site knows this; receipts carry only
        # counts, never the subject identifiers.
        self.subject_of: dict[str, str] = {}
        # Paths of personal records never enter a Receipt or the log. For a
        # resource with a data subject, or under one of these prefixes, the
        # Receipt carries SHAKE-256(pepper || resource) instead. The pepper is
        # a site secret, so log readers cannot test guessed paths against it.
        self.personal_prefixes: list[str] = []
        if resource_pepper is None:
            resource_pepper = secrets.token_bytes(32)
        if not isinstance(resource_pepper, bytes) or len(resource_pepper) < 16:
            raise ValueError("resource pepper must be at least 16 secret bytes")
        self._resource_pepper = resource_pepper
        self._exposure_subjects: dict[tuple[str, str], set[str]] = {}
        self._exposure_limits: dict[tuple[str, str], tuple[str, int]] = {}
        self._lock = threading.RLock()
        self._submitting = False
        # Optional link to one shared limit ledger (shared_ledger.LedgerLink).
        # When set, budgets and data-subject limits are counted there, across
        # every site, instead of in this gateway's own counters. If the ledger
        # cannot be reached, this site may spend only an escrow lease it took
        # earlier. Without a lease, a data-subject limit always fails closed;
        # a money budget fails closed unless budget_outage="open", in which
        # case this gateway's local counter is used and the Receipt says so.
        if budget_outage not in ("closed", "open"):
            raise ValueError("budget_outage must be 'closed' or 'open'")
        self.shared_ledger = shared_ledger
        self.budget_outage = budget_outage
        self.leases: dict[str, dict] = {}
        self._ledger_pending: list[tuple[str, str]] = []
        # Retention: content records may carry a profile and retain_until,
        # and the site's log may fall under log profiles (see purge_receipts).
        # Optional ML-KEM-768 public key of a recipient (for example an
        # archive or records office). Committed writes are then also sealed
        # for it in `self.sealed`, and the Receipt names the envelope by hash.
        if seal_for is not None:
            MLKEM768PublicKey.from_public_bytes(seal_for)  # refuse a malformed key now
        self.seal_for = seal_for
        # Anti-back-dating: when set, a request's `claimed_at` (the time the
        # record says it happened, such as a certificate's issue date) may be
        # at most this far from the gateway's clock, unless it re-issues an
        # original Receipt from about that time. Issuing a certificate then
        # needs a claimed_at. Off (None) by default.
        if max_backdate_ms is not None and not _amount(max_backdate_ms):
            raise ValueError("max_backdate_ms must be a non-negative integer")
        self.max_backdate_ms = max_backdate_ms
        self.sealed: dict[str, dict] = {}
        self.retention: dict[str, dict] = {}
        self.log_retention = tuple(log_retention)
        for name in self.log_retention:
            if name not in RETENTION_PROFILES or "logs" not in RETENTION_PROFILES[name].applies_to:
                raise ValueError(f"unknown log retention profile {name!r}")

    @property
    def log(self) -> IncrementalMerkleLog:
        return self._log

    def is_personal(self, resource) -> bool:
        return isinstance(resource, str) and (
            resource in self.subject_of
            or any(resource.startswith(p) for p in self.personal_prefixes))

    def resource_ref(self, resource: str) -> str:
        """Peppered reference written in place of a personal resource path."""
        return shake256(self._resource_pepper + resource.encode("utf-8"))

    def check_resource_ref(self, resource, ref) -> bool:
        """Verifier-supplied check for parties the site lets hold the pepper,
        such as its auditor: does this reference name this request's resource?"""
        return (isinstance(resource, str) and isinstance(ref, str)
                and hmac.compare_digest(self.resource_ref(resource), ref))

    @log.setter
    def log(self, items):
        # Compatibility for existing fixture/benchmark bulk log restoration.
        self._log = IncrementalMerkleLog(items)

    # -- shared limits ---------------------------------------------------------
    def take_lease(self, principal: str, kind: str, name: str, amount: int, expires_at: int) -> dict:
        """Take an escrow lease of `amount` units of a shared limit, to spend
        only while the ledger is unreachable. The ledger must be reachable now."""
        with self._lock:
            limit_id = shared_limit_id(principal, kind, name)
            if limit_id in self.leases:
                raise ValueError("this site already holds a lease on that limit; settle it first")
            record = self.shared_ledger.take_lease(limit_id, self.site_identity, amount, expires_at)
            b = record["body"]
            if (not _verify_record(record, "ledger_key")
                    or self.directory.key_for(b.get("ledger")) != b.get("ledger_key")
                    or b.get("ledger") != self.shared_ledger.ledger_identity
                    or (b.get("limit"), b.get("site"), b.get("amount"), b.get("expires_at"))
                    != (limit_id, self.site_identity, amount, expires_at)):
                raise ValueError("lease is not signed by the ledger's registered key for this request")
            self.leases[limit_id] = {"id": record_id(record), "record": record, "amount": amount,
                                     "expires_at": expires_at, "used": 0, "subjects": set()}
            return record

    def settle_leases(self, expired_only: bool = True) -> int:
        """Report lease use to the ledger, returning unused units. By default
        only leases this site's clock shows as expired. Returns units given back."""
        with self._lock:
            returned = 0
            now = self.clock()
            for limit_id, lease in list(self.leases.items()):
                if expired_only and now < lease["expires_at"]:
                    continue
                returned += self.shared_ledger.settle_lease(lease["id"], self.site_identity, lease["used"],
                                                            sorted(lease["subjects"]))
                del self.leases[limit_id]
            return returned

    def _backdate_problem(self, body: dict, content, now: int) -> str:
        claimed, reissue = body.get("claimed_at"), body.get("reissue_of")
        if "claimed_at" in body and not _amount(claimed):
            return "malformed claimed time"
        if "reissue_of" in body and (not isinstance(reissue, str) or "claimed_at" not in body):
            return "a re-issue must name the original Receipt and its claimed time"
        if body["action"] == "issue_certificate" and isinstance(content, bytes):
            try:
                document = json.loads(content)
            except ValueError:
                document = None
            stated = document.get("issue_date") if isinstance(document, dict) else None
            if stated is not None and stated != claimed:
                return "certificate issue date differs from the signed claimed time"
        tolerance = self.max_backdate_ms
        if tolerance is None:
            return ""
        if body["action"] == "issue_certificate" and claimed is None:
            return "issuing a certificate needs a claimed issue time"
        if claimed is None or abs(now - claimed) <= tolerance and reissue is None:
            return ""
        if reissue is None:
            return f"back-dated: claims {claimed}, log time {now}, tolerance {tolerance} ms"
        original = next((r for r in self.receipts if "body" in r and record_id(r) == reissue), None)
        if (original is None or original["body"]["decision"] != "committed"
                or original["body"]["action"] != body["action"]):
            return "re-issue does not name a committed original Receipt of this site"
        if abs(original["body"]["decided_at"] - claimed) > tolerance:
            return "re-issue claims a time that differs from its original Receipt"
        return ""

    def purge_receipts(self, upto_index: int) -> int:
        """Drop the stored bodies of Receipts before `upto_index`, keeping
        their ids in the Merkle log, so the root and every Receipt already
        handed out still verify. Refused (RetentionError, nothing changed)
        while any of them is inside a log retention minimum, or, for a
        with-record profile, while the record it is about still exists."""
        with self._lock:
            now = self.clock()
            stored_refs = {self.resource_ref(r) for r in self.store}
            targets = [i for i in range(min(upto_index, len(self.receipts))) if "body" in self.receipts[i]]
            for i in targets:
                rb = self.receipts[i]["body"]
                for name in self.log_retention:
                    profile = RETENTION_PROFILES[name]
                    if profile.applies_from is not None and rb["decided_at"] < profile.applies_from:
                        continue
                    keep_until = add_months(rb["decided_at"], profile.min_months)
                    if now < keep_until:
                        raise RetentionError(f"log entry {i} must be kept until {keep_until} under {name}")
                    if profile.with_record and (rb.get("resource") in self.store
                                                or rb.get("resource_ref") in stored_refs):
                        raise RetentionError(f"log entry {i} must be kept while its record exists under {name}")
            for i in targets:
                self.receipts[i] = {"purged": record_id(self.receipts[i]), "log_index": i}
            return len(targets)

    def _ledger_sync(self) -> None:
        # Finish commits and releases the ledger missed, then settle expired leases.
        while self._ledger_pending:
            op, token = self._ledger_pending[0]
            getattr(self.shared_ledger, op)(token)
            self._ledger_pending.pop(0)
        self.settle_leases()

    def _shared_take(self, kind, principal, name, root_total, unit, amount, subject, narrowed_total, now):
        """Hold `amount` of a shared limit: at the ledger, or from this site's
        lease when the ledger is unreachable. Returns (handle, before, after)."""
        limit_id = shared_limit_id(principal, kind, name)
        subject_key = None if subject is None else shake256(f"{limit_id}|{subject}")
        try:
            self._ledger_sync()
            try:
                self.shared_ledger.ensure_limit(limit_id, root_total, unit)
            except ValueError:
                raise _SharedRefusal("root Mandate conflicts with the established "
                                     + ("principal budget" if kind == "budget" else "exposure limit"))
            try:
                held = self.shared_ledger.reserve(limit_id, amount, subject_key)
            except LimitExceeded as exc:
                raise _SharedRefusal(
                    ("combined spend exceeds the principal budget" if kind == "budget" else
                     "combined access would exceed the principal's data-subject limit")
                    + " (shared across sites)", exc.state["reserved"] + exc.state["consumed"])
            handle = {"kind": kind, "mode": "ledger", "token": held["token"]}
            if held["after"] > narrowed_total:
                self._release_shared([handle])
                raise _SharedRefusal("combined spend exceeds the principal budget" if kind == "budget" else
                                     "combined access would exceed the principal's data-subject limit",
                                     held["before"])
            return handle, held["before"], held["after"]
        except LedgerUnavailable:
            lease = self.leases.get(limit_id)
            if lease is not None and now < lease["expires_at"]:
                effective = 0 if subject_key is not None and subject_key in lease["subjects"] else amount
                before, after = lease["used"], lease["used"] + effective
                if after > lease["amount"] or after > narrowed_total:
                    raise _SharedRefusal("would exceed this site's lease while the limit service is unavailable",
                                         before)
                return ({"kind": kind, "mode": "lease", "lease": lease, "amount": effective,
                         "subject": subject_key}, before, after)
            if kind == "budget" and self.budget_outage == "open":
                return {"kind": kind, "mode": "fail-open"}, None, None
            raise _SharedRefusal("limit service unavailable")

    def _release_shared(self, handles) -> None:
        for handle in handles:
            if handle["mode"] == "ledger":
                try:
                    self.shared_ledger.release(handle["token"])
                except LedgerUnavailable:
                    self._ledger_pending.append(("release", handle["token"]))

    def _commit_shared(self, handles) -> None:
        for handle in handles:
            if handle["mode"] == "ledger":
                try:
                    self.shared_ledger.commit(handle["token"])
                except LedgerUnavailable:
                    # Still held at the ledger, so the units stay counted.
                    self._ledger_pending.append(("commit", handle["token"]))
            elif handle["mode"] == "lease":
                handle["lease"]["used"] += handle["amount"]
                if handle["subject"] is not None:
                    handle["lease"]["subjects"].add(handle["subject"])

    def _safe_state(self, body: dict) -> bool:
        """Is this request a declared safe-state action that may run while the
        registry cannot be read? Never for a person's record or a spend."""
        action, resource = body.get("action"), body.get("resource")
        if not isinstance(action, str) or not isinstance(resource, str):
            return False
        if "spend" in body or self.is_personal(resource) or resource in self.subject_of:
            return False
        return any(action == a and resource.startswith(prefix) for a, prefix in self.safe_state_actions)

    def _interim_checks(self, request, body, by_id, approval, anchor_ctid, now, extra) -> str | None:
        """Section 23.2 of TIP for AI Agents 1.11, for a site that declares the
        interim profile. Returns a refusal, or None and fills `extra`."""
        import interim_profile
        chain = [by_id[i] for i in body["chain"]]
        root = chain[0]
        problem = interim_profile.chain_problem(chain, body["action"])
        if problem is not None:
            return f"{problem[0]}: {problem[1]}"
        v = interim_profile.verb(body["action"])
        # Item 9: receipts name the receipt key by its full thumbprint.
        extra["receipt_key_id"] = shake256(bytes.fromhex(self.signer.public_key_hex))
        # Item 8: subject_record names a registered, unwithdrawn interim agent
        # record for exactly this key; a key whose record was withdrawn is
        # never treated as ephemeral.
        record = root["body"].get("subject_record")
        if record is not None:
            if self.agent_record_check is None:
                return "cannot_evaluate: this site does not check interim agent records"
            why = self.agent_record_check(record, body["agent_key"], now)
            if why is not None:
                if why.startswith("record_withdrawn"):
                    self.withdrawn_agent_keys.add(body["agent_key"])
                if why.startswith("status_unavailable"):
                    extra.setdefault("status_seen", {})["dissent"] = copy.deepcopy(self.directory.dissent())
                return why
        elif body["agent_key"] in self.withdrawn_agent_keys:
            return "record_withdrawn: this key's interim agent record was withdrawn"
        # Item 16: delete, transfer, purchase, send_message and publish act
        # only on what the site holds for the root issuer.
        if v in interim_profile.APPROVAL_VERBS:
            owner = next((tip for prefix, tip in self.held_for.items()
                          if _resource_matches(body["resource"], prefix)), None)
            if owner != root["body"]["issuer"]:
                return "interim_not_allowed: the site does not hold this resource for the root issuer"
        # Items 4 and 6: the site's view of TIP-ID status is no older than the
        # chain's smallest max_status_age (30 seconds for item 16 actions,
        # which always read afresh), from two operators where two exist.
        if hasattr(self.directory, "sync"):
            limit = min(d["body"]["max_status_age"] for d in chain) * 1000
            if v in interim_profile.APPROVAL_VERBS:
                limit = min(limit, 30_000)
            if (v in interim_profile.APPROVAL_VERBS or self.directory.last_sync_at is None
                    or now - self.directory.last_sync_at > limit):
                if not self.directory.sync():
                    return f"status_unavailable: {self.directory.last_sync_error}"
            if now - self.directory.last_sync_at > limit:
                return "status_unavailable: the status read is older than max_status_age"
            extra["status_seen"] = {**extra.get("status_seen", {}), "read_at": self.directory.last_sync_at,
                                    "ledger_tx": self.directory.last_ledger_tx,
                                    "operators": list(self.directory.last_sync_operators)}
        # Item 13: a fresh live statement for anything beyond read and inspect
        # (30 seconds for item 16 actions).
        if v not in interim_profile.NO_LIVE_NEEDED:
            if self.live_check is None:
                return "live_stale: this site has no live status check"
            why = self.live_check.check(root, body["action"], body["resource"], now,
                                        30 if v in interim_profile.APPROVAL_VERBS else None)
            if why is not None:
                return why
        # Item 14: runs (Section 10.9). A chain with launchers, triggers or
        # max_runs needs a run_ref this site can check.
        if self.run_desk is not None or any(
                f in d["body"] for d in chain for f in ("launchers", "triggers", "max_runs")) or "run_ref" in body:
            if self.run_desk is None:
                return "cannot_evaluate: this site does not implement the run profile"
            why, fields = self.run_desk.check(chain, body, now)
            if why is not None:
                return why
            extra.update(fields)
        # Item 16's TIP Approval is checked later, in _interim_approval, once
        # every other check has passed (refuse first, Section 9.1).
        return None

    def _interim_approval(self, request, root, approval, anchor_ctid, extra) -> str | None:
        """Item 16: TIP Approval from a second device, registered on TIP before
        the action; the challenge is consumed in this atomic step. Called only
        after stops, limits and every other check have passed, so a person is
        never asked to approve what the site would refuse anyway (Section 9.1,
        TIP for AI Agents 1.12)."""
        if self.approval_desk is None:
            return "approval_required: this site takes no TIP Approval"
        why, fields = self.approval_desk.check(approval, request, root, anchor_ctid)
        if why is not None:
            if "status_seen.dissent" in why and hasattr(self.directory, "dissent"):
                extra.setdefault("status_seen", {})["dissent"] = copy.deepcopy(self.directory.dissent())
            return why
        self.approval_desk.consume(approval)
        extra.update(fields)
        return None

    def endpoint_definition(self) -> dict:
        """What the site publishes about itself: its TIP-ID, receipt key, and
        under the interim profile the profile and where stop notices go."""
        return {"site": self.site_identity, "receipt_key": self.signer.public_key_hex,
                **({"profile": self.profile} if self.profile else {}),
                **({"stop_uri": self.stop_uri} if self.stop_uri else {}),
                **({"run_profile": "interim"} if self.run_desk is not None else {})}

    def submit(self, request, delegations, revocations=(), content=None, upstream_evidence=None,
               approval=None, anchor_ctid=None):
        # All agents sharing this gateway check and consume budgets under one
        # lock. A trusted evidence callback must not reenter the gateway.
        with self._lock:
            if self._submitting:
                raise RuntimeError("evidence callback must not reenter the gateway")
            self._submitting = True
            try:
                return self._submit(request, delegations, revocations, content, upstream_evidence, approval,
                                    anchor_ctid)
            finally:
                self._submitting = False

    def _submit(
        self,
        request: dict,
        delegations: Iterable[dict],
        revocations: Iterable[dict] = (),
        content: bytes | None = None,
        upstream_evidence: dict | None = None,
        approval: dict | None = None,
        anchor_ctid: str | None = None,
    ) -> dict:
        now = self.clock()
        body = request.get("body") if isinstance(request, dict) else None
        if not isinstance(body, dict):
            body = {}
        revocations = list(revocations)
        resource = body.get("resource")
        before = self.store.get(resource) if isinstance(resource, str) else None
        before_hash = None if before is None else content_hash(before)
        after_hash = before_hash
        reserved_replay_key = None
        budget_state = None
        exposure_state = None
        extra: dict = {}
        held: list[dict] = []  # shared-limit holds to commit or give back

        def decide(decision: str, reason: str) -> dict:
            if decision != "committed":
                self._release_shared(held)
                held.clear()
            try:
                return self._record(request, body, decision, reason, before_hash, after_hash, now,
                                    budget_state, exposure_state, extra)
            except Exception:
                if reserved_replay_key is not None:
                    self._seen.pop(reserved_replay_key, None)
                self._release_shared(held)
                held.clear()
                raise

        if not _verify_record(request, "agent_key") or body.get("type") != "action":
            return decide("rejected", "request signature invalid")
        if body.get("agent") != agent_id(body.get("agent_key", "")):
            return decide("rejected", "agent id does not match the signing key")
        issued_at = body.get("issued_at")
        if not isinstance(issued_at, int) or isinstance(issued_at, bool) or not all(
            isinstance(body.get(k), str) for k in ("action", "resource", "nonce")
        ):
            return decide("rejected", "malformed request")
        if abs(now - issued_at) > self.max_skew_ms:
            return decide("rejected", "request is stale or future-dated")
        idem = body.get("idempotency_key")
        if idem is not None:
            if not isinstance(idem, str) or not 0 < len(idem) <= 128:
                return decide("rejected", "malformed idempotency_key")
            done = self._done.get((body["agent"], idem))
            if done is not None:
                if done[0] != action_binding(request):
                    return decide("rejected", "idempotency_key was already used for another action")
                return copy.deepcopy(done[1])  # a repeat Receipt, not a second action
        audience = body.get("audience")
        if audience is not None and audience != self.site_identity:
            return decide("rejected", "request is addressed to a different site")
        if audience is None and self.require_audience:
            return decide("rejected", "request does not name this site as its audience")
        horizon = now - 2 * self.max_skew_ms
        for key in [k for k, t in self._seen.items() if t < horizon]:
            del self._seen[key]
        replay_key = (body["agent"], str(body.get("nonce")))
        if replay_key in self._seen:
            return decide("rejected", "replayed request")
        self._seen[replay_key] = issued_at
        reserved_replay_key = replay_key

        # Without the registry the gateway cannot show the chain is unrevoked.
        # Only declared safe-state actions continue, on the last good copy,
        # and their Receipts say so.
        if not self.directory.registry_available:
            if not self._safe_state(body):
                return decide("rejected", "revocation registry unavailable")
            extra["degraded"] = "revocation registry unavailable; declared safe-state action"
        registry_check = self.directory.registry_check()
        if registry_check is not None:
            extra["registry_check"] = copy.deepcopy(registry_check)
        # Presented revocations are published to the trusted registry first,
        # so they take effect now and are visible to every later check.
        for rv in revocations:
            self.directory.publish_revocation(rv, now, delegations)
        by_id = {record_id(d): d for d in delegations}
        # Item 6 (1.12): a refusal reported by one node that this site could
        # not verify still stops the chain, never degraded, and names the node.
        # It is decided before the chain's signatures, so a disputed key change
        # answers status_unavailable rather than a signature failure.
        dissent = self.directory.dissent()
        if dissent:
            extra.setdefault("status_seen", {})["dissent"] = copy.deepcopy(dissent)
        first = by_id.get(body["chain"][0]) if body.get("chain") else None
        root_issuer = (first or {}).get("body", {}).get("issuer") if isinstance(first, dict) else None
        if isinstance(root_issuer, str) and self.directory.disputed(root_issuer):
            return decide("rejected", "status_unavailable: a node reports a refusal for the root issuer "
                                      "that could not be verified; see status_seen.dissent")
        auth = check_authority(body, by_id, revocations, self.directory, now)
        if self.profile == "interim":
            extra["profile"] = "interim"
        if auth.status != VALID:
            return decide("rejected", auth.reason)
        if self.directory.identity_inactive(auth.principal):
            return decide("rejected", "issuer_inactive: the root issuer's TIP-ID is not active")
        if self.profile == "interim":
            synced_before = getattr(self.directory, "last_sync_at", None)
            why = self._interim_checks(request, body, by_id, approval, anchor_ctid, now, extra)
            if why is not None:
                if why.startswith("approval_required: no tip-approval/1"):
                    # Nothing was done: the same signed request may come back
                    # with its TIP Approval (MCP input_required, second round).
                    self._seen.pop(reserved_replay_key, None)
                return decide("rejected", why)
            # The status read above may have just learned of a revocation, a
            # key change, a suspension or a disputed status. Authority is
            # decided again on what it learned, so this request cannot go
            # ahead on the state from before the read.
            if getattr(self.directory, "last_sync_at", None) != synced_before:
                if isinstance(root_issuer, str) and self.directory.disputed(root_issuer):
                    extra.setdefault("status_seen", {})["dissent"] = copy.deepcopy(self.directory.dissent())
                    return decide("rejected", "status_unavailable: a node reports a refusal for the root issuer "
                                              "that could not be verified; see status_seen.dissent")
                auth = check_authority(body, by_id, revocations, self.directory, now)
                if auth.status != VALID:
                    return decide("rejected", auth.reason)
                if self.directory.identity_inactive(auth.principal):
                    return decide("rejected", "issuer_inactive: the root issuer's TIP-ID is not active")
        # TIP for AI Agents 1.11, Section 23.2 item 7: the site's stop list
        # (tip-stop/1 notices it accepted) is checked inside check 12.
        if self.stop_desk is not None:
            why = self.stop_desk.covers([by_id[c] for c in body["chain"] if c in by_id])
            if why is not None:
                return decide("rejected", f"stopped: {why}")
        # Under every profile a Stop All ends earlier Mandates for good (no
        # resume); Mandates the principal signs afterward are new authority.
        stop = self.directory.stop_in_effect(auth.principal, now, auth.earliest_issued_at)
        if stop is not None:
            return decide("rejected", f"principal issued Stop All {stop[0][:12]}, in effect from {stop[1]}")
        deadline = self.directory.deadline_in_effect(self.site_identity, body["action"], body["resource"], now)
        if (body["action"] in auth.approval_required or deadline is not None) and "approval" not in extra:
            approved = check_approval(approval, request, auth.agent_keys, self.directory, now)
            if approved.status != VALID:
                why = f" after deadline {deadline[0][:12]} (in effect from {deadline[1]})" if deadline else ""
                return decide("rejected", f"'{body['action']}' needs a separately signed human approval{why}: "
                                          + approved.reason)
            extra["approval"] = record_id(approval)
        request_purpose = body.get("purpose")
        if "purpose" in body and not (isinstance(request_purpose, str) and request_purpose):
            return decide("rejected", "malformed request purpose")
        if self.require_purpose and auth.purpose is None:
            return decide("rejected", "site requires a purpose and the root Mandate states none")
        if (self.require_purpose or auth.mandate_purpose is not None) and request_purpose is None:
            return decide("rejected", "request does not state the Mandate's purpose")
        if request_purpose is not None and auth.purpose is None:
            return decide("rejected", "purpose has no root Mandate purpose or exposure limit")
        if request_purpose is not None and request_purpose != auth.purpose:
            return decide("rejected", "request purpose does not match the Mandate's stated purpose")

        registration = check_agent_record(body, self.directory, auth.principal, now)
        if registration.status != VALID:
            return decide("rejected", registration.reason)
        lineage = _LineageVerifier(self.directory, upstream_evidence).inputs(body, auth.principal, 0)
        if lineage.status != VALID:
            return decide("rejected", "input provenance: " + "; ".join(lineage.reasons))

        action, resource = body["action"], body["resource"]
        if action in WRITE_ACTIONS:
            if content is None or content_hash(content) != body.get("content_hash"):
                return decide("rejected", "delivered content does not match what the agent signed")
        elif body.get("content_hash") is not None or content is not None:
            return decide("rejected", f"'{action}' must not carry content")
        provenance = {}
        if any(k in body for k in PROVENANCE_FIELDS):
            if action not in WRITE_ACTIONS:
                return decide("rejected", "content provenance fields belong only on actions that write content")
            if "ingredients" in body:
                if not _valid_ingredients(body["ingredients"]):
                    return decide("rejected", "malformed ingredients")
                provenance["ingredients"] = copy.deepcopy(body["ingredients"])
            dst, code, problem = declared_origin(body)
            if problem:
                return decide("rejected", problem)
            if dst is not None:
                provenance["digital_source_type"] = dst
            if code is not None:
                provenance["origin_code"] = code

        if action in CREATE_ACTIONS:
            if before is not None:
                return decide("rejected", "resource already exists")
        elif before is None:
            return decide("rejected", "resource does not exist")
        elif action in EDIT_ACTIONS + ("delete",) and body.get("base_hash") != before_hash:
            return decide("rejected", "resource changed since the agent read it")
        problem = self._backdate_problem(body, content, now)
        if problem:
            return decide("rejected", problem)
        if self.max_backdate_ms is not None and "claimed_at" in body:
            extra["backdate_tolerance_ms"] = self.max_backdate_ms
        current_retention = self.retention.get(resource)
        if "retention" in body:
            if action not in WRITE_ACTIONS:
                return decide("rejected", "retention belongs only on actions that write content")
            problem = _retention_problem(body["retention"], now, current_retention)
            if problem:
                return decide("rejected", problem)
        if action == "delete" and current_retention is not None and now < current_retention["retain_until"]:
            return decide("rejected", f"retained until {current_retention['retain_until']} under "
                                      f"{current_retention['profile']}")

        account = None
        spend = body.get("spend")
        if auth.budget is not None:
            budget = auth.budget
            if (not isinstance(spend, dict) or set(spend) != {"amount", "unit"}
                    or not _amount(spend.get("amount")) or spend["amount"] == 0
                    or spend.get("unit") != budget["unit"]):
                return decide("rejected", "budgeted action requires a positive integer spend in its Mandate unit")
            # This example budgets synthetic payment CREATE records, not an
            # agent's unchecked cost estimate. Amount/unit must be the exact
            # canonical payload the gateway will store.
            if action != "create" or content != canonical_json(spend).encode("utf-8"):
                return decide("rejected", "spend must match the canonical synthetic payment content")
            account = (auth.principal, budget["id"])
            definition = (auth.root_budget["unit"], auth.root_budget["total"])
            fields = {"principal": auth.principal, "id": budget["id"], "unit": budget["unit"],
                      "total": budget["total"], "amount": spend["amount"]}
            handle = None
            if self.shared_ledger is not None:
                if spend["amount"] > budget["per_action"]:
                    return decide("rejected", "spend exceeds the Mandate per-action limit")
                try:
                    handle, used_before, used_after = self._shared_take(
                        "budget", auth.principal, budget["id"], auth.root_budget["total"],
                        auth.root_budget["unit"], spend["amount"], None, budget["total"], now)
                except _SharedRefusal as no:
                    if no.before is not None:
                        budget_state = {**fields, "spent_before": no.before, "spent_after": no.before}
                    return decide("rejected", no.reason)
                held.append(handle)
            if handle is not None and handle["mode"] != "fail-open":
                account = None  # counted by the shared ledger, not here
                budget_state = {**fields, "spent_before": used_before, "spent_after": used_after}
            else:
                if account in self._budget_limits and self._budget_limits[account] != definition:
                    return decide("rejected", "root Mandate conflicts with the established principal budget")
                spent = self._budget_spend.get(account, 0)
                budget_state = {**fields, "spent_before": spent, "spent_after": spent}
                if spend["amount"] > budget["per_action"]:
                    return decide("rejected", "spend exceeds the Mandate per-action limit")
                if spent + spend["amount"] > budget["total"]:
                    return decide("rejected", "combined spend exceeds the principal budget")
                budget_state["spent_after"] += spend["amount"]
        elif "spend" in body:
            return decide("rejected", "spend has no root Mandate budget")

        # Privacy convergence: each agent may stay inside its own Mandate while
        # the agents together assemble data on more people than the principal
        # approved. Count distinct data subjects per principal and exposure id.
        exposure_account = None
        subject = self.subject_of.get(resource)
        if subject is not None:
            if auth.exposure is None:
                return decide("rejected", "personal data requires a Mandate exposure limit")
            exposure = auth.exposure
            if body.get("purpose") != exposure["purpose"]:
                return decide("rejected", "request purpose does not match the Mandate's stated purpose")
            exposure_account = (auth.principal, exposure["id"])
            definition_x = (auth.root_exposure["purpose"], auth.root_exposure["max_subjects"])
            fields_x = {"principal": auth.principal, "id": exposure["id"],
                        "purpose": exposure["purpose"], "max_subjects": exposure["max_subjects"]}
            if self.shared_ledger is not None:
                # Personal data always fails closed when the ledger is unreachable.
                try:
                    handle_x, seen_before, seen_after = self._shared_take(
                        "exposure", auth.principal, exposure["id"], auth.root_exposure["max_subjects"],
                        "data-subjects:" + auth.root_exposure["purpose"], 1, subject,
                        exposure["max_subjects"], now)
                except _SharedRefusal as no:
                    if no.before is not None:
                        exposure_state = {**fields_x, "subjects_before": no.before, "subjects_after": no.before}
                    return decide("rejected", no.reason)
                held.append(handle_x)
                exposure_account = None  # counted by the shared ledger, not here
                exposure_state = {**fields_x, "subjects_before": seen_before, "subjects_after": seen_after}
            else:
                if (exposure_account in self._exposure_limits
                        and self._exposure_limits[exposure_account] != definition_x):
                    return decide("rejected", "root Mandate conflicts with the established exposure limit")
                seen = self._exposure_subjects.get(exposure_account, set())
                new_subject = subject not in seen
                exposure_state = {**fields_x, "subjects_before": len(seen), "subjects_after": len(seen)}
                if new_subject and len(seen) + 1 > exposure["max_subjects"]:
                    return decide("rejected", "combined access would exceed the principal's data-subject limit")
                exposure_state["subjects_after"] = len(seen) + (1 if new_subject else 0)

        # Refuse first: under the interim profile the approval step for item 16
        # verbs comes only now, after stops, limits and all other checks, so a
        # challenge is never issued for an action the site would refuse.
        if self.profile == "interim":
            import interim_profile
            if interim_profile.verb(body["action"]) in interim_profile.APPROVAL_VERBS:
                why = self._interim_approval(request, by_id[body["chain"][0]], approval, anchor_ctid, extra)
                if why is not None:
                    if why.startswith("approval_required: no tip-approval/1"):
                        # Nothing was done: the same signed request may come back
                        # with its TIP Approval (MCP input_required, second round).
                        self._seen.pop(reserved_replay_key, None)
                    return decide("rejected", why)
        alerts = []
        for kind, state, used, limit in (
                ("budget", budget_state, "spent_after", "total"),
                ("exposure", exposure_state, "subjects_after", "max_subjects")):
            if state is not None and Fraction(state[used], state[limit]) >= self.warn_ratio:
                alerts.append({"kind": kind, "used": state[used], "limit": state[limit],
                               "ratio": state[used] * 100 // state[limit]})
        if alerts:
            # One action rarely nears both limits; the Receipt names the nearer.
            extra["warning"] = max(alerts, key=lambda a: Fraction(a["used"], a["limit"]))

        if action in WRITE_ACTIONS:
            after_hash = content_hash(content)
            extra["output_hash"] = after_hash
            extra.update(provenance)
        elif action == "delete":
            after_hash = None
        if "retention" in body:
            extra["retention"] = copy.deepcopy(body["retention"])
        for name in ("claimed_at", "reissue_of"):
            if name in body:
                extra[name] = body[name]
        envelope = None
        if self.seal_for is not None and action in WRITE_ACTIONS:
            envelope = pq_seal(self.seal_for, content, f"{self.site_identity}|{resource}")
            extra["sealed"] = {"kem_alg": KEM_ALG, "kdf": KDF_ALG, "aead": AEAD_ALG,
                               "key_id": envelope["key_id"], "ciphertext_hash": envelope_hash(envelope)}
        if held:
            extra["shared_limit"] = [{"kind": h["kind"], "mode": h["mode"],
                                      "ledger": self.shared_ledger.ledger_identity,
                                      **({"lease": h["lease"]["id"]} if h["mode"] == "lease" else {})}
                                     for h in held]
        outcome = decide("committed", "")
        if isinstance(body.get("idempotency_key"), str):
            self._done[(body["agent"], body["idempotency_key"])] = (action_binding(request), copy.deepcopy(outcome))
        self._commit_shared(held)
        if action in WRITE_ACTIONS:
            self.store[resource] = content
            if "retention" in body:
                self.retention[resource] = copy.deepcopy(body["retention"])
            if envelope is not None:
                self.sealed[resource] = envelope
        elif action == "delete":
            del self.store[resource]
            self.retention.pop(resource, None)
            self.sealed.pop(resource, None)
        if account is not None:
            self._budget_limits[account] = definition
            self._budget_spend[account] = budget_state["spent_after"]
        if exposure_account is not None:
            self._exposure_limits[exposure_account] = definition_x
            self._exposure_subjects.setdefault(exposure_account, set()).add(subject)
        for alert in alerts:
            state = budget_state if alert["kind"] == "budget" else exposure_state
            self.alerts.append({**alert, "principal": auth.principal, "limit_id": state["id"],
                                "receipt": record_id(outcome["receipt"]), "at": now})
        return outcome

    def _record(self, request, body, decision, reason, before_hash, after_hash, now,
                budget_state=None, exposure_state=None, extra=None) -> dict:
        resource = body.get("resource")
        if self.is_personal(resource):
            where = {"resource_ref": self.resource_ref(resource)}
            if resource:
                reason = reason.replace(resource, "[personal resource]")
        else:
            where = {"resource": resource}
        request_ref = None
        if isinstance(request, dict) and isinstance(request.get("body"), dict):
            try:
                request_ref = record_id(request)
            except (TypeError, ValueError):
                request_ref = None  # not canonicalizable; refused below, still receipted
        receipt = self.signer.sign_body({
            "schema": SCHEMA,
            "type": "receipt",
            "site": self.site_identity,
            "site_key": self.signer.public_key_hex,
            "request": request_ref,
            "agent": body.get("agent"),
            "chain": body.get("chain"),
            "action": body.get("action"),
            **where,
            "decision": decision,
            "reason": reason,
            "before_hash": before_hash,
            "after_hash": after_hash,
            "decided_at": now,
            "log_index": len(self.log),
            **({"budget": budget_state} if budget_state is not None else {}),
            **({"exposure": exposure_state} if exposure_state is not None else {}),
            **(extra or {}),
        })
        rid = record_id(receipt)
        proposed_root = self.log.prepare_append(rid)
        checkpoint = self.signer.sign_body({
            "schema": SCHEMA,
            "type": "checkpoint",
            "site": self.site_identity,
            "site_key": self.signer.public_key_hex,
            "size": len(self.log) + 1,
            "root": proposed_root.digest,
            "at": now,
        })
        outcome = {
            "receipt": receipt,
            "proof": _tree_proof(proposed_root, len(self.log)),
            "checkpoint": checkpoint,
        }
        if self.evidence_sink is not None:
            if self.evidence_sink(copy.deepcopy(outcome)) is not True:
                raise ConnectionError("evidence service did not acknowledge the outcome")
        # Publishing the prepared immutable root avoids both a full log copy
        # and a second append calculation. Only this serial gateway owns it.
        self.log.commit(proposed_root)
        self.receipts.append(copy.deepcopy(receipt))
        return outcome


# --- Independent verification ----------------------------------------------

@dataclass
class Verdict:
    status: str
    reasons: list[str] = field(default_factory=list)
    answers: dict = field(default_factory=dict)


def evidence_bundle(request: dict, outcome: dict, delegations: Iterable[dict], revocations: Iterable[dict] = (),
                    upstream_evidence: dict | None = None, approval: dict | None = None,
                    original: dict | None = None) -> dict:
    """Everything a third party needs, apart from the public identity directory.
    `original` is the evidence bundle of the Receipt a re-issue names."""
    return {
        "schema": SCHEMA,
        "request": request,
        "receipt": outcome["receipt"],
        "proof": outcome["proof"],
        "checkpoint": outcome["checkpoint"],
        "delegations": list(delegations),
        "revocations": list(revocations),
        **({"upstream_evidence": copy.deepcopy(upstream_evidence)} if upstream_evidence is not None else {}),
        **({"approval": copy.deepcopy(approval)} if approval is not None else {}),
        **({"original": copy.deepcopy(original)} if original is not None else {}),
    }


def _verify_single_evidence(bundle: dict, directory: IdentityDirectory, content: bytes | None = None,
                            resource_check: Callable[[str, str], bool] | None = None) -> Verdict:
    """Check a bundle using only public keys. Never trusts the receiver's word:
    authority is re-derived from the signed chain."""
    receipt, request, checkpoint = bundle.get("receipt"), bundle.get("request"), bundle.get("checkpoint")

    if not isinstance(receipt, dict) or "body" not in receipt:
        return Verdict(INDETERMINATE, ["no receipt"])
    rb = receipt["body"]
    # Each site publishes its receipt key; a Receipt or Seal signed by any
    # other key, by a rotated-out key, or by a non-site identity is refused.
    site_key = check_site_key(directory, rb.get("site"), rb.get("site_key"), rb.get("decided_at"))
    if site_key.status != VALID:
        return Verdict(site_key.status, ["receipt " + site_key.reason])
    if not _verify_record(receipt, "site_key"):
        return Verdict(INVALID, ["receipt not signed by the site's registered key"])

    if not isinstance(checkpoint, dict) or "body" not in checkpoint:
        return Verdict(INDETERMINATE, ["no log checkpoint"])
    cb = checkpoint["body"]
    if cb.get("site") != rb["site"]:
        return Verdict(INVALID, ["log checkpoint not signed by the site"])
    seal_key = check_site_key(directory, cb.get("site"), cb.get("site_key"), cb.get("at"))
    if seal_key.status != VALID:
        return Verdict(seal_key.status, ["log checkpoint " + seal_key.reason])
    if not _verify_record(checkpoint, "site_key"):
        return Verdict(INVALID, ["log checkpoint not signed by the site"])
    index, size = rb.get("log_index"), cb.get("size")
    if type(index) is not int or type(size) is not int or not (0 <= index < size):
        return Verdict(INVALID, ["receipt index outside the checkpointed log"])
    if bundle.get("proof") is None:
        return Verdict(UNKNOWN, ["no inclusion proof"])
    if not verify_merkle_proof_at(record_id(receipt), bundle.get("proof"), cb.get("root"), index, size):
        return Verdict(INVALID, ["receipt is not in the checkpointed log at its stated index"])
    if rb.get("decision") not in ("committed", "rejected"):
        return Verdict(INVALID, [f"unknown decision value {rb.get('decision')!r}"])

    if not isinstance(request, dict) or "body" not in request:
        return Verdict(INDETERMINATE, ["agent's signed request not provided"])
    if record_id(request) != rb.get("request"):
        return Verdict(INVALID, ["receipt refers to a different request"])
    qb = request["body"]
    if not _verify_record(request, "agent_key") or qb.get("agent") != agent_id(qb.get("agent_key", "")):
        return Verdict(INVALID, ["agent's request signature invalid"])
    for f in ("agent", "chain", "action"):
        if rb.get(f) != qb.get(f):
            return Verdict(INVALID, [f"receipt '{f}' differs from the signed request"])
    # A personal resource appears in the Receipt only as a peppered reference.
    # The Receipt is bound to the full request by its record id (checked
    # above), so the request's resource is what the Receipt is about. Anyone
    # the site lets hold the pepper can also check the reference itself.
    if "resource_ref" in rb:
        ref = rb["resource_ref"]
        if "resource" in rb or not isinstance(ref, str) or len(ref) != 64:
            return Verdict(INVALID, ["receipt must carry either the resource or one reference to it"])
        if resource_check is not None and not resource_check(qb.get("resource"), ref):
            return Verdict(INVALID, ["receipt resource reference does not match its request"])
    elif rb.get("resource") != qb.get("resource"):
        return Verdict(INVALID, ["receipt 'resource' differs from the signed request"])
    if qb.get("audience") is not None and qb["audience"] != rb["site"]:
        return Verdict(INVALID, ["request was addressed to a different site"])

    auth = check_authority(
        qb,
        {record_id(d): d for d in bundle.get("delegations", [])},
        bundle.get("revocations", []),
        directory,
        rb["decided_at"],
    )

    answers = {
        "which_agent": {"agent": qb["agent"], "key_fingerprint": key_fingerprint(qb["agent_key"])},
        "on_whose_authority": {
            "principal": auth.principal,
            "chain_issuers": auth.issuers,
            "scope": auth.scope,
            "status": auth.status,
            "reason": auth.reason,
        },
        "what_it_did": {
            "action": qb["action"],
            "resource": qb["resource"],
            "decision": rb["decision"],
            "reason": rb["reason"],
            "before_hash": rb["before_hash"],
            "after_hash": rb["after_hash"],
            "decided_at": rb["decided_at"],
            "site": rb["site"],
        },
    }

    not_checked: list[str] = []
    if rb["decision"] == "committed":
        if auth.status == INDETERMINATE:
            return Verdict(INDETERMINATE, [auth.reason], answers)
        if auth.status != VALID:
            return Verdict(INVALID, [f"site committed an action the evidence does not authorize: {auth.reason}"], answers)
        stop = directory.stop_in_effect(auth.principal, rb["decided_at"], auth.earliest_issued_at)
        if stop is not None:
            return Verdict(INVALID, [f"site committed an action during the principal's Stop All {stop[0][:12]}"], answers)
        deadline = directory.deadline_in_effect(rb["site"], qb["action"], qb["resource"], rb["decided_at"])
        if qb["action"] in auth.approval_required or "approval" in rb or deadline is not None:
            if not isinstance(rb.get("approval"), str):
                return Verdict(INVALID, ["site committed an action needing approval without one"], answers)
            approval = bundle.get("approval")
            if approval is None:
                return Verdict(UNKNOWN, ["approval record not provided"], answers)
            if isinstance(approval, dict) and approval.get("typ") == "tip-approval/1" \
                    and rb.get("profile") == "interim":
                # Section 23.2 item 16: a TIP Approval's one signature is its
                # registration on TIP (anchor_ctid). Item 18 (1.12): its device
                # chain and assertion are checked where the verifier can read
                # the ledger (directory.approval_devices), and the result
                # carries device_checked; otherwise they are not_checked.
                import tip_approval
                problem, unchecked = tip_approval.verify_recorded(
                    approval, request, rb, auth.principal, getattr(directory, "approval_devices", None))
                if problem is not None:
                    return Verdict(INVALID, [problem], answers)
                not_checked.extend(unchecked)
                if not unchecked:
                    answers["device_checked"] = True
            else:
                if not isinstance(approval, dict) or not isinstance(approval.get("body"), dict) \
                        or record_id(approval) != rb["approval"]:
                    return Verdict(INVALID, ["approval differs from the one the Receipt names"], answers)
                approved = check_approval(approval, request, auth.agent_keys, directory, rb["decided_at"])
                if approved.status != VALID:
                    return Verdict(approved.status, [approved.reason], answers)
        registration = check_agent_record(qb, directory, auth.principal, rb["decided_at"])
        if registration.status != VALID:
            return Verdict(registration.status, [registration.reason], answers)
        if auth.budget is not None:
            budget, spend, state = auth.budget, qb.get("spend"), rb.get("budget")
            if (not isinstance(spend, dict) or not _amount(spend.get("amount"))
                    or not 0 < spend["amount"] <= budget["per_action"]
                    or spend.get("unit") != budget["unit"]
                    or set(spend) != {"amount", "unit"} or qb["action"] != "create"
                    or qb.get("content_hash") != content_hash(canonical_json(spend).encode("utf-8"))
                    or not isinstance(state, dict)
                    or any(state.get(k) != v for k, v in {
                        "principal": auth.principal, "id": budget["id"], "unit": budget["unit"],
                        "total": budget["total"], "amount": spend["amount"]}.items())
                    or not _amount(state.get("spent_before")) or not _amount(state.get("spent_after"))
                    or state["spent_after"] != state["spent_before"] + spend["amount"]
                    or state["spent_after"] > budget["total"]):
                return Verdict(INVALID, ["committed Receipt violates its Mandate budget"], answers)
        elif "spend" in qb or "budget" in rb:
            return Verdict(INVALID, ["committed spend has no root Mandate budget"], answers)
        xstate = rb.get("exposure")
        if xstate is not None:
            ex = auth.exposure
            if (ex is None or not isinstance(xstate, dict)
                    or qb.get("purpose") != ex["purpose"]
                    or any(xstate.get(k) != v for k, v in {
                        "principal": auth.principal, "id": ex["id"], "purpose": ex["purpose"],
                        "max_subjects": ex["max_subjects"]}.items())
                    or not _amount(xstate.get("subjects_before")) or not _amount(xstate.get("subjects_after"))
                    or xstate["subjects_after"] - xstate["subjects_before"] not in (0, 1)
                    or xstate["subjects_after"] > ex["max_subjects"]):
                return Verdict(INVALID, ["committed Receipt violates its Mandate exposure limit"], answers)
        warning = rb.get("warning")
        if warning is not None:
            fields = {"budget": ("spent_after", "total"), "exposure": ("subjects_after", "max_subjects")}
            kind = warning.get("kind") if isinstance(warning, dict) else None
            state = rb.get(kind) if kind in fields else None
            if (not isinstance(state, dict) or set(warning) != {"kind", "used", "limit", "ratio"}
                    or warning["used"] != state.get(fields[kind][0])
                    or warning["limit"] != state.get(fields[kind][1])
                    or not _amount(warning["used"]) or not _amount(warning["limit"]) or warning["limit"] == 0
                    or warning["ratio"] != warning["used"] * 100 // warning["limit"]):
                return Verdict(INVALID, ["Receipt warning does not match its own counters"], answers)
        if ("purpose" in qb or auth.mandate_purpose is not None) and (
                auth.purpose is None or qb.get("purpose") != auth.purpose):
            return Verdict(INVALID, ["committed purpose differs from the root Mandate's purpose"], answers)
        if qb["action"] in WRITE_ACTIONS and rb["after_hash"] != qb["content_hash"]:
            return Verdict(INVALID, ["committed content differs from what the agent signed"], answers)
        if "output_hash" in rb and (qb["action"] not in WRITE_ACTIONS or rb["output_hash"] != rb["after_hash"]):
            return Verdict(INVALID, ["Receipt output hash differs from the committed content"], answers)
        if rb.get("ingredients") != qb.get("ingredients"):
            return Verdict(INVALID, ["Receipt ingredients differ from the ones the agent signed"], answers)
        sealed = rb.get("sealed")
        if sealed is not None and (qb["action"] not in WRITE_ACTIONS or not isinstance(sealed, dict)
                or set(sealed) != {"kem_alg", "kdf", "aead", "key_id", "ciphertext_hash"}
                or (sealed["kem_alg"], sealed["kdf"], sealed["aead"]) != (KEM_ALG, KDF_ALG, AEAD_ALG)
                or not isinstance(sealed["ciphertext_hash"], str) or len(sealed["ciphertext_hash"]) != 64):
            return Verdict(INVALID, ["malformed sealed-content record in the Receipt"], answers)
        backdate = _check_backdating(bundle, qb, rb, directory)
        if backdate is not None:
            return Verdict(backdate[0], [backdate[1]], answers)
        if rb.get("retention") != qb.get("retention"):
            return Verdict(INVALID, ["Receipt retention differs from the request's"], answers)
        dst, code, problem = declared_origin(qb)
        if problem or rb.get("digital_source_type") != dst or rb.get("origin_code") != code:
            return Verdict(INVALID, ["Receipt source type or Origin Code differs from the request"], answers)
        if content is not None and content_hash(content) != rb["after_hash"]:
            return Verdict(INVALID, ["content shown differs from the committed content"], answers)
        # Nothing above is provably wrong, but without the registry an
        # unseen revocation could still apply: unknown, never valid.
        if not directory.registry_available:
            return Verdict(UNKNOWN, ["revocation registry snapshot unavailable"], answers)
        if not_checked:
            # Appendix B: a check that could not run is named, and the verdict
            # is indeterminate, never valid.
            answers["not_checked"] = list(not_checked)
            return Verdict(INDETERMINATE, [f"not checked: {', '.join(not_checked)}"], answers)
    return Verdict(VALID, [], answers)


def _check_backdating(bundle, qb, rb, directory):
    """(status, reason) when a committed Receipt's claimed time is not
    supported, else None. Uses the tolerance the site recorded."""
    if rb.get("claimed_at") != qb.get("claimed_at") or rb.get("reissue_of") != qb.get("reissue_of"):
        return INVALID, "Receipt claimed time or re-issue reference differs from the request"
    tolerance = rb.get("backdate_tolerance_ms")
    if "claimed_at" not in qb or tolerance is None:
        return None
    if not _amount(tolerance):
        return INVALID, "malformed back-dating tolerance"
    if qb.get("reissue_of") is None:
        if abs(rb["decided_at"] - qb["claimed_at"]) > tolerance:
            return INVALID, "committed record is back-dated beyond the site's tolerance"
        return None
    original = bundle.get("original")
    if original is None:
        return UNKNOWN, "original Receipt for the re-issue not provided"
    try:
        if record_id(original["receipt"]) != qb["reissue_of"]:
            return INVALID, "original evidence is not the Receipt the re-issue names"
    except (KeyError, TypeError, ValueError):
        return INVALID, "malformed original evidence"
    verdict = verify_evidence(original, directory)
    if verdict.status != VALID:
        return verdict.status, "original Receipt: " + "; ".join(verdict.reasons)
    ob = original["receipt"]["body"]
    if (ob["decision"] != "committed" or ob["action"] != qb["action"] or ob["site"] != rb["site"]
            or abs(ob["decided_at"] - qb["claimed_at"]) > tolerance):
        return INVALID, "re-issue does not match a committed original from its claimed time"
    return None


# --- Output handoff: signed input Receipt references -----------------------

MAX_LINEAGE_DEPTH = 16
MAX_LINEAGE_RECEIPTS = 128


class _LineageVerifier:
    def __init__(self, directory, evidence, resource_check=None):
        self.directory = directory
        self.resource_check = resource_check
        self.pool = {} if evidence is None else evidence
        self.active = set()
        self.visits = 0

    def inputs(self, body, principal, depth):
        refs = body.get("inputs", [])
        if (not isinstance(self.pool, dict) or len(self.pool) > MAX_LINEAGE_RECEIPTS
                or not isinstance(refs, list) or len(refs) > MAX_LINEAGE_RECEIPTS):
            return Verdict(INVALID, ["malformed or oversized input evidence"])
        lineage, seen = [], set()
        for ref in refs:
            if (not isinstance(ref, dict) or set(ref) != {"receipt", "content_hash"}
                    or not all(isinstance(ref[k], str) for k in ref)):
                return Verdict(INVALID, ["malformed input Receipt reference"])
            rid = ref["receipt"]
            if rid in seen:
                return Verdict(INVALID, ["duplicate input Receipt reference"])
            seen.add(rid)
            parent = self.pool.get(rid)
            if parent is None:
                return Verdict(INDETERMINATE, ["upstream Receipt evidence missing"])
            try:
                if record_id(parent["receipt"]) != rid:
                    return Verdict(INVALID, ["upstream Receipt does not match its reference"])
            except (KeyError, TypeError, ValueError, AttributeError):
                return Verdict(INVALID, ["malformed upstream Receipt"])
            verdict = self.verify(parent, depth=depth + 1)
            if verdict.status != VALID:
                return verdict
            rb = parent["receipt"]["body"]
            owner = verdict.answers["on_whose_authority"]["principal"]
            if rb["decision"] != "committed" or rb["action"] not in WRITE_ACTIONS or rb["after_hash"] is None:
                return Verdict(INVALID, ["upstream Receipt did not commit an output"])
            if owner != principal:
                return Verdict(INVALID, ["upstream Receipt belongs to a different principal"])
            if ref["content_hash"] != rb["after_hash"]:
                return Verdict(INVALID, ["input hash differs from upstream output"])
            lineage.append({"receipt": rid, "agent": rb["agent"], "principal": owner,
                            "ancestors": verdict.answers.get("lineage", [])})
        return Verdict(VALID, answers={"lineage": lineage})

    def verify(self, bundle, content=None, depth=0):
        if depth > MAX_LINEAGE_DEPTH or self.visits >= MAX_LINEAGE_RECEIPTS:
            return Verdict(INDETERMINATE, ["input lineage verification limit reached"])
        self.visits += 1
        try:
            rid = record_id(bundle["receipt"])
            if rid in self.active:
                return Verdict(INVALID, ["input Receipt lineage cycle"])
            self.active.add(rid)
            try:
                own = _verify_single_evidence(bundle, self.directory, content, self.resource_check)
                if own.status != VALID or bundle["receipt"]["body"]["decision"] != "committed":
                    return own
                lineage = self.inputs(bundle["request"]["body"],
                    own.answers["on_whose_authority"]["principal"], depth)
                if lineage.status != VALID:
                    return Verdict(lineage.status, lineage.reasons, own.answers)
                own.answers.update(lineage.answers)
                return own
            finally:
                self.active.remove(rid)
        except (KeyError, TypeError, ValueError, AttributeError):
            return Verdict(INVALID, ["malformed Receipt lineage evidence"])


def verify_evidence(bundle: dict, directory: IdentityDirectory, content: bytes | None = None,
                    resource_check: Callable[[str, str], bool] | None = None) -> Verdict:
    """Verify signatures, authority, Seal inclusion and all declared ancestors.

    Ancestors are a bounded flat map keyed by Receipt body hash. Each input
    commits to the producer's exact output hash and must reach the same principal.
    Signatures attest declared dependencies; they do not attest actual computation.
    `resource_check(resource, ref)` lets a party holding the site's pepper
    confirm a personal-resource reference; without it the reference is bound
    through the request id only.
    """
    if not isinstance(bundle, dict):
        return Verdict(INVALID, ["malformed evidence bundle"])
    if not isinstance(bundle.get("receipt"), dict) or "body" not in bundle["receipt"]:
        return Verdict(INDETERMINATE, ["no receipt"])
    return _LineageVerifier(directory, bundle.get("upstream_evidence"), resource_check).verify(bundle, content)


# --- Reconciliation: the agent's own claim log against the site's Receipts --

CLAIM_FIELDS = ("site", "agent", "action", "decision", "before_hash", "after_hash")


def issue_claim(agent: Signer, request: dict, site: str, decision: str, before_hash: str | None,
                after_hash: str | None, claimed_at: int) -> dict:
    """The agent's own signed statement of what it did: which request it sent
    to which site and the outcome it says it got. Kept in the agent's log."""
    body = request["body"]
    return agent.sign_body({"schema": SCHEMA, "type": "claim", "agent": agent_id(agent.public_key_hex),
        "agent_key": agent.public_key_hex, "request": record_id(request), "site": site,
        "action": body.get("action"), "decision": decision, "before_hash": before_hash,
        "after_hash": after_hash, "claimed_at": claimed_at})


def claim_from_outcome(agent: Signer, request: dict, outcome: dict, claimed_at: int) -> dict:
    """A claim repeating the Receipt the agent received, as an honest agent logs it."""
    rb = outcome["receipt"]["body"]
    return issue_claim(agent, request, rb["site"], rb["decision"], rb["before_hash"],
                       rb["after_hash"], claimed_at)


@dataclass
class Reconciliation:
    """Result of comparing an agent's claim log with a site's Receipts.

    matched:   (claim id, Receipt id) pairs that agree on every compared field
    missing:   claims with no Receipt for that request at that site
    unclaimed: Receipts naming the agent that no claim accounts for
    altered:   a claim and a Receipt for the same request that disagree,
               with the names of the fields that differ
    invalid:   claims or Receipts whose signature or form does not check out
    """
    matched: list[tuple[str, str]] = field(default_factory=list)
    missing: list[dict] = field(default_factory=list)
    unclaimed: list[dict] = field(default_factory=list)
    altered: list[dict] = field(default_factory=list)
    invalid: list[dict] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        return not (self.missing or self.unclaimed or self.altered or self.invalid)


def _valid_claim(claim: Any) -> bool:
    if not _verify_record(claim, "agent_key"):
        return False
    body = claim["body"]
    return (body.get("schema") == SCHEMA and body.get("type") == "claim"
            and body.get("agent") == agent_id(body["agent_key"])
            and isinstance(body.get("request"), str) and isinstance(body.get("site"), str))


def reconcile(agent_claims: Iterable[dict], receipts: Iterable[dict], agent: str | None = None,
              directory: IdentityDirectory | None = None) -> Reconciliation:
    """Compare what an agent says it did with what the site's Receipts say.

    Claims and Receipts are paired by request id and site. Only Receipts
    naming `agent` (or, when it is omitted, an agent that made a valid claim)
    take part. A request can have several Receipts (a replayed copy gets its
    own refusal), so each claim takes the first Receipt that agrees with it,
    and any Receipt left over is unclaimed. With `directory`, each Receipt
    must also be signed by its site's published key at its own time.
    """
    result = Reconciliation()
    claims = []
    for claim in agent_claims:
        if _valid_claim(claim):
            claims.append(claim)
        else:
            result.invalid.append({"kind": "claim", "record": claim, "reason": "claim signature or form invalid"})
    agents = {agent} if agent is not None else {c["body"]["agent"] for c in claims}
    pool: dict[tuple[str, str], list[dict]] = {}
    for receipt in receipts:
        ok = _verify_record(receipt, "site_key") and receipt["body"].get("type") == "receipt"
        if ok and directory is not None:
            rb = receipt["body"]
            ok = check_site_key(directory, rb.get("site"), rb.get("site_key"), rb.get("decided_at")).status == VALID
        if not ok:
            result.invalid.append({"kind": "receipt", "record": receipt, "reason": "Receipt signature or form invalid"})
            continue
        rb = receipt["body"]
        if rb.get("agent") in agents:
            pool.setdefault((rb.get("request"), rb.get("site")), []).append(receipt)
    for claim in claims:
        cb = claim["body"]
        if cb["agent"] not in agents:
            continue
        candidates = pool.get((cb["request"], cb["site"]), [])
        exact = next((r for r in candidates
                      if all(r["body"].get(f) == cb.get(f) for f in CLAIM_FIELDS)), None)
        if exact is not None:
            candidates.remove(exact)
            result.matched.append((record_id(claim), record_id(exact)))
        elif candidates:
            receipt = candidates.pop(0)
            fields = [f for f in CLAIM_FIELDS if receipt["body"].get(f) != cb.get(f)]
            result.altered.append({"claim": claim, "receipt": receipt, "fields": fields})
        else:
            result.missing.append({"claim": claim, "reason": "no Receipt for this request at this site"})
    for leftovers in pool.values():
        result.unclaimed.extend({"receipt": r, "reason": "no claim accounts for this Receipt"} for r in leftovers)
    return result


# --- Output fingerprints: which action produced this content? ---------------

def which_action_made(content_hash_hex: str, log, directory: IdentityDirectory | None = None) -> dict | None:
    """The first committed Receipt whose output is `content_hash_hex`.

    `log` is a gateway (its signed Receipts are used) or a list of Receipts.
    Receipts with a bad signature are skipped; with `directory`, so are
    Receipts not signed by the site's published key at their time. The first
    producer is returned: later actions that wrote the same bytes again are
    not reported. Older Receipts without `output_hash` match on `after_hash`.
    """
    receipts = log.receipts if isinstance(log, SiteGateway) else log
    for receipt in receipts:
        if not _verify_record(receipt, "site_key"):
            continue
        rb = receipt["body"]
        if rb.get("type") != "receipt" or rb.get("decision") != "committed" or rb.get("action") not in WRITE_ACTIONS:
            continue
        if directory is not None and check_site_key(
                directory, rb.get("site"), rb.get("site_key"), rb.get("decided_at")).status != VALID:
            continue
        if rb.get("output_hash", rb.get("after_hash")) == content_hash_hex:
            return copy.deepcopy(receipt)
    return None
