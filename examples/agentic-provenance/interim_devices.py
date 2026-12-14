"""
Approval devices under the interim profile, TIP for AI Agents 1.12
(Section 23.2 item 18).

From 1.12 a device counts as a separate device or a roaming authenticator for
TIP Approval (item 16) only through an interim device record. What keeps an
agent's key off the list is who may add a device, not what the device says
it is.

The record, typ tip-interim-device/1, has a body {owner, credential_id,
public_key (a COSE key), rp_id, class, aaguid, attestation, label,
endorsed_by, not_before, expires} and, for a first device, vp and
verified_at. Its endorsement sits beside the body, outside the body's
canonical bytes:

- a first device (endorsed_by "verified") is endorsed by the Verification
  Provider's ML-DSA-65 signature over the body's canonical bytes under the
  FIPS 204 context "TIP/1/tip-interim-device/1";
- every later device is endorsed by a WebAuthn assertion from a device
  already usable, whose challenge is the SHAKE-256 digest (256 bits) of the
  new body's canonical bytes.

The owner registers the record on TIP by that digest. It takes effect at the
later of not_before and the ledger time of its registration, counts only if
registered within 10 minutes after not_before (and, for a first device,
within 10 minutes after verified_at, while the provider is active), and
approves or endorses nothing until 24 hours after it takes effect. A
credential with the backup-eligible flag never counts. A record whose digest
was registered and then retracted never counts again. An approval carries
device_chain, the approving device's record and every record back to a first
device (at most ten); any failure is refused with device_not_usable.

What this does not prove: the class is what the person declared when the
device was added, confirmed only by an attestation statement where there is
one. Synthetic keys and data only.

License: TIPCL-1.0 (see ../../LICENSE.txt).
"""

from __future__ import annotations

from typing import Callable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import tip_agentic as ta
import tip_approval as tap

TYP = "tip-interim-device/1"
CONTEXT = b"TIP/1/tip-interim-device/1"
CLASSES = tap.CLASSES
MINUTE, HOUR, DAY = 60_000, 3_600_000, 86_400_000
WAIT_MS = 24 * HOUR
MAX_LIFETIME_MS = 365 * DAY
REGISTER_WINDOW_MS = 10 * MINUTE
VP_WINDOW_MS = 10 * MINUTE
MAX_CHAIN = 10
MAX_DEVICES = 10


class DeviceRefused(ValueError):
    """The client will not record this device."""


# -- COSE keys (RFC 9052 / 9053): EC2, P-256, ES256 ---------------------------

def _cbor_int(n: int) -> bytes:
    major, val = (0, n) if n >= 0 else (1, -1 - n)
    if val < 24:
        return bytes([major << 5 | val])
    if val < 256:
        return bytes([major << 5 | 24, val])
    raise ValueError("integer out of range for a COSE key")


def _cbor_bytes(b: bytes) -> bytes:
    if len(b) < 24:
        return bytes([2 << 5 | len(b)]) + b
    if len(b) < 256:
        return bytes([2 << 5 | 24, len(b)]) + b
    raise ValueError("byte string out of range for a COSE key")


def cose_key(public_key_pem: str) -> str:
    """The credential public key as a COSE_Key (kty EC2, alg ES256, crv P-256),
    CBOR-encoded, in hex."""
    key = serialization.load_pem_public_key(public_key_pem.encode())
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        raise ValueError("only P-256 credentials are supported here")
    n = key.public_numbers()
    entries = [(1, 2), (3, -7), (-1, 1), (-2, n.x.to_bytes(32, "big")), (-3, n.y.to_bytes(32, "big"))]
    out = bytes([5 << 5 | len(entries)])
    for k, v in entries:
        out += _cbor_int(k) + (_cbor_int(v) if isinstance(v, int) else _cbor_bytes(v))
    return out.hex()


def _cbor_item(b: bytes, i: int):
    head, i = b[i], i + 1
    major, info = head >> 5, head & 0x1F
    if info < 24:
        val = info
    elif info == 24:
        val, i = b[i], i + 1
    else:
        raise ValueError("unsupported CBOR length")
    if major == 0:
        return val, i
    if major == 1:
        return -1 - val, i
    if major == 2:
        return b[i:i + val], i + val
    raise ValueError("unsupported CBOR item in a COSE key")


def pem_from_cose(cose_hex: str) -> str:
    b = bytes.fromhex(cose_hex)
    if not b or b[0] >> 5 != 5:
        raise ValueError("a COSE key is a CBOR map")
    count, i, m = b[0] & 0x1F, 1, {}
    for _ in range(count):
        k, i = _cbor_item(b, i)
        v, i = _cbor_item(b, i)
        m[k] = v
    if i != len(b) or m.get(1) != 2 or m.get(3) != -7 or m.get(-1) != 1:
        raise ValueError("not an EC2 P-256 ES256 COSE key")
    x, y = m.get(-2), m.get(-3)
    if not (isinstance(x, bytes) and isinstance(y, bytes) and len(x) == len(y) == 32):
        raise ValueError("bad EC2 coordinates")
    key = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"),
                                        ec.SECP256R1()).public_key()
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


# -- The record ---------------------------------------------------------------

def body_bytes(body: dict) -> bytes:
    return ta.canonical_json(body).encode("utf-8")


def digest(body: dict) -> str:
    """SHAKE-256 (256 bits) of the body's canonical bytes, in hex: what the
    owner registers and what a later device's endorsement signs."""
    return ta.shake256(body_bytes(body))


def vp_thumbprint(public_key_hex: str) -> str:
    return ta.shake256(bytes.fromhex(public_key_hex))


def device_body(owner: str, authenticator: tap.Authenticator, cls: str, *, label: str, endorsed_by,
                not_before: int, expires: int, vp: dict | None = None, verified_at: int | None = None,
                aaguid: str = "00000000-0000-0000-0000-000000000000", attestation=None) -> dict:
    """The owner's client writes the body. It refuses a class other than
    separate_device or roaming, a synced (backup-eligible) credential, a
    lifetime over one year, and a first device without vp and verified_at."""
    if cls not in CLASSES:
        raise DeviceRefused("class must be separate_device or roaming")
    if authenticator.backup_eligible:
        raise DeviceRefused("a synced (backup-eligible) credential is never recorded as an approval device")
    if not not_before < expires <= not_before + MAX_LIFETIME_MS:
        raise DeviceRefused("expires must be after not_before and no more than one year after it")
    body = {"typ": TYP, "v": 1, "owner": owner, "credential_id": authenticator.credential_id,
            "public_key": cose_key(authenticator.public_key_pem), "rp_id": authenticator.rp_id,
            "class": cls, "aaguid": aaguid, "attestation": attestation, "label": label,
            "endorsed_by": endorsed_by, "not_before": not_before, "expires": expires}
    if endorsed_by == "verified":
        if not isinstance(vp, dict) or not isinstance(verified_at, int):
            raise DeviceRefused("a first device names its Verification Provider and verified_at")
        body.update({"vp": vp, "verified_at": verified_at})
    return body


def first_device(vp_signer: ta.Signer, body: dict) -> dict:
    """In a verified session: the Verification Provider endorses the body."""
    sig = vp_signer._sk.sign(body_bytes(body), CONTEXT)
    return {"body": body, "endorsement": {"vp_signature": sig.hex()}}


def later_device(endorser: tap.Authenticator, body: dict, origin: str = tap.ORIGINS[0]) -> dict:
    """A device already usable endorses the new body: the person sees the label
    and class being added, then makes the check."""
    return {"body": body, "endorsement": {"webauthn": endorser.assert_(bytes.fromhex(digest(body)), origin)}}


def link(record: dict, ctid: str) -> dict:
    """endorsed_by for the next device: this record's CTID and digest."""
    return {"ctid": ctid, "digest": digest(record["body"])}


def chain_entry(record: dict, ctid: str) -> dict:
    return {"ctid": ctid, "record": record}


# -- What a site reads from TIP ----------------------------------------------

class DeviceLedger:
    """The ledger reads item 18 needs, as three callables:

    resolve(ctid, digest, owner) -> (ok, reason, ledger time ms): a committed
        registration of this digest by this TIP-ID;
    retracted(owner, digest) -> None | "withdrawn" | "disputed": whether any
        registration of the digest was retracted, read under item 6;
    vp(vp_id) -> (status, public_key_hex) where status is "active",
        "inactive", "disputed" or "unavailable", read under item 6."""

    def __init__(self, resolve: Callable, retracted: Callable, vp: Callable) -> None:
        self.resolve, self.retracted, self.vp = resolve, retracted, vp


class MemoryLedger(DeviceLedger):
    """A stand-in ledger for tests without a node."""

    def __init__(self) -> None:
        self.entries: dict[str, tuple[str, str, int]] = {}   # ctid -> (digest, owner, ledger time)
        self.retractions: set[str] = set()
        self.vps: dict[str, tuple[str, str]] = {}
        super().__init__(self._resolve, self._retracted, lambda vp_id: self.vps.get(vp_id, ("unavailable", None)))

    def register(self, record: dict, owner: str, at: int) -> str:
        ctid = f"tip://c/AG-dev-{len(self.entries)}"
        self.entries[ctid] = (digest(record["body"]), owner, at)
        return ctid

    def _resolve(self, ctid, d, owner):
        e = self.entries.get(ctid)
        if e is None:
            return False, "registration not committed", None
        if e[0] != d:
            return False, "the registration is not this record's digest", None
        if e[1] != owner:
            return False, "the registration is not signed by the expected TIP-ID", None
        return True, "", e[2]

    def _retracted(self, owner, d):
        return "withdrawn" if any(self.entries[c][0] == d and self.entries[c][1] == owner
                                  for c in self.retractions) else None


def node_ledger(node_url: str, directory) -> DeviceLedger:
    """Reads from a TIP node; retractions and the provider's record are read
    from every node of `directory` under item 6 (tip_node.TipNodeDirectory)."""
    import seal_anchor as sa
    return DeviceLedger(lambda ctid, d, owner: sa.read_digest_anchor(node_url, d, ctid, owner),
                        directory.digest_retracted, directory.vp_record)


# -- The check (site at check 10 and 12; verifier of Appendix B) --------------

def _assertion_problem(assertion, challenge: bytes, rec: dict, origins, prior=None) -> str | None:
    if not isinstance(assertion, dict) or assertion.get("credential_id") != rec["credential_id"]:
        return "the assertion is not from the recorded credential"
    try:
        pem = pem_from_cose(rec["public_key"])
    except (ValueError, TypeError):
        return "the record's public_key is not a usable COSE key"
    return tap.verify_assertion(assertion, challenge, pem, rec["rp_id"], tuple(origins), prior)


def check_chain(chain, approver: str, at: int, ledger: DeviceLedger | None, origins=tap.ORIGINS,
                assertion: dict | None = None, challenge: bytes | None = None,
                prior_sign_count: int | None = None, check_withdrawal: bool = True) -> tuple[str | None, dict]:
    """Every check of item 18 for `chain` (approving device first, a first
    device last), with the approving device usable at `at`. With `assertion`
    and `challenge`, also the approval's assertion under the approving
    device's key. Returns (problem or None, {"public_key", "class", "ctid"})."""
    if ledger is None:
        return "this site reads no interim device records", {}
    if not isinstance(chain, list) or not chain:
        return "no device_chain was sent", {}
    if len(chain) > MAX_CHAIN:
        return f"the device chain is longer than {MAX_CHAIN} records", {}
    times: list[int] = []
    for n, entry in enumerate(chain):
        rec = (entry or {}).get("record") if isinstance(entry, dict) else None
        body = (rec or {}).get("body") if isinstance(rec, dict) else None
        if not isinstance(body, dict) or body.get("typ") != TYP:
            return f"chain record {n} is not a {TYP}", {}
        if body.get("owner") != approver:
            return f"chain record {n} is not the approver's device", {}
        if body.get("class") not in CLASSES:
            return f"chain record {n} has class {body.get('class')!r}", {}
        nb, ex = body.get("not_before"), body.get("expires")
        if not (isinstance(nb, int) and isinstance(ex, int) and nb < ex <= nb + MAX_LIFETIME_MS):
            return f"chain record {n} has a lifetime over one year", {}
        ok, why, ledger_time = ledger.resolve(entry.get("ctid"), digest(body), approver)
        if not ok:
            return f"chain record {n} is not registered by the approver's TIP-ID: {why}", {}
        if ledger_time > nb + REGISTER_WINDOW_MS:
            return f"chain record {n} was registered more than 10 minutes after its not_before", {}
        times.append(ledger_time)
        last = n == len(chain) - 1
        if body.get("endorsed_by") == "verified":
            if not last:
                return f"chain record {n} is a first device but the chain goes on", {}
        elif last:
            return "the chain does not end at a first device", {}
        else:
            nxt = chain[n + 1]
            nb_body = ((nxt or {}).get("record") or {}).get("body") if isinstance(nxt, dict) else None
            if body.get("endorsed_by") != {"ctid": nxt.get("ctid"), "digest": digest(nb_body or {})}:
                return f"chain record {n} does not name the next record as its endorser", {}
    effective = [max(c["record"]["body"]["not_before"], t) for c, t in zip(chain, times)]
    for n, entry in enumerate(chain):
        body, endorsement = entry["record"]["body"], entry["record"].get("endorsement") or {}
        if body["endorsed_by"] == "verified":
            vp = body.get("vp") or {}
            status, pk = ledger.vp(vp.get("vp_id"))
            if status != "active":
                return f"the Verification Provider of the first device is {status}", {}
            if vp.get("key_thumbprint") != vp_thumbprint(pk):
                return "the first device names a provider key the ledger no longer lists", {}
            if not isinstance(body.get("verified_at"), int) \
                    or not 0 <= times[n] - body["verified_at"] <= VP_WINDOW_MS:
                return "the first device was registered more than 10 minutes after verified_at", {}
            try:
                from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
                MLDSA65PublicKey.from_public_bytes(bytes.fromhex(pk)).verify(
                    bytes.fromhex(endorsement.get("vp_signature", "")), body_bytes(body), CONTEXT)
            except Exception:
                return "the Verification Provider's signature on the first device does not verify", {}
        else:
            endorser = chain[n + 1]["record"]["body"]
            t = times[n]
            if t < effective[n + 1] + WAIT_MS:
                return f"chain record {n + 1} endorsed before its 24-hour wait ended", {}
            if t > endorser["expires"]:
                return f"chain record {n + 1} had expired when it endorsed", {}
            why = _assertion_problem(endorsement.get("webauthn"), bytes.fromhex(digest(body)), endorser, origins)
            if why:
                return f"the endorsement of chain record {n} does not verify: {why}", {}
    head = chain[0]["record"]["body"]
    if at > head["expires"]:
        return "the approving device's record has expired", {}
    if at < effective[0] + WAIT_MS:
        return "the approving device is still within its 24-hour wait", {}
    if assertion is not None:
        why = _assertion_problem(assertion, challenge, head, origins, prior_sign_count)
        if why:
            return why, {}
    if check_withdrawal:
        seen = ledger.retracted(approver, digest(head))
        if seen == "withdrawn":
            return "the approving device's record was retracted", {}
        if seen == "disputed":
            return "one node alone reports the approving device's record retracted; see status_seen.dissent", {}
    return None, {"public_key": head["public_key"], "class": head["class"], "ctid": chain[0]["ctid"]}


def enroll_first_device(ledger: MemoryLedger, owner: str, authenticator: tap.Authenticator, at: int,
                        vp_signer: ta.Signer | None = None, vp_id: str = "tip://vp/v_test",
                        cls: str = "separate_device", label: str = "phone") -> list[dict]:
    """Tests only: a first device recorded in a verified session at `at` on a
    stand-in ledger, with an active stand-in provider. Returns device_chain."""
    vp_signer = vp_signer or ta.Signer.generate()
    ledger.vps[vp_id] = ("active", vp_signer.public_key_hex)
    body = device_body(owner, authenticator, cls, label=label, endorsed_by="verified", not_before=at,
                       expires=at + MAX_LIFETIME_MS,
                       vp={"vp_id": vp_id, "key_thumbprint": vp_thumbprint(vp_signer.public_key_hex)},
                       verified_at=at)
    record = first_device(vp_signer, body)
    return [chain_entry(record, ledger.register(record, owner, at))]
