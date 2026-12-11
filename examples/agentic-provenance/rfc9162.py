"""
The receipt log of TIP for AI Agents 1.11 (Section 12.2): RFC 9162 tree shape
and proofs, hashed with SHAKE-256, and TIP Seals (tip-seal/1).

Section 12.2 says the receipt log uses the tree shape and proofs of RFC 9162,
with SHAKE-256 and the RFC 9162 leaf and node prefixes, that a leaf is the
SHAKE-256 digest of a signed object's canonical bytes, that the log offers
consistency proofs between any two sizes, and that an implementation keeps
the right edge of complete subtrees instead of rebuilding the tree on each
append. It also notes that TIP's shared/merkle.js builds a different tree
with no consistency proofs. This module is the log Section 12.2 describes;
it does not touch shared/merkle.js or the node's state tree.

Hashing (RFC 9162, Section 2.1.1), with H = SHAKE-256 (32 bytes) or SHA-256:

    leaf hash  = H(0x00 || leaf bytes)
    node hash  = H(0x01 || left || right)
    empty tree = H("")

Here the leaf bytes are the 32-byte SHAKE-256 digest of the signed object's
canonical JSON, which is the record id of this example (ta.record_id).

A TIP Seal is signed by the site's receipt key:

    {"typ": "tip-seal/1", "log_id", "size", "root", "sealed_at",
     "receipt_key_id", "prev"}

`prev` is the digest of the previous seal (null for the first). A verifier
checks each seal's signature, that `prev` links the chain, and that each new
seal extends the last with an RFC 9162 consistency proof.

License: TIPCL-1.0 (see ../../LICENSE.txt).
"""

from __future__ import annotations

import hashlib

import tip_agentic as ta

HASHES = {
    "shake256": lambda b: hashlib.shake_256(b).digest(32),
    "sha256": lambda b: hashlib.sha256(b).digest(),
}


def _largest_power_of_two_below(n: int) -> int:
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


class MerkleLog:
    """Append-only RFC 9162 log. Appends cost O(log n) and keep only the right
    edge of complete subtrees for the current root; leaf hashes are kept so
    the log can serve inclusion and consistency proofs for any size."""

    def __init__(self, hash_name: str = "shake256") -> None:
        self.h = HASHES[hash_name]
        self.hash_name = hash_name
        self._leaves: list[bytes] = []       # leaf hashes
        self._edge: list[tuple[int, bytes]] = []  # (subtree size, hash), largest first
        self._memo: dict[tuple[int, int], bytes] = {}

    # -- hashing ---------------------------------------------------------
    def leaf_hash(self, data: bytes) -> bytes:
        return self.h(b"\x00" + data)

    def node_hash(self, left: bytes, right: bytes) -> bytes:
        return self.h(b"\x01" + left + right)

    # -- appending --------------------------------------------------------
    def append(self, data: bytes) -> int:
        """Add one leaf; returns its index."""
        lh = self.leaf_hash(data)
        self._leaves.append(lh)
        node = (1, lh)
        while self._edge and self._edge[-1][0] == node[0]:
            size, left = self._edge.pop()
            node = (size * 2, self.node_hash(left, node[1]))
        self._edge.append(node)
        return len(self._leaves) - 1

    def __len__(self) -> int:
        return len(self._leaves)

    def head(self) -> bytes:
        """Root of the whole log from the right edge, without rebuilding."""
        if not self._edge:
            return self.h(b"")
        acc = self._edge[-1][1]
        for _, left in reversed(self._edge[:-1]):
            acc = self.node_hash(left, acc)
        return acc

    # -- tree hashes over ranges (RFC 9162, Section 2.1.1) ----------------
    def _mth(self, lo: int, hi: int) -> bytes:
        n = hi - lo
        if n == 0:
            return self.h(b"")
        if n == 1:
            return self._leaves[lo]
        key = (lo, hi)
        if key not in self._memo:
            k = _largest_power_of_two_below(n)
            self._memo[key] = self.node_hash(self._mth(lo, lo + k), self._mth(lo + k, hi))
        return self._memo[key]

    def root(self, size: int | None = None) -> bytes:
        size = len(self) if size is None else size
        if not 0 <= size <= len(self):
            raise ValueError("size is beyond the log")
        return self._mth(0, size)

    # -- proofs (RFC 9162, Sections 2.1.3.1 and 2.1.4.1) -------------------
    def inclusion_proof(self, index: int, size: int | None = None) -> list[bytes]:
        size = len(self) if size is None else size
        if not 0 <= index < size <= len(self):
            raise ValueError("index or size out of range")

        def path(m: int, lo: int, hi: int) -> list[bytes]:
            n = hi - lo
            if n == 1:
                return []
            k = _largest_power_of_two_below(n)
            if m < k:
                return path(m, lo, lo + k) + [self._mth(lo + k, hi)]
            return path(m - k, lo + k, hi) + [self._mth(lo, lo + k)]

        return path(index, 0, size)

    def consistency_proof(self, old: int, new: int | None = None) -> list[bytes]:
        new = len(self) if new is None else new
        if not 0 < old <= new <= len(self):
            raise ValueError("sizes out of range")

        def subproof(m: int, lo: int, hi: int, complete: bool) -> list[bytes]:
            n = hi - lo
            if m == n:
                return [] if complete else [self._mth(lo, hi)]
            k = _largest_power_of_two_below(n)
            if m <= k:
                return subproof(m, lo, lo + k, complete) + [self._mth(lo + k, hi)]
            return subproof(m - k, lo + k, hi, False) + [self._mth(lo, lo + k)]

        return [] if old == new else subproof(old, 0, new, True)


# -- verification (RFC 9162, Sections 2.1.3.2 and 2.1.4.2) -----------------

def verify_inclusion(hash_name: str, leaf_data: bytes, index: int, size: int,
                     proof: list[bytes], root: bytes) -> bool:
    h = HASHES[hash_name]
    if not 0 <= index < size:
        return False
    fn, sn = index, size - 1
    r = h(b"\x00" + leaf_data)
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = h(b"\x01" + p + r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = h(b"\x01" + r + p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(hash_name: str, old: int, new: int, old_root: bytes, new_root: bytes,
                       proof: list[bytes]) -> bool:
    h = HASHES[hash_name]
    if not 0 < old <= new:
        return False
    if old == new:
        return proof == [] and old_root == new_root
    if not proof:
        return False
    if old & (old - 1) == 0:          # old is a power of two: its root starts the path
        proof = [old_root] + list(proof)
    fn, sn = old - 1, new - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = proof[0]
    for c in proof[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = h(b"\x01" + c + fr)
            sr = h(b"\x01" + c + sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = h(b"\x01" + sr + c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == old_root and sr == new_root


# -- TIP Seals (tip-seal/1) ---------------------------------------------------

def receipt_key_id(public_key_hex: str) -> str:
    """Thumbprint of a receipt key: SHAKE-256 of its bytes (interim key
    records name keys by thumbprint, Section 23.2 item 9)."""
    return ta.shake256(bytes.fromhex(public_key_hex))


def seal(signer: ta.Signer, log_id: str, log: MerkleLog, sealed_at: int, prev: dict | None) -> dict:
    """Sign a tip-seal/1 over the log as it is now."""
    return signer.sign_body({"typ": "tip-seal/1", "log_id": log_id, "size": len(log),
                             "root": log.head().hex(), "sealed_at": sealed_at,
                             "receipt_key_id": receipt_key_id(signer.public_key_hex),
                             "receipt_key": signer.public_key_hex,
                             "prev": ta.record_id(prev) if prev is not None else None})


def verify_seal_chain(seals: list[dict], proofs: list[list[str]], hash_name: str = "shake256") -> tuple[bool, str]:
    """Each seal signed by the key it names, `prev` linking the chain, sizes
    never shrinking, and each seal proven to extend the previous one by an
    RFC 9162 consistency proof (`proofs[i]` takes seal i-1 to seal i)."""
    for i, s in enumerate(seals):
        b = s.get("body", {})
        if b.get("typ") != "tip-seal/1" or not ta._verify_record(s, "receipt_key"):
            return False, f"seal {i}: not a validly signed tip-seal/1"
        if b["receipt_key_id"] != receipt_key_id(b["receipt_key"]):
            return False, f"seal {i}: receipt_key_id does not match the key"
        if i == 0:
            if b.get("prev") is not None:
                return False, "first seal names a previous seal"
            continue
        a = seals[i - 1]["body"]
        if b["prev"] != ta.record_id(seals[i - 1]) or b["log_id"] != a["log_id"]:
            return False, f"seal {i}: does not link to the previous seal"
        if b["size"] < a["size"] or b["sealed_at"] < a["sealed_at"]:
            return False, f"seal {i}: goes back in size or time"
        if b["size"] > a["size"] and not verify_consistency(
                hash_name, a["size"], b["size"], bytes.fromhex(a["root"]), bytes.fromhex(b["root"]),
                [bytes.fromhex(x) for x in proofs[i]]):
            return False, f"seal {i}: does not extend the previous seal (consistency proof fails)"
        if b["size"] == a["size"] and b["root"] != a["root"]:
            return False, f"seal {i}: same size, different root (a split view)"
    return True, ""


def fork_proven(a: dict, b: dict, proof: list[str] | None = None, hash_name: str = "shake256") -> bool:
    """Item 9 of Section 23.2: two validly signed seals of one log by the
    same receipt key prove a fork when they have the same size and different
    roots, or when the offered consistency proof does not join them. (A
    missing proof is not by itself a proof of a fork; this is not witnessing.)"""
    if not (ta._verify_record(a, "receipt_key") and ta._verify_record(b, "receipt_key")):
        return False
    x, y = sorted((a["body"], b["body"]), key=lambda s: s["size"])
    if x["typ"] != "tip-seal/1" or y["typ"] != "tip-seal/1" or x["log_id"] != y["log_id"] \
            or x["receipt_key"] != y["receipt_key"]:
        return False
    if x["size"] == y["size"]:
        return x["root"] != y["root"]
    if proof is None:
        return False
    return not verify_consistency(hash_name, x["size"], y["size"], bytes.fromhex(x["root"]),
                                  bytes.fromhex(y["root"]), [bytes.fromhex(p) for p in proof])
