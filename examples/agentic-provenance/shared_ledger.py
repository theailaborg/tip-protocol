"""
One shared counter for limits that span sites, with escrow leases for outages.

`SharedLimitLedger` is the single authority for a shared limit (a principal
budget, or a cap on distinct data subjects). It keeps the invariant from the
EMILIA draft (draft-schrock-ep-bounded-capability-receipts-06, Section 9):

    reserved + consumed + leased <= total

Reserve first; move a reservation to consumed at the effect boundary
(`commit`); give it back only when the action did not happen (`release`).
`leased` is our extension for disconnected sites, which EMILIA leaves out of
scope (its Section 17) and describes without an implementation (Sections
11.1 and 19): a site may take an escrow lease of N units with an expiry,
spend only those units while it cannot reach the ledger, and settle when it
reconnects, which returns the units it did not use. A lease that expires
unsettled stays held, because the ledger cannot know what the site spent
(EMILIA keeps unknown outcomes consumed for the same reason).

`LedgerLink` is one site's connection to the ledger; setting `online = False`
models a partition. This is an in-memory, single-process model; the same
rules kept in a database that survives crashes and is shared by several
processes are in durable_ledger.py. Synthetic data only.

License: TIPCL-1.0 (see ../../LICENSE.txt).
"""

from __future__ import annotations

import copy
import secrets
import threading
from typing import Callable, Iterable

import tip_agentic as ta
from tip_agentic import LedgerUnavailable, LimitExceeded


class SharedLimitLedger:
    def __init__(self, signer: ta.Signer, ledger_identity: str, clock: Callable[[], int]) -> None:
        self.signer = signer
        self.ledger_identity = ledger_identity
        self.clock = clock
        self._limits: dict[str, dict] = {}
        self._reservations: dict[str, dict] = {}
        self._leases: dict[str, dict] = {}
        self._lock = threading.RLock()

    # -- limits ------------------------------------------------------------
    def ensure_limit(self, limit_id: str, total: int, unit: str) -> None:
        """Define a limit once. A different total or unit later is refused,
        so a new root Mandate cannot reset an established limit."""
        if not ta._amount(total) or total <= 0 or not isinstance(unit, str) or not unit:
            raise ValueError("a shared limit needs a positive integer total and a unit")
        with self._lock:
            limit = self._limits.get(limit_id)
            if limit is None:
                self._limits[limit_id] = {"total": total, "unit": unit, "reserved": 0, "consumed": 0,
                                          "leased": 0, "subjects": set(), "seq": 0}
            elif (limit["total"], limit["unit"]) != (total, unit):
                raise ValueError("shared limit is already defined with another total or unit")

    def state(self, limit_id: str) -> dict:
        with self._lock:
            limit = self._limits[limit_id]
            used = limit["reserved"] + limit["consumed"]
            return {"total": limit["total"], "unit": limit["unit"], "reserved": limit["reserved"],
                    "consumed": limit["consumed"], "leased": limit["leased"],
                    "available": limit["total"] - used - limit["leased"], "seq": limit["seq"]}

    def _check(self, limit: dict) -> None:
        if limit["reserved"] + limit["consumed"] + limit["leased"] > limit["total"]:
            raise AssertionError("shared limit invariant broken")  # never expected

    # -- reserve, commit, release -----------------------------------------
    def reserve(self, limit_id: str, amount: int, subject: str | None = None) -> dict:
        """Hold `amount` units, or nothing when `subject` is already counted.
        Returns {token, amount, before, after}; before/after count units in
        use (reserved + consumed). Raises LimitExceeded and changes nothing
        when the units are not available, including units leased to sites."""
        if not ta._amount(amount) or amount == 0:
            raise ValueError("reserve a positive integer amount")
        with self._lock:
            limit = self._limits[limit_id]
            effective = 0 if subject is not None and subject in limit["subjects"] else amount
            before = limit["reserved"] + limit["consumed"]
            if before + limit["leased"] + effective > limit["total"]:
                raise LimitExceeded(self.state(limit_id))
            limit["reserved"] += effective
            limit["seq"] += 1
            self._check(limit)
            token = secrets.token_hex(16)
            self._reservations[token] = {"limit": limit_id, "amount": effective, "subject": subject,
                                         "state": "reserved"}
            return {"token": token, "amount": effective, "before": before, "after": before + effective}

    def commit(self, token: str) -> None:
        with self._lock:
            r = self._reservations[token]
            if r["state"] != "reserved":
                raise ValueError(f"reservation is already {r['state']}")
            limit = self._limits[r["limit"]]
            limit["reserved"] -= r["amount"]
            if r["subject"] is not None and r["subject"] in limit["subjects"]:
                pass  # counted meanwhile by another site: do not count twice
            else:
                limit["consumed"] += r["amount"]
                if r["subject"] is not None:
                    limit["subjects"].add(r["subject"])
            r["state"] = "committed"
            limit["seq"] += 1
            self._check(limit)

    def release(self, token: str) -> None:
        """Give back a reservation whose action did not happen."""
        with self._lock:
            r = self._reservations[token]
            if r["state"] != "reserved":
                raise ValueError(f"reservation is already {r['state']}")
            limit = self._limits[r["limit"]]
            limit["reserved"] -= r["amount"]
            r["state"] = "released"
            limit["seq"] += 1

    # -- escrow leases for disconnected sites -------------------------------
    def take_lease(self, limit_id: str, site: str, amount: int, expires_at: int) -> dict:
        if not ta._amount(amount) or amount == 0 or not ta._amount(expires_at):
            raise ValueError("a lease needs a positive amount and an expiry")
        with self._lock:
            limit = self._limits.get(limit_id)
            if limit is None:
                raise ValueError("define the shared limit before leasing from it")
            now = self.clock()
            if expires_at <= now:
                raise ValueError("a lease must expire in the future")
            if limit["reserved"] + limit["consumed"] + limit["leased"] + amount > limit["total"]:
                raise LimitExceeded(self.state(limit_id))
            limit["leased"] += amount
            limit["seq"] += 1
            self._check(limit)
            record = self.signer.sign_body({"schema": ta.SCHEMA, "type": "lease",
                "ledger": self.ledger_identity, "ledger_key": self.signer.public_key_hex,
                "limit": limit_id, "site": site, "amount": amount, "issued_at": now,
                "expires_at": expires_at, "nonce": secrets.token_hex(16)})
            self._leases[ta.record_id(record)] = {"limit": limit_id, "site": site, "amount": amount,
                                                  "expires_at": expires_at, "state": "active"}
            return record

    def settle_lease(self, lease_id: str, site: str, used: int, subjects: Iterable[str] = ()) -> int:
        """The site reports what it spent from a lease; the rest returns to
        the shared pool. Returns the number of units given back."""
        with self._lock:
            lease = self._leases[lease_id]
            if lease["site"] != site:
                raise ValueError("only the site holding a lease can settle it")
            if lease["state"] != "active":
                raise ValueError("lease is already settled")
            if not ta._amount(used) or used > lease["amount"]:
                raise ValueError("a lease cannot report more use than it holds")
            limit = self._limits[lease["limit"]]
            limit["leased"] -= lease["amount"]
            limit["consumed"] += used
            limit["subjects"].update(subjects)
            lease["state"] = "settled"
            limit["seq"] += 1
            self._check(limit)
            return lease["amount"] - used

    # -- signed checkpoints --------------------------------------------------
    def checkpoint(self, limit_id: str) -> dict:
        with self._lock:
            s = self.state(limit_id)
            return self.signer.sign_body({"schema": ta.SCHEMA, "type": "ledger_checkpoint",
                "ledger": self.ledger_identity, "ledger_key": self.signer.public_key_hex,
                "limit": limit_id, "unit": s["unit"], "total": s["total"], "reserved": s["reserved"],
                "consumed": s["consumed"], "leased": s["leased"], "seq": s["seq"], "at": self.clock()})


def verify_ledger_checkpoint(checkpoint: dict, directory: ta.IdentityDirectory) -> ta.Verdict:
    """Signed by the ledger's registered key, and within its own total."""
    if not ta._verify_record(checkpoint, "ledger_key"):
        return ta.Verdict(ta.INVALID, ["ledger checkpoint signature invalid"])
    b = checkpoint["body"]
    registered = directory.key_for(b.get("ledger"))
    if registered is None:
        return ta.Verdict(ta.UNKNOWN, ["no TIP identity record for the ledger"])
    if registered != b.get("ledger_key") or b.get("type") != "ledger_checkpoint":
        return ta.Verdict(ta.INVALID, ["not a checkpoint signed by the ledger's registered key"])
    counts = [b.get(k) for k in ("total", "reserved", "consumed", "leased")]
    if not all(ta._amount(c) for c in counts) or sum(counts[1:]) > counts[0]:
        return ta.Verdict(ta.INVALID, ["checkpoint breaks reserved + consumed + leased <= total"])
    return ta.Verdict(ta.VALID)


class LedgerLink:
    """One site's connection to the ledger. `online = False` models an
    outage or partition: every call then raises LedgerUnavailable."""

    def __init__(self, ledger: SharedLimitLedger, site: str) -> None:
        self.ledger = ledger
        self.site = site
        self.online = True

    @property
    def ledger_identity(self) -> str:
        return self.ledger.ledger_identity

    def _up(self) -> SharedLimitLedger:
        if not self.online:
            raise LedgerUnavailable("limit service unavailable")
        return self.ledger

    def ensure_limit(self, limit_id, total, unit):
        return self._up().ensure_limit(limit_id, total, unit)

    def reserve(self, limit_id, amount, subject=None):
        return copy.deepcopy(self._up().reserve(limit_id, amount, subject))

    def commit(self, token):
        return self._up().commit(token)

    def release(self, token):
        return self._up().release(token)

    def take_lease(self, limit_id, site, amount, expires_at):
        if site != self.site:
            raise ValueError("a site can only take leases for itself")
        return self._up().take_lease(limit_id, site, amount, expires_at)

    def settle_lease(self, lease_id, site, used, subjects=()):
        if site != self.site:
            raise ValueError("a site can only settle its own leases")
        return self._up().settle_lease(lease_id, site, used, subjects)
