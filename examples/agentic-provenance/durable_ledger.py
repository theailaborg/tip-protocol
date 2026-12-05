"""
A shared limit ledger that survives crashes and is shared by several processes.

`DurableSharedLimitLedger` keeps the same rules as `SharedLimitLedger`
(shared_ledger.py) but stores everything in SQLite:

    reserved + consumed + leased <= total

Each call (reserve, commit, release, take a lease, settle a lease) is one
database transaction, started with BEGIN IMMEDIATE so two processes cannot
both read the last free unit. The rule is also a CHECK constraint in the
table itself, so even a bug in this code cannot write a row that breaks it.
The journal is written in WAL mode with synchronous=FULL: after a crash the
ledger reopens either before or after a call, never half way.

A reservation that was made but neither committed nor released before a
crash stays reserved after restart. The ledger cannot know whether the action
happened, so it keeps the units held, the same choice EMILIA makes for
unknown outcomes. An operator can release it once the site confirms.

This is a reference for one shared database file (one host, or a network
file system with working locks). A deployment across hosts would put the
same tables and transactions in Postgres. Synthetic data only.

License: TIPCL-1.0 (see ../../LICENSE.txt).
"""

from __future__ import annotations

import contextlib
import secrets
import sqlite3
from typing import Callable, Iterable

import tip_agentic as ta
from tip_agentic import LimitExceeded

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS limits (
    id TEXT PRIMARY KEY,
    total INTEGER NOT NULL CHECK (total > 0),
    unit TEXT NOT NULL,
    reserved INTEGER NOT NULL DEFAULT 0,
    consumed INTEGER NOT NULL DEFAULT 0,
    leased INTEGER NOT NULL DEFAULT 0,
    seq INTEGER NOT NULL DEFAULT 0,
    CHECK (reserved >= 0 AND consumed >= 0 AND leased >= 0),
    CHECK (reserved + consumed + leased <= total)
);
CREATE TABLE IF NOT EXISTS subjects (
    limit_id TEXT NOT NULL REFERENCES limits(id),
    subject TEXT NOT NULL,
    PRIMARY KEY (limit_id, subject)
);
CREATE TABLE IF NOT EXISTS reservations (
    token TEXT PRIMARY KEY,
    limit_id TEXT NOT NULL REFERENCES limits(id),
    amount INTEGER NOT NULL CHECK (amount >= 0),
    subject TEXT,
    state TEXT NOT NULL CHECK (state IN ('reserved', 'committed', 'released'))
);
CREATE TABLE IF NOT EXISTS leases (
    id TEXT PRIMARY KEY,
    limit_id TEXT NOT NULL REFERENCES limits(id),
    site TEXT NOT NULL,
    amount INTEGER NOT NULL CHECK (amount > 0),
    expires_at INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'settled'))
);
"""


class DurableSharedLimitLedger:
    """Same interface as SharedLimitLedger, so LedgerLink and SiteGateway
    use it unchanged."""

    def __init__(self, path: str, signer: ta.Signer, ledger_identity: str,
                 clock: Callable[[], int], *, timeout: float = 30.0,
                 _before_commit: Callable[[str], None] | None = None) -> None:
        self.path = path
        self.signer = signer
        self.ledger_identity = ledger_identity
        self.clock = clock
        self._before_commit = _before_commit  # test hook: simulate a crash before COMMIT
        self._db = sqlite3.connect(path, timeout=timeout, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript(SCHEMA_SQL)

    def close(self) -> None:
        self._db.close()

    @contextlib.contextmanager
    def _tx(self, step: str):
        c = self._db.cursor()
        c.execute("BEGIN IMMEDIATE")
        try:
            yield c
            if self._before_commit is not None:
                self._before_commit(step)
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise

    def _limit(self, c, limit_id: str) -> dict:
        row = c.execute("SELECT total, unit, reserved, consumed, leased, seq FROM limits WHERE id = ?",
                        (limit_id,)).fetchone()
        if row is None:
            raise KeyError(limit_id)
        return dict(zip(("total", "unit", "reserved", "consumed", "leased", "seq"), row))

    @staticmethod
    def _bump(c, limit_id: str, **delta: int) -> None:
        sets = ", ".join(f"{k} = {k} + ?" for k in delta)
        c.execute(f"UPDATE limits SET {sets}, seq = seq + 1 WHERE id = ?", (*delta.values(), limit_id))

    # -- limits ------------------------------------------------------------
    def ensure_limit(self, limit_id: str, total: int, unit: str) -> None:
        if not ta._amount(total) or total <= 0 or not isinstance(unit, str) or not unit:
            raise ValueError("a shared limit needs a positive integer total and a unit")
        with self._tx("ensure_limit") as c:
            row = c.execute("SELECT total, unit FROM limits WHERE id = ?", (limit_id,)).fetchone()
            if row is None:
                c.execute("INSERT INTO limits (id, total, unit) VALUES (?, ?, ?)", (limit_id, total, unit))
            elif tuple(row) != (total, unit):
                raise ValueError("shared limit is already defined with another total or unit")

    def state(self, limit_id: str) -> dict:
        limit = self._limit(self._db.cursor(), limit_id)
        used = limit["reserved"] + limit["consumed"]
        return {**limit, "available": limit["total"] - used - limit["leased"]}

    # -- reserve, commit, release -----------------------------------------
    def reserve(self, limit_id: str, amount: int, subject: str | None = None) -> dict:
        if not ta._amount(amount) or amount == 0:
            raise ValueError("reserve a positive integer amount")
        with self._tx("reserve") as c:
            limit = self._limit(c, limit_id)
            counted = subject is not None and c.execute(
                "SELECT 1 FROM subjects WHERE limit_id = ? AND subject = ?", (limit_id, subject)).fetchone()
            effective = 0 if counted else amount
            before = limit["reserved"] + limit["consumed"]
            if before + limit["leased"] + effective > limit["total"]:
                raise LimitExceeded({**limit, "available": limit["total"] - before - limit["leased"]})
            self._bump(c, limit_id, reserved=effective)
            token = secrets.token_hex(16)
            c.execute("INSERT INTO reservations VALUES (?, ?, ?, ?, 'reserved')",
                      (token, limit_id, effective, subject))
            return {"token": token, "amount": effective, "before": before, "after": before + effective}

    def _reservation(self, c, token: str) -> tuple[str, int, str | None]:
        row = c.execute("SELECT limit_id, amount, subject, state FROM reservations WHERE token = ?",
                        (token,)).fetchone()
        if row is None:
            raise KeyError(token)
        if row[3] != "reserved":
            raise ValueError(f"reservation is already {row[3]}")
        return row[0], row[1], row[2]

    def commit(self, token: str) -> None:
        with self._tx("commit") as c:
            limit_id, amount, subject = self._reservation(c, token)
            counted = subject is not None and c.execute(
                "SELECT 1 FROM subjects WHERE limit_id = ? AND subject = ?", (limit_id, subject)).fetchone()
            if counted:  # counted meanwhile by another site: do not count twice
                self._bump(c, limit_id, reserved=-amount)
            else:
                self._bump(c, limit_id, reserved=-amount, consumed=amount)
                if subject is not None:
                    c.execute("INSERT INTO subjects VALUES (?, ?)", (limit_id, subject))
            c.execute("UPDATE reservations SET state = 'committed' WHERE token = ?", (token,))

    def release(self, token: str) -> None:
        with self._tx("release") as c:
            limit_id, amount, _ = self._reservation(c, token)
            self._bump(c, limit_id, reserved=-amount)
            c.execute("UPDATE reservations SET state = 'released' WHERE token = ?", (token,))

    # -- escrow leases for disconnected sites -------------------------------
    def take_lease(self, limit_id: str, site: str, amount: int, expires_at: int) -> dict:
        if not ta._amount(amount) or amount == 0 or not ta._amount(expires_at):
            raise ValueError("a lease needs a positive amount and an expiry")
        now = self.clock()
        if expires_at <= now:
            raise ValueError("a lease must expire in the future")
        record = self.signer.sign_body({"schema": ta.SCHEMA, "type": "lease",
            "ledger": self.ledger_identity, "ledger_key": self.signer.public_key_hex,
            "limit": limit_id, "site": site, "amount": amount, "issued_at": now,
            "expires_at": expires_at, "nonce": secrets.token_hex(16)})
        with self._tx("take_lease") as c:
            limit = self._limit(c, limit_id)
            if limit["reserved"] + limit["consumed"] + limit["leased"] + amount > limit["total"]:
                raise LimitExceeded({**limit})
            self._bump(c, limit_id, leased=amount)
            c.execute("INSERT INTO leases VALUES (?, ?, ?, ?, ?, 'active')",
                      (ta.record_id(record), limit_id, site, amount, expires_at))
        return record

    def settle_lease(self, lease_id: str, site: str, used: int, subjects: Iterable[str] = ()) -> int:
        with self._tx("settle_lease") as c:
            row = c.execute("SELECT limit_id, site, amount, state FROM leases WHERE id = ?",
                            (lease_id,)).fetchone()
            if row is None:
                raise KeyError(lease_id)
            limit_id, holder, amount, state = row
            if holder != site:
                raise ValueError("only the site holding a lease can settle it")
            if state != "active":
                raise ValueError("lease is already settled")
            if not ta._amount(used) or used > amount:
                raise ValueError("a lease cannot report more use than it holds")
            self._bump(c, limit_id, leased=-amount, consumed=used)
            c.executemany("INSERT OR IGNORE INTO subjects VALUES (?, ?)", [(limit_id, s) for s in subjects])
            c.execute("UPDATE leases SET state = 'settled' WHERE id = ?", (lease_id,))
            return amount - used

    # -- open reservations after a restart ----------------------------------
    def open_reservations(self, limit_id: str) -> list[str]:
        """Reservations neither committed nor released (for example after a
        crash). They stay held until an operator releases or commits them."""
        return [r[0] for r in self._db.execute(
            "SELECT token FROM reservations WHERE limit_id = ? AND state = 'reserved'", (limit_id,))]

    # -- signed checkpoints --------------------------------------------------
    def checkpoint(self, limit_id: str) -> dict:
        s = self.state(limit_id)
        return self.signer.sign_body({"schema": ta.SCHEMA, "type": "ledger_checkpoint",
            "ledger": self.ledger_identity, "ledger_key": self.signer.public_key_hex,
            "limit": limit_id, "unit": s["unit"], "total": s["total"], "reserved": s["reserved"],
            "consumed": s["consumed"], "leased": s["leased"], "seq": s["seq"], "at": self.clock()})
