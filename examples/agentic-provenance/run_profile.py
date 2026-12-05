"""
Agent runs under the interim profile of TIP for AI Agents 1.11 (Section 10.9,
Section 13.12, and Section 23.2 item 14).

A launcher admits runs and signs with a launcher key, published in an
interim key record with use "launcher" (interim_records.py). A mandate names
the launchers it accepts (`launchers`: key thumbprints or TIP-IDs), what may
start a run (`triggers`: manual, schedule, parent, event) and how many runs
may start (`max_runs`: {window_seconds, value}).

    tip-run-request/1    what asks for a run (signed by the initiator)
    tip-run-admission/1  the launcher's decision: run_id ("run:" + 32 hex),
                         generation 1, deadline, ancestors, run_log, log_index
    tip-run-event/1      run events; "resumed" raises the generation
    run_ref              {id, run_id, gen, adm} carried in the agent's request
    tip-run-stop/1       a stop for a run and every run descended from it
    tip-run-stop-ack/1   the receiver's signed answer (applied or
                         pending_admission), with its log size and root

The site checks (Section 11 checks 8, 9 and 12): run_required, run_unknown,
launcher_not_allowed, trigger_not_allowed, run_stale_generation,
run_stopped, run_expired, counter_exhausted. Receipts carry run_ref and
trigger_seen (verified when the site checked the run request's signature,
else launcher_stated). The launcher keeps an RFC 9162 run log of every
admission and event it signs and every stop acknowledgment it receives, and
seals it with its own key; under item 14 that seal is only stated, and its
digest is registered on TIP daily (seal_anchor.py). A run's deadline ends
within 24 hours of its root's issued_at.

Not here: schedules and event sources beyond the trigger check, credential
brokers, idempotency keys (Section 10.9 item 12), allocations and pools per
run.

License: TIPCL-1.0 (see ../../LICENSE.txt).
"""

from __future__ import annotations

import secrets
from typing import Callable, Iterable

import rfc9162
import tip_agentic as ta

DAY_MS = 24 * 3_600_000
TRIGGER_KINDS = ("manual", "schedule", "parent", "event")
RUN_FIELDS = ("launchers", "triggers", "max_runs")


def thumbprint(public_key_hex: str) -> str:
    return ta.shake256(bytes.fromhex(public_key_hex))


def digest(obj: dict) -> str:
    return ta.record_id(obj)


def run_request(initiator: ta.Signer, initiator_id: str, *, trigger: dict, launcher: str, agent_key: str,
                root: dict, mandate: dict, issued_at: int, expires: int, input_data: bytes = b"",
                parent_run: str | None = None, subject_record: dict | None = None) -> dict:
    salt = secrets.token_hex(16)
    return initiator.sign_body({
        "typ": "tip-run-request/1", "v": 1, "profile": "interim", "trigger": dict(trigger), "launcher": launcher,
        "agent": agent_key, "subject_record": subject_record, "root": ta.record_id(root),
        "mandate_ref": ta.record_id(mandate), "parent_run": parent_run, "issued_at": issued_at, "expires": expires,
        "input_commit": {"salt": salt, "digest": ta.shake256(salt.encode() + input_data)},
        "nonce": secrets.token_hex(16), "signer": initiator_id, "signer_key": initiator.public_key_hex})


def _launcher_named(mandate_body: dict, key_hex: str, owner: str) -> bool:
    names = mandate_body.get("launchers") or []
    return thumbprint(key_hex) in names or owner in names


class Launcher:
    def __init__(self, key: ta.Signer, owner: str, origin: str, clock: Callable[[], int], log_id: str = "run-log-1"):
        self.key, self.owner, self.origin, self.clock, self.log_id = key, owner, origin, clock, log_id
        self.log = rfc9162.MerkleLog()
        self.runs: dict[str, dict] = {}            # run_id -> {"admission", "generation", "state", "events"}
        self._counts: dict[tuple[str, int], int] = {}
        self._last_seal: dict | None = None

    def _log(self, record: dict) -> int:
        return self.log.append(bytes.fromhex(ta.record_id(record)))

    def admit(self, request: dict, chain: list[dict], directory: ta.IdentityDirectory) -> dict:
        """Decide on a run request. The admission is signed whether it admits or refuses."""
        now = self.clock()
        b = request["body"]
        root, mandate = chain[0]["body"], chain[-1]["body"]
        reason = None
        signer_key = directory.key_for(b.get("signer", ""))
        if not ta._verify_record(request, "signer_key") or signer_key != b.get("signer_key"):
            reason = "the run request is not signed by the key in effect for its signer"
        elif b["root"] != ta.record_id(chain[0]) or b["mandate_ref"] != ta.record_id(chain[-1]):
            reason = "the run request names another mandate"
        elif not all(_launcher_named(link["body"], self.key.public_key_hex, self.owner)
                     for link in chain if any(f in link["body"] for f in RUN_FIELDS)) \
                or not any("launchers" in link["body"] for link in chain):
            reason = "launcher_not_allowed"
        elif any(b["trigger"].get("kind") not in (link["body"].get("triggers") or TRIGGER_KINDS)
                 for link in chain if "launchers" in link["body"]):
            reason = "trigger_not_allowed"
        elif b["trigger"]["kind"] == "manual" and b["signer"] != root["issuer"] \
                and b["signer"] not in (root.get("initiators") or []):
            reason = "a manual run is started by the root issuer or a named initiator"
        elif b["trigger"]["kind"] == "parent" and len(chain) < 2:
            reason = "a child run needs a sub-mandate"
        if reason is None and "max_runs" in root:
            w = root["max_runs"]["window_seconds"] * 1000
            key = (b["root"], now // w)
            if self._counts.get(key, 0) >= root["max_runs"]["value"]:
                reason = "counter_exhausted"
            else:
                self._counts[key] = self._counts.get(key, 0) + 1
        deadline = min([root["issued_at"] + DAY_MS, b["expires"]] + [link["body"]["expires_at"] for link in chain])
        ancestors = []
        if reason is None and b.get("parent_run"):
            parent = self.runs.get(b["parent_run"])
            if parent is None:
                reason = "run_unknown"
            else:
                ancestors = parent["admission"]["body"]["ancestors"] + [b["parent_run"]]
        run_id = "run:" + secrets.token_hex(16)
        body = {"typ": "tip-run-admission/1", "v": 1, "launcher": self.owner,
                "launcher_key_id": thumbprint(self.key.public_key_hex), "launcher_key": self.key.public_key_hex,
                "profile": "interim", "request_digest": digest(request), "trigger": b["trigger"],
                "event_commit": b["input_commit"]["digest"], "decision": "admit" if reason is None else "refuse",
                "reason": reason, "run_id": run_id, "ancestors": ancestors, "agent": ta.agent_id(b["agent"]),
                "agent_key": b["agent"], "subject_record": b.get("subject_record"), "root": b["root"],
                "mandate_ref": b["mandate_ref"], "parent_run": b.get("parent_run"), "generation": 1,
                "deadline": deadline, "allocation": None, "pools": [], "policy_version": 1, "run_log": self.log_id,
                "log_index": len(self.log), "decided_at": now, "nonce": secrets.token_hex(16)}
        admission = self.key.sign_body(body)
        self._log(admission)
        if reason is None:
            self.runs[run_id] = {"admission": admission, "generation": 1, "state": "admitted", "seq": 0}
        return admission

    def event(self, run_id: str, event: str, reason: str | None = None) -> dict:
        r = self.runs[run_id]
        if event == "resumed":
            r["generation"] += 1
        r["seq"] += 1
        r["state"] = event
        ev = self.key.sign_body({"typ": "tip-run-event/1", "v": 1, "run_id": run_id, "generation": r["generation"],
                                 "seq": r["seq"], "event": event, "at": self.clock(), "by": self.owner,
                                 "reason": reason, "launcher_key": self.key.public_key_hex})
        self._log(ev)
        return ev

    def run_ref(self, run_id: str) -> dict:
        r = self.runs[run_id]
        return {"id": secrets.token_hex(8), "run_id": run_id, "gen": r["generation"], "adm": digest(r["admission"])}

    def record_ack(self, ack: dict) -> None:
        self._log(ack)

    def seal(self) -> dict:
        """Item 14: sealed with the launcher's own key (stated, not witnessed);
        register its digest on TIP at least once a day (seal_anchor.py)."""
        self._last_seal = rfc9162.seal(self.key, self.log_id, self.log, self.clock(), self._last_seal)
        return self._last_seal


def run_stop(signer: ta.Signer, signer_id: str, run_id: str, root: dict, origins: Iterable[str], at: int,
             reason: str | None = None) -> dict:
    import stop_notice
    return signer.sign_body({"typ": "tip-run-stop/1", "v": 1, "signer": signer_id, "run_id": run_id,
                             "root": ta.record_id(root), "audiences": [stop_notice.audience_entry(o) for o in origins],
                             "at": at, "reason": (reason or "")[:200], "nonce": secrets.token_hex(16)})


class RunDesk:
    """The site's side of the run profile."""

    def __init__(self, gateway: ta.SiteGateway, origin: str, launcher_keys: dict[str, str]) -> None:
        # launcher_keys: launcher key thumbprint -> owner TIP-ID, from registered
        # interim key records with use "launcher" (interim_records.check_registered).
        self.gateway, self.origin, self.launcher_keys = gateway, origin, launcher_keys
        self.admissions: dict[str, dict] = {}       # admission digest -> admission
        self.requests: dict[str, dict] = {}         # request digest -> run request (preflight)
        self.events: dict[tuple[str, int], dict] = {}
        self.generation: dict[str, int] = {}
        self.stopped: set[str] = set()
        self.pending_stops: list[dict] = []
        self._counts: dict[tuple[str, int], int] = {}
        self._nonces: set[tuple[str, str]] = set()
        gateway.run_desk = self

    def preflight(self, admissions: Iterable[dict] = (), events: Iterable[dict] = (),
                  requests: Iterable[dict] = ()) -> None:
        for a in admissions:
            self.admissions[digest(a)] = a
            for s in list(self.pending_stops):
                if s["run_id"] == a["body"]["run_id"] or s["run_id"] in a["body"]["ancestors"]:
                    self.stopped.add(a["body"]["run_id"])
        for e in events:
            self.events[(e["body"]["run_id"], e["body"]["generation"])] = e
        for r in requests:
            self.requests[digest(r)] = r

    def _launcher_ok(self, signed: dict) -> bool:
        key = signed.get("body", {}).get("launcher_key", "")
        return thumbprint(key) in self.launcher_keys and ta._verify_record(signed, "launcher_key")

    def check(self, chain: list[dict], body: dict, now: int) -> tuple[str | None, dict]:
        runful = [link for link in chain if any(f in link["body"] for f in RUN_FIELDS)]
        ref = body.get("run_ref")
        if ref is None:
            return ("run_required: the mandate carries launchers, triggers or max_runs" if runful else None), {}
        if not any("launchers" in link["body"] for link in chain):
            return "launcher_not_allowed: run_ref under a chain with no launchers", {}
        adm = self.admissions.get(ref.get("adm"))
        if adm is None or not self._launcher_ok(adm):
            return "run_unknown: the site does not hold a valid admission", {}
        a = adm["body"]
        if a["decision"] != "admit" or a["run_id"] != ref.get("run_id") or a["agent_key"] != body["agent_key"] \
                or a["root"] != body["chain"][0] or a["mandate_ref"] != body["chain"][-1]:
            return "run_unknown: the admission does not match this request", {}
        owner = self.launcher_keys[thumbprint(a["launcher_key"])]
        if not all(_launcher_named(link["body"], a["launcher_key"], owner) for link in runful):
            return "launcher_not_allowed: the mandate does not name this launcher", {}
        if any(a["trigger"].get("kind") not in (link["body"].get("triggers") or TRIGGER_KINDS) for link in runful):
            return "trigger_not_allowed", {}
        gen = ref.get("gen")
        if not isinstance(gen, int) or gen < 1:
            return "run_unknown: bad generation", {}
        if gen > 1:
            ev = self.events.get((a["run_id"], gen))
            if ev is None or not self._launcher_ok(ev) or ev["body"]["event"] != "resumed" \
                    or ev["body"]["launcher_key"] != a["launcher_key"]:
                return "run_unknown: no generation event signed by the launcher", {}
        if gen < self.generation.get(a["run_id"], 0):
            return "run_stale_generation", {}
        if a["run_id"] in self.stopped or any(x in self.stopped for x in a["ancestors"]):
            return "run_stopped", {}
        if now > a["deadline"]:
            return "run_expired", {}
        if a["generation"] == 1 and gen == 1 and a["run_id"] not in self.generation:
            mr = chain[0]["body"].get("max_runs")
            if mr:
                k = (a["root"], now // (mr["window_seconds"] * 1000))
                if self._counts.get(k, 0) >= mr["value"]:
                    return "counter_exhausted: max_runs reached at this site", {}
                self._counts[k] = self._counts.get(k, 0) + 1
        self.generation[a["run_id"]] = gen
        req = self.requests.get(a["request_digest"])
        seen = "verified" if req is not None and ta._verify_record(req, "signer_key") \
            and self.gateway.directory.key_for(req["body"]["signer"]) == req["body"]["signer_key"] \
            else "launcher_stated"
        return None, {"run_ref": dict(ref), "trigger_seen": seen}

    def receive_stop(self, notice: dict) -> dict:
        """POST of a tip-run-stop/1 to this site's stop_uri."""
        import stop_notice
        now = self.gateway.clock()
        b = notice.get("body", {})
        if b.get("typ") != "tip-run-stop/1" or not any(
                isinstance(x, dict) and x.get("digest") == ta.shake256(x.get("salt", "") + self.origin)
                for x in b.get("audiences", [])):
            raise stop_notice.StopRefused("wrong_audience", "this origin is not in audiences")
        key = self.gateway.directory.key_for(b.get("signer", ""))
        if key is None or not ta.verify_body(b, notice.get("sig", ""), key):
            raise stop_notice.StopRefused("bad_signature", "not signed by the key in effect for the signer")
        if not now - DAY_MS <= b.get("at", -1) <= now + self.gateway.max_skew_ms:
            raise stop_notice.StopRefused("stale", "at is outside the window")
        nk = (b["signer"], b["nonce"])
        if nk in self._nonces:
            raise stop_notice.StopRefused("replayed", "this nonce was already received")
        self._nonces.add(nk)
        held = [a for a in self.admissions.values() if a["body"]["run_id"] == b["run_id"]]
        if held and held[0]["body"]["root"] != b["root"]:
            raise stop_notice.StopRefused("malformed", "the stop names another root")
        status = "applied" if held else "pending_admission"
        if held:
            self.stopped.add(b["run_id"])
        else:
            self.pending_stops.append(b)
        desk = getattr(self.gateway, "stop_desk", None)
        log = desk.log if desk is not None else rfc9162.MerkleLog()
        return self.gateway.signer.sign_body({
            "typ": "tip-run-stop-ack/1", "v": 1, "receiver": self.gateway.site_identity, "origin": self.origin,
            "notice_digest": ta.record_id(notice), "status": status, "received_at": now,
            "log": {"size": len(log), "root": log.head().hex()},
            "key_id": thumbprint(self.gateway.signer.public_key_hex), "receipt_key": self.gateway.signer.public_key_hex})
