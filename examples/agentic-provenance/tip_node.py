"""Read identities, key history and revocations from a TIP node.

`TipNodeDirectory` is an `IdentityDirectory` whose TIP-ID keys and TIP-ID
revocations come from a running node, through endpoints the node already
serves:

    GET /v1/identity/{tipId}          who the identity is, and its status
    GET /v1/identity/{tipId}/keys     every key it has held, with valid_from_ts
                                      and valid_to_ts (a rotation closes one row
                                      and opens the next)
    GET /v1/revocations               revoked TIP-IDs and when

Nothing is written to the node. The gateway reads the copy taken by the last
`sync()`; when a sync fails the directory marks its registry unavailable, and
the gateway then refuses every request ("revocation registry unavailable")
until a later sync succeeds. Agent Records, Mandate revocations and Stop All
records stay where they were: they are not TIP transactions yet.

`limit_refusal` turns a gateway receipt refused by a shared limit into the
same answer shape the node gives for a full organisation email pool
(node 2.9.10, `email_sign_pool_limit`): status 429, a plain message, a code and
details with used, limit and resets_at.

License: TIPCL-1.0 (see LICENSE.txt at the repository root).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from typing import Callable

import tip_agentic as ta


class NodeUnavailable(ConnectionError):
    """The node could not be reached or gave an answer this code cannot read."""


def _http_get_json(url: str, timeout: float) -> dict:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310 (node URL is configured)
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            return json.loads(exc.read().decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as bad:
            raise NodeUnavailable(f"HTTP {exc.code} from {url}") from bad
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise NodeUnavailable(f"cannot read {url}: {exc}") from exc


def _iso_ms(value) -> int:
    """The node writes revocation times as ISO 8601 UTC strings."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if not isinstance(value, str):
        raise NodeUnavailable("revocation without a timestamp")
    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() * 1000)


class TipNodeDirectory(ta.IdentityDirectory):
    """An IdentityDirectory backed by a TIP node for TIP-ID keys and revocations."""

    def __init__(self, node_url: str, fetch: Callable[[str], dict] | None = None,
                 timeout: float = 5.0) -> None:
        super().__init__()
        self.node_url = node_url.rstrip("/")
        self._fetch = fetch or (lambda url: _http_get_json(url, timeout))
        self._followed: dict[str, str | None] = {}
        self._key_history: dict[str, list[dict]] = {}
        self._tip_revoked: dict[str, int] = {}
        self.last_sync_error: str | None = None
        self.registry_available = False  # nothing read yet

    # -- reading the node ---------------------------------------------------

    def follow(self, tip_identity: str, role: str | None = None) -> None:
        """Read this TIP-ID from the node on every sync."""
        if not isinstance(tip_identity, str) or not tip_identity.startswith("tip://id/"):
            raise ValueError("only TIP identities are read from the node")
        self._followed[tip_identity] = role

    def _get(self, path: str) -> dict:
        answer = self._fetch(self.node_url + path)
        if not isinstance(answer, dict):
            raise NodeUnavailable(f"unexpected answer for {path}")
        if answer.get("ok") is False or "data" not in answer:
            raise NodeUnavailable(f"node refused {path}: {answer.get('error') or answer.get('status')}")
        return answer["data"]

    def sync(self) -> bool:
        """Take a fresh copy from the node. True on success; on any failure the
        previous copy is kept but marked unavailable, so the gateway refuses."""
        try:
            histories, statuses = {}, {}
            for tip in self._followed:
                quoted = urllib.parse.quote(tip, safe="")
                identity = self._get(f"/v1/identity/{quoted}")
                keys = self._get(f"/v1/identity/{quoted}/keys")
                if identity.get("tip_id") != tip or keys.get("tip_id") != tip:
                    raise NodeUnavailable(f"node answered for a different identity than {tip}")
                rows = []
                for row in keys.get("keys") or []:
                    start, end = row.get("valid_from_ts"), row.get("valid_to_ts")
                    if (not isinstance(row.get("public_key"), str) or not ta._amount(start)
                            or not (end is None or (ta._amount(end) and end > start))):
                        raise NodeUnavailable(f"malformed key history for {tip}")
                    rows.append({"key": row["public_key"], "from": start, "until": end,
                                 "algorithm": row.get("algorithm")})
                rows.sort(key=lambda r: r["from"])
                if not rows or rows[-1]["until"] is not None:
                    raise NodeUnavailable(f"no current key for {tip}")
                if identity.get("public_key") != rows[-1]["key"]:
                    raise NodeUnavailable(f"identity and key history disagree for {tip}")
                histories[tip] = rows
                statuses[tip] = identity.get("status")
            listed = self._get("/v1/revocations")
            revoked = {}
            for item in listed.get("revocations") or []:
                tip = item.get("tip_id")
                if isinstance(tip, str):
                    at = _iso_ms(item.get("timestamp"))
                    revoked[tip] = min(at, revoked.get(tip, at))
            for tip, status in statuses.items():
                # A revoked status with no dated revocation cannot be placed
                # in time, so nothing can be shown valid: treat as unavailable.
                if status == "revoked" and tip not in revoked:
                    raise NodeUnavailable(f"{tip} is revoked but the revocation is not listed")
        except NodeUnavailable as exc:
            self.last_sync_error = str(exc)
            self.registry_available = False
            return False
        for tip, rows in histories.items():
            self._key_history[tip] = rows
            role = self._followed[tip]
            if role is not None and tip not in self._roles:
                self._roles[tip] = role
            self._keys[tip] = rows[-1]["key"]
        self._tip_revoked = revoked
        self.last_sync_error = None
        self.registry_available = True
        return True

    # -- the IdentityDirectory answers --------------------------------------

    def key_history(self, tip_identity: str) -> list[dict]:
        return [dict(r) for r in self._key_history.get(tip_identity, [])]

    def key_valid_at(self, tip_identity: str, key: str, at_ms: int) -> bool | None:
        rows = self._key_history.get(tip_identity)
        if rows is None:
            return super().key_valid_at(tip_identity, key, at_ms)
        return any(r["key"] == key and r["from"] <= at_ms and (r["until"] is None or at_ms < r["until"])
                   for r in rows)

    def identity_revoked_at(self, tip_identity: str) -> int | None:
        return self._tip_revoked.get(tip_identity)


# -- answers in the node's limit format --------------------------------------

POOL_REASONS = {
    "combined spend exceeds the principal budget": ("budget", "agent_budget_pool_limit"),
    "combined access would exceed the principal's data-subject limit": ("exposure", "agent_subject_pool_limit"),
}


def limit_refusal(receipt: dict) -> dict | None:
    """The node-style answer for a receipt refused because a shared limit is
    full, or None when the receipt was refused for another reason.

    Shape as in node 2.9.10 (`email_sign_pool_limit`):
        {"status": 429, "error": <message>, "code": <code>,
         "details": {"used", "limit", "resets_at", ...}}
    `resets_at` is null: Mandate limits have no window yet. Sliding windows
    (whitepaper 8.10) would set it.
    A limit service that cannot be reached is a different answer, 503, as the
    node answers when consensus is not available.
    """
    body = receipt.get("body", receipt) if isinstance(receipt, dict) else {}
    if body.get("decision") != "rejected" or not isinstance(body.get("reason"), str):
        return None
    reason = body["reason"]
    if reason == "limit service unavailable":
        return {"status": 503, "error": "The shared limit service cannot be reached, so the request was refused.",
                "code": "agent_pool_unavailable", "details": {"resets_at": None}}
    for prefix, (kind, code) in POOL_REASONS.items():
        if not reason.startswith(prefix):
            continue
        state = body.get(kind)
        if not isinstance(state, dict):
            return None
        if kind == "budget":
            used, limit = state.get("spent_before"), state.get("total")
            error = (f"This principal's agents have used {limit:,} {state.get('unit')} together, "
                     "all that the Mandate allows.")
        else:
            used, limit = state.get("subjects_before"), state.get("max_subjects")
            error = (f"This principal's agents have reached {limit:,} people for "
                     f"{state.get('purpose')}, all that the Mandate allows.")
        return {"status": 429, "error": error, "code": code,
                "details": {"used": used, "limit": limit, "resets_at": None,
                            "principal_tip_id": state.get("principal"), "pool_id": state.get("id")}}
    return None
