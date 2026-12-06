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
`sync()`. When a sync fails the directory marks its registry unavailable, and
the gateway refuses every request ("revocation registry unavailable") except
declared safe-state actions, which run degraded on the last good copy, until
a later sync succeeds. With nodes from two or more operators, each sync reads
at least two of them and the stricter answer wins. Agent Records, Mandate revocations and Stop All
records stay where they were: they are not TIP transactions yet.

Reads can carry an API key (X-TIP-API-Key, node 2.9.15) so they count
against the key's own rate limit. A sync that fails says why, per node, in
`last_sync_failures`: the node was unavailable, it rate limited the reads, or
it refused the API key. All three fail closed in the same way.

`agent_reply` is what the agent is told for each request. A full shared
limit answers 429 in the envelope of the node's organization email pool
answer (node 2.9.10, `email_sign_pool_limit`), but without `used`, `limit` or
which limit refused. The signed Receipt itself stays with the site.

License: TIPCL-1.0 (see LICENSE.txt at the repository root).
"""

from __future__ import annotations

import copy
import json
import re
import urllib.error
import urllib.parse
import urllib.request
import time
from datetime import datetime
from typing import Callable

import tip_agentic as ta


class NodeUnavailable(ConnectionError):
    """The node could not be reached or gave an answer this code cannot read."""

    kind = "unavailable"


class NodeRateLimited(NodeUnavailable):
    """The node answered 429 RATE_LIMITED: it is up, but this caller (its IP,
    or its API key's bucket) has used its requests for the current minute."""

    kind = "rate_limited"


class NodeKeyRefused(NodeUnavailable):
    """The node answered 401 api_key_invalid: the API key sent is not one the
    node's operator accepts. Fix the key or remove it; retrying will not help."""

    kind = "api_key_refused"


# Node 2.9.15: X-TIP-API-Key, "tipk_" and 32 to 64 letters or digits.
API_KEY_HEADER = "X-TIP-API-Key"
API_KEY_RE = re.compile(r"tipk_[A-Za-z0-9]{32,64}")


def _http_get_json(url: str, timeout: float, headers: dict | None = None) -> dict:
    request = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:  # noqa: S310 (node URL is configured)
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


SINGLE_OPERATOR_WARNING = ("one operator configured: every read trusts a single operator's "
                           "nodes; this is not a two-operator check")


class TipNodeDirectory(ta.IdentityDirectory):
    """An IdentityDirectory backed by TIP nodes for TIP-ID keys and revocations.

    `nodes` is one node URL, or a list of {"url", "operator"} entries. When the
    list names two or more operators, every sync must read at least two of
    them, and where their answers differ the stricter one wins: a key counts
    only while every node holds it in effect, and a TIP-ID is revoked from the
    earliest time any node lists.

    `api_key` (or an "api_key" in a node entry, for keys issued per operator)
    is sent as X-TIP-API-Key, so reads count against the key's own rate limit
    instead of the per-IP one (node 2.9.15). The key goes only in that header,
    never in a URL, an error or `last_sync_failures`. Without a key the node
    serves the reads as before. A custom `fetch` receives only the URL and
    does not send keys.
    """

    def __init__(self, nodes, fetch: Callable[[str], dict] | None = None,
                 timeout: float = 5.0, clock: Callable[[], int] | None = None,
                 api_key: str | None = None) -> None:
        super().__init__()
        if isinstance(nodes, str):
            nodes = [{"url": nodes, "operator": "operator-1"}]
        self.nodes = [{"url": n["url"].rstrip("/"), "operator": n["operator"]} for n in nodes]
        if not self.nodes or any(not isinstance(n["operator"], str) or not n["operator"] for n in self.nodes):
            raise ValueError("each node needs a url and an operator name")
        self._api_keys: dict[str, str | None] = {}
        for entry, node in zip(nodes, self.nodes):
            key = entry.get("api_key", api_key) if isinstance(entry, dict) else api_key
            if key is not None and (not isinstance(key, str) or not API_KEY_RE.fullmatch(key)):
                raise ValueError("an API key is tipk_ followed by 32 to 64 letters or digits")
            self._api_keys[node["url"]] = key
        self._custom_fetch = fetch
        self._timeout = timeout
        self._clock = clock or (lambda: int(time.time() * 1000))
        self._followed: dict[str, str | None] = {}
        self._histories: dict[str, list[list[dict]]] = {}  # per TIP-ID, one history per node read
        self._tip_revoked: dict[str, int] = {}
        self.last_sync_error: str | None = None
        # One {"operator", "kind"} per node that could not be read on the last
        # sync: "unavailable", "rate_limited" or "api_key_refused". All three
        # fail closed the same way; the kind tells the operator what to fix.
        self.last_sync_failures: list[dict] = []
        self.last_sync_operators: list[str] = []
        self.last_sync_at: int | None = None   # when the last successful read was made
        self.last_ledger_tx: int | None = None  # smallest dag_tx_count the nodes reported then
        # What the last sync could check: operators read, and whether this
        # directory is configured with one operator only (see registry_check).
        self.last_sync_result: dict = {}
        self.registry_available = False  # nothing read yet

    @property
    def node_url(self) -> str:
        """The first node (kept for single-node use)."""
        return self.nodes[0]["url"]

    @node_url.setter
    def node_url(self, url: str) -> None:
        key = self._api_keys.pop(self.nodes[0]["url"], None)
        self.nodes[0]["url"] = url.rstrip("/")
        self._api_keys[self.nodes[0]["url"]] = key

    # -- reading the nodes --------------------------------------------------

    def follow(self, tip_identity: str, role: str | None = None) -> None:
        """Read this TIP-ID from the nodes on every sync."""
        if not isinstance(tip_identity, str) or not tip_identity.startswith("tip://id/"):
            raise ValueError("only TIP identities are read from the node")
        self._followed[tip_identity] = role

    def _fetch(self, base: str, path: str) -> dict:
        if self._custom_fetch is not None:
            return self._custom_fetch(base + path)
        key = self._api_keys.get(base)
        headers = {API_KEY_HEADER: key} if key else None
        return _http_get_json(base + path, self._timeout, headers)

    def _get(self, base: str, path: str) -> dict:
        answer = self._fetch(base, path)
        if not isinstance(answer, dict):
            raise NodeUnavailable(f"unexpected answer for {path}")
        if answer.get("ok") is False or "data" not in answer:
            error = answer.get("error")
            code = error.get("code") if isinstance(error, dict) else None
            if answer.get("status") == 429 or code == "RATE_LIMITED":
                raise NodeRateLimited(f"node rate limit reached reading {path}")
            if answer.get("status") == 401 and code == "api_key_invalid":
                raise NodeKeyRefused("node refused the API key")
            detail = error.get("message") if isinstance(error, dict) else error
            raise NodeUnavailable(f"node refused {path}: {detail or answer.get('status')}"
                                  + (f" ({code})" if code else ""))
        return answer["data"]

    def _read_node(self, base: str, now: int) -> tuple[dict, dict]:
        """One node's key histories and revocations for the followed TIP-IDs."""
        histories, statuses = {}, {}
        for tip in self._followed:
            quoted = urllib.parse.quote(tip, safe="")
            identity = self._get(base, f"/v1/identity/{quoted}")
            keys = self._get(base, f"/v1/identity/{quoted}/keys")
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
            # The node lists a rotated key as its active key as soon as the
            # rotation commits, which can be up to a day before the key starts.
            # Accept either the newest key or the key in effect now.
            in_effect = [r["key"] for r in rows if r["from"] <= now and (r["until"] is None or now < r["until"])]
            if identity.get("public_key") not in (rows[-1]["key"], *in_effect):
                raise NodeUnavailable(f"identity and key history disagree for {tip}")
            histories[tip] = rows
            statuses[tip] = identity.get("status")
        listed = self._get(base, "/v1/revocations")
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
        return histories, revoked

    def sync(self) -> bool:
        """Take a fresh copy from the nodes. True on success. On failure the
        previous copy is kept but marked unavailable, so the gateway refuses
        everything except declared safe-state actions."""
        now = self._clock()
        operators = {n["operator"] for n in self.nodes}
        needed = min(2, len(operators))
        reads, errors, failures = [], [], []
        for node in self.nodes:
            try:
                reads.append((node["operator"], *self._read_node(node["url"], now)))
            except NodeUnavailable as exc:
                errors.append(f"{node['operator']}: {exc}")
                failures.append({"operator": node["operator"], "kind": exc.kind})
        self.last_sync_failures = failures
        read_operators = sorted({op for op, _, _ in reads})
        if len(read_operators) < needed:
            self.last_sync_error = ("; ".join(errors) or "no node answered") + (
                f" (read {len(read_operators)} of the {needed} operators required)")
            self.last_sync_result = {"ok": False, "operators_read": read_operators,
                                     "operators_configured": len(operators),
                                     "single_operator": len(operators) == 1,
                                     "warning": SINGLE_OPERATOR_WARNING if len(operators) == 1 else None}
            self.registry_available = False
            return False
        merged_hist: dict[str, list[list[dict]]] = {tip: [] for tip in self._followed}
        merged_revoked: dict[str, int] = {}
        for _, histories, revoked in reads:
            for tip, rows in histories.items():
                merged_hist[tip].append(rows)
            for tip, at in revoked.items():
                merged_revoked[tip] = min(at, merged_revoked.get(tip, at))
        self._histories = merged_hist
        self._tip_revoked = merged_revoked
        for tip in self._followed:
            role = self._followed[tip]
            if role is not None and tip not in self._roles:
                self._roles[tip] = role
            current = self.key_for(tip)
            if current is not None:
                self._keys[tip] = current
            else:
                self._keys.pop(tip, None)
        self.last_sync_error = "; ".join(errors) or None
        self.last_sync_operators = read_operators
        self.last_sync_at = now
        counts = []
        for node in self.nodes:
            try:
                info = self._fetch(node["url"], "/v1/node/info")
                counts.append(int((info.get("data") or info)["dag_tx_count"]))
            except Exception:  # informational only: ledger_tx is left out
                pass
        self.last_ledger_tx = min(counts) if counts else None
        self.last_sync_result = {"ok": True, "operators_read": read_operators,
                                 "operators_configured": len(operators),
                                 "single_operator": len(operators) == 1,
                                 "warning": SINGLE_OPERATOR_WARNING if len(operators) == 1 else None}
        self.registry_available = True
        return True

    def registry_check(self) -> dict | None:
        """What the copy behind a decision rests on, for the receipt evidence:
        how many operators the last good sync read, and whether only one
        operator is configured, so a one-node check is never mistaken for a
        two-operator check."""
        if not self.last_sync_operators:
            return None
        single = len({n["operator"] for n in self.nodes}) == 1
        check = {"operators_read": len(self.last_sync_operators), "single_operator": single}
        if single:
            check["warning"] = SINGLE_OPERATOR_WARNING
        return check

    # -- the IdentityDirectory answers --------------------------------------

    def key_history(self, tip_identity: str, node: int = 0) -> list[dict]:
        """The key history as one node reported it."""
        per_node = self._histories.get(tip_identity) or [[]]
        return [dict(r) for r in per_node[node]]

    def key_valid_at(self, tip_identity: str, key: str, at_ms: int) -> bool | None:
        per_node = self._histories.get(tip_identity)
        if per_node is None:
            return super().key_valid_at(tip_identity, key, at_ms)
        # A key counts only inside its own window, from its start time, and
        # only when every node read holds it there.
        return all(any(r["key"] == key and r["from"] <= at_ms and (r["until"] is None or at_ms < r["until"])
                       for r in rows) for rows in per_node)

    def key_for(self, tip_identity: str) -> str | None:
        """The key in effect now on every node read, or None when they differ."""
        per_node = self._histories.get(tip_identity)
        if per_node is None:
            return super().key_for(tip_identity)
        now = self._clock()
        found = set()
        for rows in per_node:
            live = [r["key"] for r in rows if r["from"] <= now and (r["until"] is None or now < r["until"])]
            if len(live) != 1:
                return None
            found.add(live[0])
        return found.pop() if len(found) == 1 else None

    def identity_revoked_at(self, tip_identity: str) -> int | None:
        return self._tip_revoked.get(tip_identity)


# -- what the agent is told ---------------------------------------------------

# Refusal reasons that mean a shared limit is full. The agent is told only
# that a shared limit was reached: not which one, and not how much of it
# others used, because either can show whether a patient was already counted.
POOL_REASON_PREFIXES = (
    "combined spend exceeds the principal budget",
    "combined access would exceed the principal's data-subject limit",
    "would exceed this site's lease",
)

POOL_FULL = {
    "status": 429,
    "error": "This request would go over a shared limit set by the Mandate, so it was refused.",
    "code": "agent_pool_limit",
    "details": {"resets_at": None},
}
POOL_UNAVAILABLE = {
    "status": 503,
    "error": "The shared limit service cannot be reached, so the request was refused.",
    "code": "agent_pool_unavailable",
    "details": {"resets_at": None},
}


def _body(receipt) -> dict:
    return receipt.get("body", receipt) if isinstance(receipt, dict) else {}


def limit_refusal(receipt: dict) -> dict | None:
    """The answer an agent gets for a receipt refused by a shared limit, or
    None when the receipt was refused for another reason (or allowed).

    The envelope matches the node's organization email pool answer
    (`email_sign_pool_limit`, node 2.9.10): status 429 with an error, a code
    and details. Unlike that answer it carries no `used`, no `limit` and no
    pool id, and it is the same whichever limit refused. `resets_at` is null:
    Mandate limits have no time window yet (whitepaper 8.10 would set it).
    An unreachable limit service answers 503, as the node does when consensus
    is not available.
    """
    body = _body(receipt)
    if body.get("decision") != "rejected" or not isinstance(body.get("reason"), str):
        return None
    reason = body["reason"]
    if reason == "limit service unavailable":
        return copy.deepcopy(POOL_UNAVAILABLE)
    if reason.startswith(POOL_REASON_PREFIXES):
        return copy.deepcopy(POOL_FULL)
    return None


def agent_reply(outcome: dict) -> dict:
    """What goes back to the agent for one submitted request.

    The signed Receipt, with its counts, budgets and reasons, stays with the
    site and its auditors. The agent gets only the decision, a receipt id it
    can cite, and for a full shared limit the 429 answer above. Degraded
    safe-state actions say so, because the agent must know the registry was
    not read.
    """
    receipt = outcome["receipt"]
    body = _body(receipt)
    rid = ta.record_id(receipt)
    if body.get("decision") == "committed":
        reply = {"status": 200, "receipt_id": rid}
        if "degraded" in body:
            reply["degraded"] = True
        return reply
    pool = limit_refusal(receipt)
    if pool is not None:
        return {**pool, "receipt_id": rid}
    return {"status": 403, "error": "The request was refused.", "code": "agent_request_refused",
            "receipt_id": rid}
