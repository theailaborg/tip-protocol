"""Adoption test: the agent gateway reads TIP-IDs from a running TIP node.

A node is started on this machine from this repository (local_tip_node.js:
the node's own HTTP API, DAG and commit handler, in memory). The hospital is
a TIP-ID on that node. Key rotation and revocation go through the node's
public endpoints and commit before the gateway reads them back.

Scenario (synthetic): a hospital lets three claim-preparation agents read
patient records for one batch of claims, at most four patients together.
Some tests run two nodes for two operators, to check that the stricter
answer wins when they differ.
"""

import json
import shutil
import socket
import subprocess
import time
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

import tip_agentic as ta
from tip_node import (POOL_FULL, NodeKeyRefused, NodeRateLimited, NodeUnavailable, TipNodeDirectory,
                      agent_reply, limit_refusal)

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
HOUR = 3_600_000
PATIENTS = "https://hospital.example/patients/"
NOTICES = "https://hospital.example/notices/"
PURPOSE = "claim-preparation"
EXPOSURE = {"id": "claims-batch-17", "purpose": PURPOSE, "max_subjects": 4}
# Test keys known to local_tip_node.js's stand-in billing service (not real keys).
HARNESS_KEY = "tipk_" + "harness0" * 4          # normal per-minute limit
HARNESS_TINY_KEY = "tipk_" + "tinylimit" * 4    # limit of 2 requests a minute
UNKNOWN_KEY = "tipk_" + "unknown0" * 4          # well formed, not issued

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None or not (REPO / "node_modules").is_dir(),
    reason="needs Node.js and `npm install` at the repository root")


def now_ms() -> int:
    return int(time.time() * 1000)


def _start_node():
    proc = subprocess.Popen(["node", str(HERE / "local_tip_node.js"), "0"], cwd=REPO,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    line = ""
    deadline = time.time() + 60
    while time.time() < deadline:
        line = proc.stdout.readline()
        if line.startswith("READY ") or proc.poll() is not None:
            break
    if not line.startswith("READY "):
        proc.terminate()
        raise AssertionError("local TIP node did not start")
    return proc, f"http://127.0.0.1:{int(line.split()[1])}"


@pytest.fixture(scope="module")
def node():
    proc, url = _start_node()
    try:
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)


@pytest.fixture(scope="module")
def node_b():
    """A second node, standing for a second operator."""
    proc, url = _start_node()
    try:
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def dead_url():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{s.getsockname()[1]}"


def get(url):
    with urllib.request.urlopen(url, timeout=10) as resp:
        return json.loads(resp.read())


def post(url, body):
    req = urllib.request.Request(url, json.dumps(body).encode(), {"content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return json.loads(exc.read())


_counter = iter(range(1, 10_000))


class Hospital:
    """One hospital TIP-ID on one or two nodes, three agents, one site."""

    def __init__(self, node_url, *others, safe_state=(), api_key=None):
        self.urls = [node_url, *others]
        self.node = node_url
        n = next(_counter)
        self.seed = bytes([n % 251 + 1]) * 32
        self.tip = f"tip://id/US-{ta.shake256(f'hospital-{n}-{time.time_ns()}')[:16]}"
        self.signer = ta.Signer.from_seed(self.seed)
        for url in self.urls:
            seeded = post(f"{url}/_harness/identity", {"tip_id": self.tip, "seed_hex": self.seed.hex()})
            assert seeded["public_key"] == self.signer.public_key_hex  # same FIPS 204 key from the same seed
        self.directory = TipNodeDirectory(
            [{"url": u, "operator": f"operator-{i + 1}"} for i, u in enumerate(self.urls)], api_key=api_key)
        self.directory.follow(self.tip, "principal")
        assert self.directory.sync(), self.directory.last_sync_error
        self.site = ta.Signer.generate()
        self.site_id = ta.tip_id("IN", self.site.public_key_hex)
        self.directory.register(self.site_id, self.site.public_key_hex)
        self.now = now_ms()
        self.gw = ta.SiteGateway(self.site, self.site_id, self.directory, lambda: self.now,
                                 safe_state_actions=safe_state)
        for p in range(1, 8):
            for doc in ("summary", "bill"):
                resource = f"{PATIENTS}p{p}/{doc}"
                self.gw.store[resource] = f"synthetic {doc} for patient {p}".encode()
                self.gw.subject_of[resource] = ta.shake256(f"salt-17|patient-{p}")
        self.gw.store[NOTICES + "visiting-hours"] = b"Visiting hours: 10:00 to 18:00"
        self.agents = [ta.Signer.generate() for _ in range(3)]
        self.mandates = [self.mandate(a) for a in self.agents]

    def mandate(self, agent, signer=None, issued_at=None):
        return ta.issue_delegation(signer or self.signer, self.tip, agent.public_key_hex,
                                   ta.make_scope(["read"], [PATIENTS, NOTICES]), self.now - HOUR, self.now + HOUR,
                                   issued_at=issued_at, exposure=dict(EXPOSURE))

    def read(self, n, patient, doc="summary", mandate=None, resource=None):
        self.now = max(self.now + 1, now_ms())
        mandate = mandate or self.mandates[n]
        resource = resource or f"{PATIENTS}p{patient}/{doc}"
        purpose = PURPOSE if resource.startswith(PATIENTS) else None
        req = ta.make_request(self.agents[n], [ta.record_id(mandate)], "read", resource, self.now,
                              **({"purpose": purpose} if purpose else {}))
        return req, self.gw.submit(req, [mandate])

    def rotate(self, new_seed, on=None, delay_ms=300, wait=True):
        """Rotate the key on the given nodes (all by default). Returns its start time."""
        effective_at = now_ms() + delay_ms
        signed = post(f"{self.node}/_harness/sign-rotation", {
            "tip_id": self.tip, "old_seed_hex": self.seed.hex(),
            "new_seed_hex": new_seed.hex(), "effective_at": effective_at})
        quoted = urllib.parse.quote(self.tip, safe="")
        for url in (on or self.urls):
            sent = post(f"{url}/v1/identity/{quoted}/keys/rotate", signed)
            assert sent["status"] == 202, sent
        if wait:
            time.sleep(delay_ms / 1000 + 0.1)
        for url in (on or self.urls):
            post(f"{url}/_harness/commit", {})
        return effective_at

    def revoke(self, on=None):
        signed = post(f"{self.node}/_harness/sign-revocation", {"tip_id": self.tip})
        for url in (on or self.urls):
            sent = post(f"{url}/v1/revocations", signed)
            assert sent["status"] == 202, sent
            post(f"{url}/_harness/commit", {})


def decision(out):
    b = out["receipt"]["body"]
    return b["decision"], b["reason"]


def test_reads_the_tip_id_and_its_key_from_the_node(node):
    h = Hospital(node)
    assert h.directory.key_for(h.tip) == h.signer.public_key_hex
    assert h.directory.role_of(h.tip) == "principal"
    history = h.directory.key_history(h.tip)
    assert len(history) == 1 and history[0]["until"] is None and history[0]["algorithm"] == "ml-dsa-65"


def test_agents_act_under_a_tip_id_read_from_the_node(node):
    h = Hospital(node)
    assert decision(h.read(0, 1)[1])[0] == "committed"
    assert decision(h.read(1, 2)[1])[0] == "committed"


def test_a_tip_id_the_node_does_not_know_refuses_everything(node):
    h = Hospital(node)
    h.directory.follow("tip://id/US-0000000000000000")
    assert h.directory.sync() is False
    assert "TIP-ID not found" in h.directory.last_sync_error
    assert decision(h.read(0, 1)[1]) == ("rejected", "revocation registry unavailable")


def test_an_unreachable_node_fails_closed(node):
    h = Hospital(node)
    h.directory.node_url = dead_url()
    assert h.directory.sync() is False
    assert decision(h.read(0, 1)[1]) == ("rejected", "revocation registry unavailable")
    h.directory.node_url = node
    assert h.directory.sync()
    assert decision(h.read(0, 1)[1])[0] == "committed"


def test_declared_safe_state_actions_continue_degraded_while_the_node_is_down(node):
    h = Hospital(node, safe_state=[("read", NOTICES)])
    h.directory.node_url = dead_url()
    assert h.directory.sync() is False
    # A declared safe-state action runs on the last good copy, marked degraded.
    _, out = h.read(0, 0, resource=NOTICES + "visiting-hours")
    body = out["receipt"]["body"]
    assert body["decision"] == "committed"
    assert body["degraded"] == "revocation registry unavailable; declared safe-state action"
    assert agent_reply(out) == {"status": 200, "receipt_id": ta.record_id(out["receipt"]), "degraded": True}
    # A patient's record is never a safe-state action.
    assert decision(h.read(1, 2)[1]) == ("rejected", "revocation registry unavailable")
    # Once the node answers again, the degraded mark goes away.
    h.directory.node_url = node
    assert h.directory.sync()
    _, again = h.read(0, 0, resource=NOTICES + "visiting-hours")
    assert "degraded" not in again["receipt"]["body"]


def test_safe_state_declarations_are_narrow():
    gw = ta.SiteGateway(ta.Signer.generate(), "tip://site/x", ta.IdentityDirectory(), lambda: 0,
                        safe_state_actions=[("read", NOTICES)])
    gw.subject_of[NOTICES + "p1"] = "subject"
    assert gw._safe_state({"action": "read", "resource": NOTICES + "a"})
    assert not gw._safe_state({"action": "update", "resource": NOTICES + "a"})
    assert not gw._safe_state({"action": "read", "resource": PATIENTS + "p1/summary"})
    assert not gw._safe_state({"action": "read", "resource": NOTICES + "p1"})          # a person's record
    assert not gw._safe_state({"action": "read", "resource": NOTICES + "a", "spend": {}})  # a spend
    with pytest.raises(ValueError):
        ta.SiteGateway(ta.Signer.generate(), "tip://site/x", ta.IdentityDirectory(), lambda: 0,
                       safe_state_actions=["read"])


def test_key_rotation_on_the_node_retires_old_mandates_but_keeps_old_evidence(node):
    h = Hospital(node)
    req, before = h.read(0, 1)
    assert decision(before)[0] == "committed"
    new_seed = bytes([0xEE]) * 32
    rotated_at = h.rotate(new_seed)
    assert h.directory.sync()
    history = h.directory.key_history(h.tip)
    assert [r["until"] for r in history] == [rotated_at, None]
    new_signer = ta.Signer.from_seed(new_seed)
    assert h.directory.key_for(h.tip) == new_signer.public_key_hex
    # The Mandate signed with the retired key no longer authorizes new reads.
    assert decision(h.read(0, 2)[1]) == ("rejected", f"root delegation not signed by the key registered for {h.tip}")
    # A Mandate from the new key does.
    fresh = h.mandate(h.agents[0], signer=new_signer, issued_at=h.now)
    assert decision(h.read(0, 2, mandate=fresh)[1])[0] == "committed"
    # The read made before the rotation still verifies at its own time.
    bundle = ta.evidence_bundle(req, before, [h.mandates[0]])
    assert ta.verify_evidence(bundle, h.directory).status == ta.VALID


def test_a_retired_key_cannot_back_date_a_mandate_past_the_rotation(node):
    h = Hospital(node)
    old_signer = h.signer
    h.rotate(bytes([0xED]) * 32)
    assert h.directory.sync()
    sneaky = h.mandate(h.agents[1], signer=old_signer, issued_at=h.now - HOUR // 2)
    assert decision(h.read(1, 3, mandate=sneaky)[1])[0] == "rejected"


def test_revoking_the_tip_id_on_the_node_stops_its_agents(node):
    h = Hospital(node)
    req, before = h.read(0, 1)
    assert decision(before)[0] == "committed"
    h.revoke()
    assert h.directory.sync()
    revoked_at = h.directory.identity_revoked_at(h.tip)
    assert revoked_at is not None and revoked_at <= now_ms()
    out = h.read(1, 2)[1]
    assert decision(out) == ("rejected", f"principal TIP-ID {h.tip} was revoked at {revoked_at}")
    bundle = ta.evidence_bundle(req, before, [h.mandates[0]])
    assert ta.verify_evidence(bundle, h.directory).status == ta.VALID


def test_a_full_patient_pool_tells_the_agent_nothing_about_the_count(node):
    h = Hospital(node)
    for agent, patient in ((0, 1), (1, 2), (2, 3), (0, 4)):
        assert decision(h.read(agent, patient)[1])[0] == "committed"
    out = h.read(1, 5)[1]
    # The node email pool envelope (node 2.9.10), without used, limit or pool id.
    assert limit_refusal(out["receipt"]) == POOL_FULL == {
        "status": 429,
        "error": "This request would go over a shared limit set by the Mandate, so it was refused.",
        "code": "agent_pool_limit",
        "details": {"resets_at": None},
    }
    reply = agent_reply(out)
    assert reply == {**POOL_FULL, "receipt_id": ta.record_id(out["receipt"])}
    assert set(reply) == {"status", "error", "code", "details", "receipt_id"}
    assert reply["details"] == {"resets_at": None}
    text = json.dumps(reply)
    for leak in ('"used"', '"limit"', "subjects", "claims-batch-17", "data-subject", "people", h.tip):
        assert leak not in text
    # The signed Receipt keeps the counts, for the site and its auditors.
    assert out["receipt"]["body"]["exposure"]["subjects_before"] == 4
    # A patient already counted is still readable; the agent sees only 200.
    allowed = h.read(2, 1, doc="bill")[1]
    assert agent_reply(allowed) == {"status": 200, "receipt_id": ta.record_id(allowed["receipt"])}


def test_budget_and_people_limits_give_the_agent_the_same_answer(node):
    from test_conformance import LedgerWorld
    lw = LedgerWorld()
    refused = None
    for _ in range(10):
        _, out = lw.pay(0, 40)
        if out["receipt"]["body"]["decision"] == "rejected":
            refused = out
            break
    assert refused is not None
    budget_answer = limit_refusal(refused["receipt"])
    h = Hospital(node)
    for agent, patient in ((0, 1), (1, 2), (2, 3), (0, 4)):
        h.read(agent, patient)
    people_answer = limit_refusal(h.read(1, 5)[1]["receipt"])
    assert budget_answer == people_answer == POOL_FULL
    lw.links[0].online = False
    _, down = lw.pay(0, 1)
    assert limit_refusal(down["receipt"])["status"] == 503


def test_other_refusals_do_not_give_the_agent_the_reason(node):
    h = Hospital(node)
    stranger = ta.issue_delegation(ta.Signer.generate(), h.tip, h.agents[0].public_key_hex,
                                   ta.make_scope(["read"], [PATIENTS]), h.now - HOUR, h.now + HOUR,
                                   exposure=dict(EXPOSURE))
    _, out = h.read(0, 1, mandate=stranger)
    assert out["receipt"]["body"]["decision"] == "rejected"
    assert agent_reply(out) == {"status": 403, "error": "The request was refused.",
                                "code": "agent_request_refused", "receipt_id": ta.record_id(out["receipt"])}


def test_a_bad_node_answer_is_never_trusted():
    answers = {
        "/v1/identity/tip%3A%2F%2Fid%2FUS-1111111111111111": {"ok": True, "data": {
            "tip_id": "tip://id/US-1111111111111111", "public_key": "aa", "status": "active"}},
        "/v1/identity/tip%3A%2F%2Fid%2FUS-1111111111111111/keys": {"ok": True, "data": {
            "tip_id": "tip://id/US-1111111111111111",
            "keys": [{"public_key": "bb", "valid_from_ts": 1, "valid_to_ts": None}]}},
        "/v1/revocations": {"ok": True, "data": {"revocations": []}},
    }
    d = TipNodeDirectory("http://node.invalid", fetch=lambda url: answers[url.split("node.invalid")[1]])
    d.follow("tip://id/US-1111111111111111")
    assert d.sync() is False and "disagree" in d.last_sync_error
    with pytest.raises(ValueError):
        d.follow("https://not-a-tip-id")
    assert issubclass(NodeUnavailable, ConnectionError)


def test_a_key_counts_only_from_its_start_time(node):
    """A rotation is recorded now but starts later. Until it starts, the old
    key is still the key and the new one does not count."""
    h = Hospital(node)
    new_seed = bytes([0xEC]) * 32
    starts = h.rotate(new_seed, delay_ms=20_000, wait=False)
    assert h.directory.sync(), h.directory.last_sync_error
    new_signer = ta.Signer.from_seed(new_seed)
    # The node already lists the new key; it is not in effect yet.
    assert h.directory.key_history(h.tip)[-1]["key"] == new_signer.public_key_hex
    assert h.directory.key_for(h.tip) == h.signer.public_key_hex
    assert decision(h.read(0, 1)[1])[0] == "committed"
    early = h.mandate(h.agents[1], signer=new_signer, issued_at=h.now)
    assert decision(h.read(1, 2, mandate=early)[1])[0] == "rejected"
    # After the start time the new key counts and the old one has stopped.
    h.now = starts + 1
    fresh = h.mandate(h.agents[1], signer=new_signer, issued_at=h.now)
    assert decision(h.read(1, 2, mandate=fresh)[1])[0] == "committed"
    assert decision(h.read(0, 3)[1])[0] == "rejected"


def test_two_operators_are_both_read(node, node_b):
    h = Hospital(node, node_b)
    assert h.directory.last_sync_operators == ["operator-1", "operator-2"]
    assert decision(h.read(0, 1)[1])[0] == "committed"
    # With two operators configured, one answering is not enough.
    h.directory.nodes[1]["url"] = dead_url()
    assert h.directory.sync() is False
    assert "2 operators required" in h.directory.last_sync_error
    assert decision(h.read(0, 2)[1]) == ("rejected", "revocation registry unavailable")


def test_one_operator_says_so_in_the_sync_result_and_the_receipt(node):
    h = Hospital(node)
    result = h.directory.last_sync_result
    assert result["ok"] and result["single_operator"] and result["operators_read"] == ["operator-1"]
    assert "not a two-operator check" in result["warning"]
    req, out = h.read(0, 1)
    body = out["receipt"]["body"]
    assert body["decision"] == "committed"
    assert body["registry_check"] == {"operators_read": 1, "single_operator": True,
                                      "warning": result["warning"]}
    bundle = ta.evidence_bundle(req, out, [h.mandates[0]])
    assert ta.verify_evidence(bundle, h.directory).status == ta.VALID


def test_two_operators_carry_no_single_operator_warning(node, node_b):
    h = Hospital(node, node_b)
    result = h.directory.last_sync_result
    assert result["single_operator"] is False and result["warning"] is None
    _, out = h.read(0, 1)
    assert out["receipt"]["body"]["registry_check"] == {"operators_read": 2, "single_operator": False}


def test_when_nodes_differ_on_a_key_change_the_refusing_answer_wins(node, node_b):
    h = Hospital(node, node_b)
    new_seed = bytes([0xEB]) * 32
    new_signer = ta.Signer.from_seed(new_seed)
    h.rotate(new_seed, on=[node])            # only operator 1 has the key change so far
    assert h.directory.sync()
    fresh = h.mandate(h.agents[0], signer=new_signer, issued_at=h.now)
    # Operator 1 refuses the old key, operator 2 refuses the new one: both refused.
    assert decision(h.read(0, 1)[1])[0] == "rejected"
    assert decision(h.read(0, 1, mandate=fresh)[1])[0] == "rejected"
    assert h.directory.key_for(h.tip) is None
    # Once operator 2 has the same change, the new key works.
    h.rotate(new_seed, on=[node_b])
    assert h.directory.sync()
    fresh = h.mandate(h.agents[0], signer=new_signer, issued_at=now_ms())
    assert decision(h.read(0, 1, mandate=fresh)[1])[0] == "committed"


def test_a_revocation_on_either_node_stops_the_agents(node, node_b):
    h = Hospital(node, node_b)
    assert decision(h.read(0, 1)[1])[0] == "committed"
    h.revoke(on=[node_b])                    # only operator 2 lists it
    assert h.directory.sync()
    assert h.directory.identity_revoked_at(h.tip) is not None
    assert "was revoked" in decision(h.read(1, 2)[1])[1]


# -- API keys (node 2.9.15) --------------------------------------------------

def test_reads_with_an_api_key_are_served(node):
    h = Hospital(node, api_key=HARNESS_KEY)
    assert h.directory.last_sync_failures == []
    assert decision(h.read(0, 1)[1])[0] == "committed"


def test_a_refused_api_key_fails_closed_and_says_so_without_the_key(node):
    h = Hospital(node)
    h.directory = TipNodeDirectory(node, api_key=UNKNOWN_KEY)
    h.directory.follow(h.tip, "principal")
    h.directory.register(h.site_id, h.site.public_key_hex)
    h.gw.directory = h.directory
    assert h.directory.sync() is False
    assert h.directory.last_sync_failures == [{"operator": "operator-1", "kind": "api_key_refused"}]
    assert UNKNOWN_KEY not in (h.directory.last_sync_error or "")
    assert decision(h.read(0, 1)[1]) == ("rejected", "revocation registry unavailable")


def test_a_rate_limited_node_is_told_apart_from_a_node_that_is_down(node):
    h = Hospital(node, safe_state=[("read", NOTICES)])
    limited = TipNodeDirectory(node, api_key=HARNESS_TINY_KEY)
    limited.follow(h.tip, "principal")
    # Each sync makes three reads; the key allows two a minute.
    assert limited.sync() is False
    assert limited.last_sync_failures == [{"operator": "operator-1", "kind": "rate_limited"}]
    assert "rate limit" in limited.last_sync_error and HARNESS_TINY_KEY not in limited.last_sync_error
    # A node that cannot be reached at all is "unavailable", not "rate_limited".
    down = TipNodeDirectory(dead_url())
    down.follow(h.tip)
    assert down.sync() is False
    assert down.last_sync_failures == [{"operator": "operator-1", "kind": "unavailable"}]
    # Either way the gateway fails closed, and declared safe-state actions run degraded.
    h.directory._custom_fetch = lambda url: {"ok": False, "status": 429,
                                             "error": {"message": "Rate limit exceeded.", "code": "RATE_LIMITED"}}
    assert h.directory.sync() is False and h.directory.last_sync_failures[0]["kind"] == "rate_limited"
    assert decision(h.read(0, 1)[1]) == ("rejected", "revocation registry unavailable")
    assert h.read(0, 0, resource=NOTICES + "visiting-hours")[1]["receipt"]["body"]["decision"] == "committed"


def test_api_keys_are_checked_before_use_and_stay_in_the_header(node):
    with pytest.raises(ValueError):
        TipNodeDirectory(node, api_key="not-a-key")
    with pytest.raises(ValueError):
        TipNodeDirectory([{"url": node, "operator": "a", "api_key": "tipk_short"}])
    seen = []
    import tip_node
    real = tip_node._http_get_json
    tip_node._http_get_json = lambda url, timeout, headers=None: (seen.append((url, headers)), real(url, timeout, headers))[1]
    try:
        h = Hospital(node, api_key=HARNESS_KEY)
    finally:
        tip_node._http_get_json = real
    assert seen and all(HARNESS_KEY not in url for url, _ in seen)
    assert all(headers == {"X-TIP-API-Key": HARNESS_KEY} for _, headers in seen)
    # Moving the first node keeps its key.
    h.directory.node_url = node + "/"
    assert h.directory._api_keys[node] == HARNESS_KEY
    assert NodeRateLimited.kind == "rate_limited" and NodeKeyRefused.kind == "api_key_refused"
    assert issubclass(NodeRateLimited, NodeUnavailable) and issubclass(NodeKeyRefused, NodeUnavailable)


# -- Item 6 (TIP for AI Agents 1.12): refusals one node reports alone ---------

def _receipt(out):
    return out["receipt"]["body"]


def test_a_revocation_one_node_lists_without_a_signed_transaction_stops_the_chain(node, node_b):
    h = Hospital(node, node_b)
    assert decision(h.read(0, 1)[1])[0] == "committed"
    post(f"{node_b}/_harness/fake-revocation", {"tip_id": h.tip})      # no transaction behind it
    assert h.directory.sync()
    assert h.directory.identity_revoked_at(h.tip) is None             # not confirmed
    rb = _receipt(h.read(0, 1)[1])
    assert rb["decision"] == "rejected" and rb["reason"].startswith("status_unavailable")
    [d] = rb["status_seen"]["dissent"]
    assert d["operator"] == "operator-2" and d["kind"] == "revocation" and d["subject"] == h.tip and d["open"]
    assert "status_mode" not in rb                                      # never degraded


def test_a_revocation_one_node_lists_with_a_verified_transaction_is_applied(node, node_b):
    h = Hospital(node, node_b)
    h.revoke(on=[node_b])                                             # a real REVOKE, signed by the VP
    assert h.directory.sync()
    assert h.directory.identity_revoked_at(h.tip) is not None
    assert h.directory.dissent() == []
    assert "was revoked" in decision(h.read(0, 1)[1])[1]


def test_a_transaction_for_another_tip_id_does_not_verify(node, node_b):
    other = Hospital(node, node_b)
    other.revoke(on=[node_b])
    tx_id = next(r["tx_id"] for r in get(f"{node_b}/v1/revocations")["data"]["revocations"]
                 if r["tip_id"] == other.tip)
    h = Hospital(node, node_b)
    post(f"{node_b}/_harness/fake-revocation", {"tip_id": h.tip, "tx_id": tx_id})
    assert h.directory.sync()
    assert h.directory.identity_revoked_at(h.tip) is None
    assert decision(h.read(0, 1)[1])[1].startswith("status_unavailable")


def test_an_inactive_tip_id_from_one_node_is_dissent_and_from_two_operators_is_a_refusal(node, node_b):
    h = Hospital(node, node_b)
    post(f"{node_b}/_harness/set-status", {"tip_id": h.tip, "status": "suspended"})
    assert h.directory.sync()
    rb = _receipt(h.read(0, 1)[1])
    assert rb["reason"].startswith("status_unavailable")
    assert [d["kind"] for d in rb["status_seen"]["dissent"]] == ["inactive"]
    post(f"{node}/_harness/set-status", {"tip_id": h.tip, "status": "suspended"})
    assert h.directory.sync()
    assert decision(h.read(0, 1)[1])[1].startswith("issuer_inactive")


def test_a_key_change_one_node_reports_alone_is_dissent(node, node_b):
    h = Hospital(node, node_b)
    h.rotate(bytes([0xEC]) * 32, on=[node])
    assert h.directory.sync()
    rb = _receipt(h.read(0, 1)[1])
    assert rb["decision"] == "rejected"
    assert {(d["operator"], d["kind"]) for d in rb["status_seen"]["dissent"]} == {("operator-1", "key_change")}


def test_the_dissent_record_stays_until_the_operator_removes_the_node(node, node_b):
    h = Hospital(node, node_b)
    post(f"{node_b}/_harness/fake-revocation", {"tip_id": h.tip})
    assert h.directory.sync() and h.directory.sync()
    assert len(h.directory.dissent()) == 1                         # a later read does not drop it
    h.directory.nodes = [n for n in h.directory.nodes if n["url"] != node_b.rstrip("/")]
    assert h.directory.sync()
    assert h.directory.dissent() == [] and h.directory.disputed(h.tip) == []
