"""Adoption test: the agent gateway reads TIP-IDs from a running TIP node.

A node is started on this machine from this repository (local_tip_node.js:
the node's own HTTP API, DAG and commit handler, in memory). The hospital is
a TIP-ID on that node. Key rotation and revocation go through the node's
public endpoints and commit before the gateway reads them back.

Scenario (synthetic): a hospital lets three claim-preparation agents read
patient records for one batch of claims, at most four patients together.
"""

import json
import os
import shutil
import socket
import subprocess
import time
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

import tip_agentic as ta
from tip_node import NodeUnavailable, TipNodeDirectory, limit_refusal

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
HOUR = 3_600_000
PATIENTS = "https://hospital.example/patients/"
PURPOSE = "claim-preparation"
EXPOSURE = {"id": "claims-batch-17", "purpose": PURPOSE, "max_subjects": 4}

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None or not (REPO / "node_modules").is_dir(),
    reason="needs Node.js and `npm install` at the repository root")


def now_ms() -> int:
    return int(time.time() * 1000)


@pytest.fixture(scope="module")
def node():
    proc = subprocess.Popen(["node", str(HERE / "local_tip_node.js"), "0"], cwd=REPO,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        line = ""
        deadline = time.time() + 60
        while time.time() < deadline:
            line = proc.stdout.readline()
            if line.startswith("READY ") or proc.poll() is not None:
                break
        assert line.startswith("READY "), "local TIP node did not start"
        yield f"http://127.0.0.1:{int(line.split()[1])}"
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def post(url, body):
    req = urllib.request.Request(url, json.dumps(body).encode(), {"content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return json.loads(exc.read())


_counter = iter(range(1, 10_000))


class Hospital:
    """One hospital TIP-ID on the node, three agents, one site."""

    def __init__(self, node_url):
        self.node = node_url
        n = next(_counter)
        self.seed = bytes([n % 251 + 1]) * 32
        self.tip = f"tip://id/US-{ta.shake256(f'hospital-{n}-{time.time_ns()}')[:16]}"
        self.signer = ta.Signer.from_seed(self.seed)
        seeded = post(f"{node_url}/_harness/identity", {"tip_id": self.tip, "seed_hex": self.seed.hex()})
        assert seeded["public_key"] == self.signer.public_key_hex  # same FIPS 204 key from the same seed
        self.directory = TipNodeDirectory(node_url)
        self.directory.follow(self.tip, "principal")
        assert self.directory.sync(), self.directory.last_sync_error
        self.site = ta.Signer.generate()
        self.site_id = ta.tip_id("IN", self.site.public_key_hex)
        self.directory.register(self.site_id, self.site.public_key_hex)
        self.now = now_ms()
        self.gw = ta.SiteGateway(self.site, self.site_id, self.directory, lambda: self.now)
        for p in range(1, 8):
            for doc in ("summary", "bill"):
                resource = f"{PATIENTS}p{p}/{doc}"
                self.gw.store[resource] = f"synthetic {doc} for patient {p}".encode()
                self.gw.subject_of[resource] = ta.shake256(f"salt-17|patient-{p}")
        self.agents = [ta.Signer.generate() for _ in range(3)]
        self.mandates = [self.mandate(a) for a in self.agents]

    def mandate(self, agent, signer=None, issued_at=None):
        return ta.issue_delegation(signer or self.signer, self.tip, agent.public_key_hex,
                                   ta.make_scope(["read"], [PATIENTS]), self.now - HOUR, self.now + HOUR,
                                   issued_at=issued_at, exposure=dict(EXPOSURE))

    def read(self, n, patient, doc="summary", mandate=None):
        self.now = max(self.now + 1, now_ms())
        mandate = mandate or self.mandates[n]
        req = ta.make_request(self.agents[n], [ta.record_id(mandate)], "read",
                              f"{PATIENTS}p{patient}/{doc}", self.now, purpose=PURPOSE)
        return req, self.gw.submit(req, [mandate])

    def rotate(self, new_seed):
        effective_at = now_ms() + 300
        signed = post(f"{self.node}/_harness/sign-rotation", {
            "tip_id": self.tip, "old_seed_hex": self.seed.hex(),
            "new_seed_hex": new_seed.hex(), "effective_at": effective_at})
        quoted = urllib.parse.quote(self.tip, safe="")
        sent = post(f"{self.node}/v1/identity/{quoted}/keys/rotate", signed)
        assert sent["status"] == 202, sent
        time.sleep(0.4)
        post(f"{self.node}/_harness/commit", {})
        return effective_at

    def revoke(self):
        signed = post(f"{self.node}/_harness/sign-revocation", {"tip_id": self.tip})
        sent = post(f"{self.node}/v1/revocations", signed)
        assert sent["status"] == 202, sent
        post(f"{self.node}/_harness/commit", {})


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
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
    h.directory.node_url = f"http://127.0.0.1:{dead}"
    assert h.directory.sync() is False
    assert decision(h.read(0, 1)[1]) == ("rejected", "revocation registry unavailable")
    h.directory.node_url = node
    assert h.directory.sync()
    assert decision(h.read(0, 1)[1])[0] == "committed"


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
    # The Mandate signed with the retired key no longer authorises new reads.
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


def test_a_full_patient_pool_answers_like_the_node_email_pool(node):
    h = Hospital(node)
    for agent, patient in ((0, 1), (1, 2), (2, 3), (0, 4)):
        assert decision(h.read(agent, patient)[1])[0] == "committed"
    out = h.read(1, 5)[1]
    answer = limit_refusal(out["receipt"])
    assert answer == {
        "status": 429,
        "error": "This principal's agents have reached 4 people for claim-preparation, all that the Mandate allows.",
        "code": "agent_subject_pool_limit",
        "details": {"used": 4, "limit": 4, "resets_at": None,
                    "principal_tip_id": h.tip, "pool_id": "claims-batch-17"},
    }
    # Same envelope as the node's email_sign_pool_limit answer (node 2.9.10).
    assert set(answer) == {"status", "error", "code", "details"}
    assert {"used", "limit", "resets_at"} <= set(answer["details"])
    # A patient already counted is still readable, and is not a refusal.
    assert limit_refusal(h.read(2, 1, doc="bill")[1]["receipt"]) is None


def test_a_full_budget_pool_answers_429_and_an_unreachable_limit_service_503():
    from test_conformance import LedgerWorld
    lw = LedgerWorld()
    refused = None
    for _ in range(10):
        _, out = lw.pay(0, 40)
        if out["receipt"]["body"]["decision"] == "rejected":
            refused = out
            break
    assert refused is not None
    answer = limit_refusal(refused["receipt"])
    assert answer["status"] == 429 and answer["code"] == "agent_budget_pool_limit"
    assert answer["details"]["limit"] == refused["receipt"]["body"]["budget"]["total"]
    lw.links[0].online = False
    _, down = lw.pay(0, 1)
    assert limit_refusal(down["receipt"])["status"] == 503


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
