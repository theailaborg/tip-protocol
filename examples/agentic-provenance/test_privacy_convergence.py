"""Privacy convergence: agents that each stay inside their own Mandate must not
together expose more people's data than the principal approved.

Scenario (synthetic): a hospital lets three claim-preparation agents read
patient records for one batch of claims. It approves access to at most four
patients for that purpose. Each agent's reads are individually in scope.
"""

import pytest

import tip_agentic as ta

T0 = 1_800_000_000_000
HOUR = 3_600_000
PATIENTS = "https://hospital.example/patients/"
PURPOSE = "claim-preparation"
EXPOSURE = {"id": "claims-batch-17", "purpose": PURPOSE, "max_subjects": 4}


class Ward:
    def __init__(self):
        self.now = T0
        self.directory = ta.IdentityDirectory()
        self.hospital = ta.Signer.generate()
        self.hospital_id = ta.tip_id("IN", self.hospital.public_key_hex)
        self.directory.register(self.hospital_id, self.hospital.public_key_hex)
        self.site = ta.Signer.generate()
        self.site_id = ta.tip_id("IN", self.site.public_key_hex)
        self.directory.register(self.site_id, self.site.public_key_hex)
        self.gw = ta.SiteGateway(self.site, self.site_id, self.directory, lambda: self.now)
        # Seven synthetic patients, two records each. The site knows which
        # record belongs to whom; identifiers are salted pseudonyms.
        for p in range(1, 8):
            for doc in ("summary", "bill"):
                resource = f"{PATIENTS}p{p}/{doc}"
                self.gw.store[resource] = f"synthetic {doc} for patient {p}".encode()
                self.gw.subject_of[resource] = ta.shake256(f"salt-17|patient-{p}")
        self.agents, self.mandates = [], []
        for _ in range(3):
            agent = ta.Signer.generate()
            mandate = ta.issue_delegation(
                self.hospital, self.hospital_id, agent.public_key_hex,
                ta.make_scope(["read"], [PATIENTS]), T0 - HOUR, T0 + HOUR, exposure=dict(EXPOSURE))
            self.agents.append(agent)
            self.mandates.append(mandate)

    def read(self, n, patient, doc="summary", purpose=PURPOSE, mandate=None):
        mandate = mandate or self.mandates[n]
        req = ta.make_request(self.agents[n], [ta.record_id(mandate)], "read",
                              f"{PATIENTS}p{patient}/{doc}", self.now, purpose=purpose)
        return req, self.gw.submit(req, [mandate])


def outcome(o):
    b = o["receipt"]["body"]
    return b["decision"], b["reason"], b.get("exposure", {}).get("subjects_after")


@pytest.fixture
def ward():
    return Ward()


def test_three_agents_each_in_scope_cannot_jointly_exceed_the_patient_limit(ward):
    assert outcome(ward.read(0, 1)[1])[0] == "committed"
    assert outcome(ward.read(0, 2)[1])[0] == "committed"
    assert outcome(ward.read(1, 3)[1])[0] == "committed"
    assert outcome(ward.read(1, 4)[1])[2] == 4
    req, out = ward.read(2, 5)  # agent C's own read is in scope, but makes five patients
    d, reason, after = outcome(out)
    assert d == "rejected" and "data-subject limit" in reason
    assert after == 4
    v = ta.verify_evidence(ta.evidence_bundle(req, out, [ward.mandates[2]]), ward.directory)
    assert v.status == ta.VALID  # the refusal itself is signed, logged evidence


def test_rereading_a_patient_already_in_the_batch_is_allowed(ward):
    for n, p in ((0, 1), (0, 2), (1, 3), (1, 4)):
        ward.read(n, p)
    d, _, after = outcome(ward.read(2, 1, doc="bill")[1])
    assert d == "committed" and after == 4


def test_refused_access_consumes_nothing(ward):
    for n, p in ((0, 1), (0, 2), (1, 3), (1, 4)):
        ward.read(n, p)
    ward.read(2, 5)
    ward.read(2, 6)
    key = (ward.hospital_id, EXPOSURE["id"])
    assert len(ward.gw._exposure_subjects[key]) == 4


def test_receipts_carry_counts_never_patient_identities(ward):
    _, out = ward.read(0, 3)
    receipt = ta.canonical_json(out["receipt"]["body"])
    assert ward.gw.subject_of[f"{PATIENTS}p3/summary"] not in receipt
    assert out["receipt"]["body"]["exposure"]["subjects_after"] == 1


def test_personal_data_without_an_exposure_limit_is_refused(ward):
    plain = ta.issue_delegation(ward.hospital, ward.hospital_id, ward.agents[0].public_key_hex,
                                ta.make_scope(["read"], [PATIENTS]), T0 - HOUR, T0 + HOUR)
    d, reason, _ = outcome(ward.read(0, 1, purpose=None, mandate=plain)[1])
    assert d == "rejected" and "requires a Mandate exposure limit" in reason


def test_purpose_must_match_the_mandate(ward):
    d, reason, _ = outcome(ward.read(0, 1, purpose="marketing")[1])
    assert d == "rejected" and "purpose does not match" in reason


@pytest.mark.parametrize("child", [
    {"id": "claims-batch-17", "purpose": PURPOSE, "max_subjects": 9},
    {"id": "claims-batch-17", "purpose": "research", "max_subjects": 2},
    {"id": "another-batch", "purpose": PURPOSE, "max_subjects": 2},
])
def test_sub_mandate_cannot_widen_or_rename_the_exposure_limit(ward, child):
    helper = ta.Signer.generate()
    root = ward.mandates[0]
    sub = ta.issue_delegation(ward.agents[0], ta.agent_id(ward.agents[0].public_key_hex),
                              helper.public_key_hex, ta.make_scope(["read"], [PATIENTS]),
                              T0 - HOUR, T0 + HOUR, parent=ta.record_id(root), exposure=child)
    req = ta.make_request(helper, [ta.record_id(root), ta.record_id(sub)], "read",
                          f"{PATIENTS}p1/summary", ward.now, purpose=PURPOSE)
    d, reason, _ = outcome(ward.gw.submit(req, [root, sub]))
    assert d == "rejected" and "exposure limit" in reason


def test_a_bigger_root_mandate_cannot_reset_the_established_limit(ward):
    for n, p in ((0, 1), (0, 2), (1, 3), (1, 4)):
        ward.read(n, p)
    bigger = ta.issue_delegation(ward.hospital, ward.hospital_id, ward.agents[2].public_key_hex,
                                 ta.make_scope(["read"], [PATIENTS]), T0 - HOUR, T0 + HOUR,
                                 exposure={**EXPOSURE, "max_subjects": 50})
    d, reason, _ = outcome(ward.read(2, 5, mandate=bigger)[1])
    assert d == "rejected" and "conflicts with the established exposure limit" in reason


def test_verifier_rejects_a_site_signed_receipt_over_the_limit(ward):
    req, out = ward.read(0, 1)
    body = {k: v for k, v in out["receipt"]["body"].items() if k not in ("sig_alg", "hash_alg")}
    body["exposure"] = {**body["exposure"], "subjects_before": 4, "subjects_after": 5}
    fake = ward.site.sign_body(body)
    log = ta.IncrementalMerkleLog([ta.record_id(fake)])
    cp = ward.site.sign_body({"schema": ta.SCHEMA, "type": "checkpoint", "site": ward.site_id,
                              "site_key": ward.site.public_key_hex, "size": 1, "root": log.root,
                              "at": ward.now})
    bundle = ta.evidence_bundle(req, {"receipt": fake, "proof": log.proof(0), "checkpoint": cp},
                                [ward.mandates[0]])
    v = ta.verify_evidence(bundle, ward.directory)
    assert v.status == ta.INVALID and "exposure limit" in v.reasons[0]
