"""Executable TIP Agent Conformance Checklist items; synthetic data only.

License: TIPCL-1.0 (see ../../LICENSE.txt).
"""
import copy
import json
import math
import subprocess
from pathlib import Path

import pytest
import tip_agentic as ta
from test_tip_agentic import DOCS, PLAN, World


def test_item7_incremental_roots_and_proofs_match_reference():
    log = ta.IncrementalMerkleLog()
    assert log.root == ta.merkle_root([])
    assert log.proof(0) is None
    for n in range(1, 130):
        log.append(str(n))
        items = list(log)
        assert log.root == ta.merkle_root(items)
        for i in range(n):
            assert log.proof(i) == ta.merkle_proof(items, i)
            assert ta.verify_merkle_proof(items[i], log.proof(i), log.root)
        assert log.proof(n) is None
        assert log.proof(-1) is None


@pytest.mark.parametrize("size", [1000, 10000, 100000])
def test_item7_append_hash_work_is_logarithmic(size, monkeypatch):
    log = ta.IncrementalMerkleLog(str(i) for i in range(size))
    original, calls = ta._node_hash, []
    def counted(left, right):
        calls.append(1)
        return original(left, right)
    monkeypatch.setattr(ta, "_node_hash", counted)
    log.append("next")
    assert 0 < len(calls) <= math.ceil(math.log2(size + 1))
    calls.clear()
    _ = log.root
    assert log.proof(size) is not None
    assert not calls  # current root/proof reuse hashes, not a disguised rebuild


def test_item7_prepared_append_does_not_change_live_log():
    log = ta.IncrementalMerkleLog(["one", "two", "three"])
    old = log.root
    proposed = log.prepare_append("four")
    assert log.root == old and len(log) == 3
    assert proposed.digest == ta.merkle_root(["one", "two", "three", "four"])


def test_item7_existing_node_verifies_incremental_proofs_and_bundle(tmp_path):
    root = Path(__file__).resolve().parents[2]
    vectors = []
    for n in [1, 2, 3, 5, 7, 8, 9, 31, 32, 33, 1000]:
        log = ta.IncrementalMerkleLog(str(i) for i in range(n))
        for i in {0, n // 2, n - 1}:
            vectors.append({"item": log[i], "proof": log.proof(i), "root": log.root})
    path = tmp_path / "proofs.json"
    path.write_text(json.dumps(vectors))
    check = """const fs=require('fs'),m=require('./shared/merkle');
    for(const v of JSON.parse(fs.readFileSync(process.argv[1]))) {
      if(!m.verifyProof(v.item,v.proof,v.root)) process.exit(1);
      if(m.verifyProof(v.item+'changed',v.proof,v.root)) process.exit(2);
    }"""
    subprocess.run(["node", "-e", check, str(path)], cwd=root, check=True, capture_output=True)
    w = World()
    for i in range(9):
        content = f"synthetic-{i}".encode()
        req = w.edit(content=content)
        outcome = w.submit(req, content=content)
    bundle = tmp_path / "bundle.json"
    bundle.write_text(json.dumps(w.bundle(req, outcome)))
    proc = subprocess.run(["node", str(root / "examples/agentic-provenance/verify_with_tip.js"), str(bundle)],
                          cwd=root, check=True, capture_output=True, text=True)
    assert "9/9 checks passed" in proc.stdout


PAYMENTS = "https://site.example/payments/"
BUDGET = {"id": "synthetic-total", "unit": "test-credit", "total": 100, "per_action": 60}


def budget_world():
    w = World()
    root = ta.issue_delegation(w.principal, w.principal_id, w.agent.public_key_hex,
        ta.make_scope(["create"], [PAYMENTS]), w.now - 1, w.now + 1000, budget=BUDGET)
    workers = [ta.Signer.generate() for _ in range(3)]
    mandates = [ta.issue_delegation(w.agent, w.agent_id, agent.public_key_hex,
        ta.make_scope(["create"], [PAYMENTS]), w.now - 1, w.now + 1000,
        parent=ta.record_id(root), budget={**BUDGET, "per_action": 40}) for agent in workers]
    return w, root, workers, mandates


def payment(w, root, child, agent, index, amount=40):
    payload = ta.canonical_json({"amount": amount, "unit": BUDGET["unit"]}).encode()
    chain = [ta.record_id(root)] + ([ta.record_id(child)] if child else [])
    req = ta.make_request(agent, chain, "create", PAYMENTS + str(index), w.now,
        content=payload, spend={"amount": amount, "unit": BUDGET["unit"]})
    return req, payload, [root] + ([child] if child else [])


def test_item15_three_individually_permitted_agents_exceed_principal_total():
    w, root, agents, mandates = budget_world()
    for i, (agent, child) in enumerate(zip(agents, mandates)):
        req, payload, chain = payment(w, root, child, agent, i)
        auth = ta.check_authority(req["body"], {ta.record_id(m): m for m in chain}, [], w.directory, w.now)
        assert auth.status == ta.VALID and auth.budget["per_action"] == 40
        out = w.gw.submit(req, chain, content=payload)
        assert out["receipt"]["body"]["decision"] == ("committed" if i < 2 else "rejected")
        assert ta.verify_evidence(ta.evidence_bundle(req, out, chain), w.directory).status == ta.VALID
    receipt = out["receipt"]["body"]
    assert "combined spend" in receipt["reason"]
    assert receipt["budget"]["spent_before"] == receipt["budget"]["spent_after"] == 80
    assert PAYMENTS + "2" not in w.gw.store
    assert len(w.gw.log) == 3  # refusal is signed and included too


@pytest.mark.parametrize("field,value", [("total", 101), ("per_action", 61), ("id", "reset"), ("unit", "other")])
def test_item15_sub_mandate_cannot_raise_or_replace_budget(field, value):
    w, root, agents, _ = budget_world()
    child = ta.issue_delegation(w.agent, w.agent_id, agents[0].public_key_hex,
        root["body"]["scope"], w.now - 1, w.now + 1000, parent=ta.record_id(root),
        budget={**BUDGET, field: value})
    req, payload, chain = payment(w, root, child, agents[0], 0)
    out = w.gw.submit(req, chain, content=payload)
    assert out["receipt"]["body"]["decision"] == "rejected"
    assert "budget" in out["receipt"]["body"]["reason"]
    assert not w.gw.store.get(PAYMENTS + "0")


def test_item15_omitted_child_budget_inherits_principal_limit():
    w, root, agents, _ = budget_world()
    child = ta.issue_delegation(w.agent, w.agent_id, agents[0].public_key_hex,
        root["body"]["scope"], w.now - 1, w.now + 1000, parent=ta.record_id(root))
    for i in range(2):
        req, payload, chain = payment(w, root, child, agents[0], i, 60)
        out = w.gw.submit(req, chain, content=payload)
        assert out["receipt"]["body"]["decision"] == ("committed" if i == 0 else "rejected")


def test_item15_separate_root_mandates_share_budget_and_cannot_reset_it():
    w, _, agents, _ = budget_world()
    for i, agent in enumerate(agents):
        root = ta.issue_delegation(w.principal, w.principal_id, agent.public_key_hex,
            ta.make_scope(["create"], [PAYMENTS]), w.now - 1, w.now + 1000, budget=BUDGET)
        req, payload, chain = payment(w, root, None, agent, i)
        out = w.gw.submit(req, chain, content=payload)
        assert out["receipt"]["body"]["decision"] == ("committed" if i < 2 else "rejected")
    replacement = ta.issue_delegation(w.principal, w.principal_id, agents[0].public_key_hex,
        root["body"]["scope"], w.now - 1, w.now + 1000, budget={**BUDGET, "total": 200})
    req, payload, chain = payment(w, replacement, None, agents[0], "replacement", 1)
    out = w.gw.submit(req, chain, content=payload)
    assert out["receipt"]["body"]["decision"] == "rejected"
    assert "conflicts" in out["receipt"]["body"]["reason"]


@pytest.mark.parametrize("amount", [-1, 0, True, 41])
def test_item15_invalid_or_over_limit_spend_cannot_commit(amount):
    w, root, agents, mandates = budget_world()
    req, payload, chain = payment(w, root, mandates[0], agents[0], 0, amount)
    out = w.gw.submit(req, chain, content=payload)
    assert out["receipt"]["body"]["decision"] == "rejected"
    assert w.gw._budget_spend == {}


def test_item15_missing_spend_cannot_bypass_budget():
    w, root, agents, mandates = budget_world()
    req, payload, chain = payment(w, root, mandates[0], agents[0], 0)
    req["body"].pop("spend")
    req = agents[0].sign_body(req["body"])
    assert w.gw.submit(req, chain, content=payload)["receipt"]["body"]["decision"] == "rejected"


def test_item15_evidence_outage_does_not_consume_budget():
    w, root, agents, mandates = budget_world()
    req, payload, chain = payment(w, root, mandates[0], agents[0], 0)
    w.gw.evidence_sink = lambda outcome: False
    with pytest.raises(ConnectionError):
        w.gw.submit(req, chain, content=payload)
    assert w.gw._budget_spend == {} and w.gw._budget_limits == {} and len(w.gw.log) == 0
    w.gw.evidence_sink = None
    out = w.gw.submit(req, chain, content=payload)
    assert out["receipt"]["body"]["budget"]["spent_after"] == 40


def test_item15_concurrent_agents_cannot_race_past_total():
    from concurrent.futures import ThreadPoolExecutor
    w, root, agents, mandates = budget_world()
    requests = [payment(w, root, mandates[i], agents[i], i) for i in range(3)]
    def submit(entry):
        req, payload, chain = entry
        return w.gw.submit(req, chain, content=payload)["receipt"]["body"]["decision"]
    with ThreadPoolExecutor(max_workers=3) as pool:
        decisions = list(pool.map(submit, requests))
    assert sorted(decisions) == ["committed", "committed", "rejected"]
    assert w.gw._budget_spend[(w.principal_id, BUDGET["id"])] == 80


def test_item15_spend_cannot_understate_payment_content():
    w, root, agents, mandates = budget_world()
    req, payload, chain = payment(w, root, mandates[0], agents[0], 0)
    req["body"]["spend"]["amount"] = 1
    req = agents[0].sign_body(req["body"])
    out = w.gw.submit(req, chain, content=payload)
    assert out["receipt"]["body"]["decision"] == "rejected"
    assert "canonical synthetic payment" in out["receipt"]["body"]["reason"]
    assert not w.gw._budget_spend


def test_item16_repeated_mandate_link_is_refused():
    w = World()
    req = w.edit(chain=[w.root_id, w.child_id, w.root_id])
    out = w.submit(req)
    assert out["receipt"]["body"]["decision"] == "rejected"
    assert "cycle" in out["receipt"]["body"]["reason"]
    assert ta.verify_evidence(w.bundle(req, out), w.directory).status == ta.VALID


@pytest.mark.parametrize("widen", [False, True], ids=["same-scope-cycle", "wider-authority-loop"])
def test_item16_signed_identity_loop_cannot_recover_authority(widen):
    w = World()
    scope = w.root["body"]["scope"] if widen else w.child["body"]["scope"]
    loop = ta.issue_delegation(w.sub, ta.agent_id(w.sub.public_key_hex), w.agent.public_key_hex,
        scope, w.child["body"]["not_before"], w.child["body"]["expires_at"], parent=w.child_id)
    chain = [w.root, w.child, loop]
    req = w.edit(signer=w.agent, chain=[ta.record_id(m) for m in chain])
    before = dict(w.gw.store)
    out = w.submit(req, delegations=chain)
    assert out["receipt"]["body"]["decision"] == "rejected"
    assert ("wider" if widen else "cycle") in out["receipt"]["body"]["reason"]
    assert w.gw.store == before
    assert ta.verify_evidence(w.bundle(req, out, delegations=chain), w.directory).status == ta.VALID


OUTPUTS = "https://site.example/outputs/"


def output_mandate(w, agent, principal=None, principal_id=None):
    return ta.issue_delegation(principal or w.principal, principal_id or w.principal_id,
        agent.public_key_hex, ta.make_scope(["create"], [OUTPUTS]), w.now - 1, w.now + 1000)


def produce(w, agent, mandate, index, inputs=None, pool=None):
    content = f"synthetic output {index}".encode()
    req = ta.make_request(agent, [ta.record_id(mandate)], "create", OUTPUTS + str(index),
        w.now, content=content, inputs=inputs)
    outcome = w.gw.submit(req, [mandate], content=content, upstream_evidence=pool)
    return ta.evidence_bundle(req, outcome, [mandate], upstream_evidence=pool)


def input_ref(bundle):
    return {"receipt": ta.record_id(bundle["receipt"]), "content_hash": bundle["receipt"]["body"]["after_hash"]}


def output_chain():
    w = World()
    agents = [ta.Signer.generate() for _ in range(3)]
    mandates = [output_mandate(w, agent) for agent in agents]
    a = produce(w, agents[0], mandates[0], "a")
    pool = {ta.record_id(a["receipt"]): a}
    b = produce(w, agents[1], mandates[1], "b", [input_ref(a)], pool)
    pool[ta.record_id(b["receipt"])] = b
    c = produce(w, agents[2], mandates[2], "c", [input_ref(b)], pool)
    return w, agents, mandates, a, b, c


def test_item27_output_handoff_walks_back_through_agents_to_principal():
    w, _, _, a, b, c = output_chain()
    assert b["request"]["body"]["inputs"] == [input_ref(a)]
    verdict = ta.verify_evidence(c, w.directory)
    assert verdict.status == ta.VALID, verdict.reasons
    line = verdict.answers["lineage"][0]
    assert line["receipt"] == ta.record_id(b["receipt"])
    assert line["ancestors"][0]["receipt"] == ta.record_id(a["receipt"])
    assert line["principal"] == line["ancestors"][0]["principal"] == w.principal_id


@pytest.mark.parametrize("fault", ["missing", "receipt", "request", "mandate"])
def test_item27_missing_or_tampered_ancestor_cannot_verify(fault):
    w, _, _, a, _, c = output_chain()
    rid = ta.record_id(a["receipt"])
    if fault == "missing":
        del c["upstream_evidence"][rid]
    elif fault == "receipt":
        c["upstream_evidence"][rid]["receipt"]["sig"] = "00"
    elif fault == "request":
        c["upstream_evidence"][rid]["request"]["sig"] = "00"
    else:
        c["upstream_evidence"][rid]["delegations"][0]["sig"] = "00"
    verdict = ta.verify_evidence(c, w.directory)
    assert verdict.status == (ta.INDETERMINATE if fault == "missing" else ta.INVALID)


@pytest.mark.parametrize("fault", ["missing", "wrong-hash", "different-principal", "rejected-output", "duplicate", "malformed"])
def test_item27_gateway_refuses_unverifiable_handoff(fault):
    w = World()
    a, b = ta.Signer.generate(), ta.Signer.generate()
    ma = output_mandate(w, a, w.impostor, w.impostor_id) if fault == "different-principal" else output_mandate(w, a)
    first = produce(w, a, ma, "a")
    if fault == "rejected-output":
        first = produce(w, a, ma, "a")  # resource already exists
    ref = input_ref(first)
    if fault == "wrong-hash":
        ref["content_hash"] = ta.shake256("wrong")
    pool = {} if fault == "missing" else {ta.record_id(first["receipt"]): first}
    if fault == "malformed":
        first["receipt"]["body"]["log_index"] = 2**60  # cannot be canonicalized safely
    refs = [ref, ref] if fault == "duplicate" else [ref]
    second = produce(w, b, output_mandate(w, b), "b", refs, pool)
    assert second["receipt"]["body"]["decision"] == "rejected"
    assert "input provenance" in second["receipt"]["body"]["reason"]
    assert OUTPUTS + "b" not in w.gw.store
    assert ta.verify_evidence(second, w.directory).status == ta.VALID


def test_item27_input_reference_is_covered_by_action_signature():
    w, _, _, _, b, _ = output_chain()
    b["request"]["body"]["inputs"] = []
    assert ta.verify_evidence(b, w.directory).status == ta.INVALID


def enroll(w, code="code-v1", at=None):
    record = ta.issue_agent_record(w.principal, w.principal_id, w.sub.public_key_hex,
        ta.shake256(code), ta.shake256("model-version-manifest-v1"), ta.shake256("prompt-template-v1"),
        w.now - 1 if at is None else at)
    w.directory.register_agent(record)
    return record


def test_item2_registered_agent_hashes_are_bound_to_action():
    w = World()
    record = enroll(w)
    req = w.edit(agent_record=record)
    out = w.submit(req)
    assert out["receipt"]["body"]["decision"] == "committed"
    assert req["body"]["agent_record"] == ta.record_id(record)
    assert ta.verify_evidence(w.bundle(req, out), w.directory).status == ta.VALID


@pytest.mark.parametrize("field", ["code_hash", "model_hash", "prompt_hash"])
def test_item2_changed_runtime_hash_without_reregistration_is_refused(field):
    w = World()
    record = enroll(w)
    hashes = {k: record["body"][k] for k in ta.RUNTIME_HASH_FIELDS}
    hashes[field] = ta.shake256("changed")
    req = w.edit(agent_record=record, runtime_hashes=hashes)
    before = dict(w.gw.store)
    out = w.submit(req)
    assert out["receipt"]["body"]["decision"] == "rejected"
    assert "runtime hashes differ" in out["receipt"]["body"]["reason"]
    assert w.gw.store == before
    assert ta.verify_evidence(w.bundle(req, out), w.directory).status == ta.VALID


def test_item2_enrolled_agent_cannot_omit_record_to_bypass_check():
    w = World()
    enroll(w)
    out = w.submit(w.edit())
    assert out["receipt"]["body"]["decision"] == "rejected"
    assert "current Agent Record" in out["receipt"]["body"]["reason"]


def test_item2_reregistration_allows_new_code_preserves_old_evidence():
    w = World()
    old = enroll(w)
    req = w.edit(agent_record=old)
    prior = w.bundle(req, w.submit(req))
    w.now += 10
    new = enroll(w, "code-v2", w.now)
    stale = w.submit(w.edit(agent_record=old))
    assert stale["receipt"]["body"]["decision"] == "rejected"
    req = w.edit(agent_record=new)
    out = w.submit(req)
    assert out["receipt"]["body"]["decision"] == "committed"
    assert ta.verify_evidence(prior, w.directory).status == ta.VALID
    assert ta.verify_evidence(w.bundle(req, out), w.directory).status == ta.VALID


def test_item2_forged_registration_and_history_rewrite_are_refused():
    import copy
    w = World()
    original = enroll(w)
    forged = copy.deepcopy(original)
    forged["body"]["code_hash"] = ta.shake256("forged")
    with pytest.raises(ValueError, match="invalid"):
        w.directory.register_agent(forged)
    rewritten = ta.issue_agent_record(w.principal, w.principal_id, w.sub.public_key_hex,
        ta.shake256("new"), ta.shake256("model"), ta.shake256("prompt"), w.now - 2)
    with pytest.raises(ValueError, match="forward in time"):
        w.directory.register_agent(rewritten)


def test_item2_registration_is_not_a_substitute_for_mandate_scope():
    w = World()
    record = enroll(w)
    req = w.edit(agent_record=record, action="delete")
    out = w.submit(req)
    assert out["receipt"]["body"]["decision"] == "rejected"
    assert "outside the delegated scope" in out["receipt"]["body"]["reason"]


def test_item15_verifier_rejects_site_signed_overspend():
    w, root, agents, mandates = budget_world()
    req, payload, chain = payment(w, root, mandates[0], agents[0], 0)
    state = {"principal": w.principal_id, "id": BUDGET["id"], "unit": BUDGET["unit"],
             "total": 100, "amount": 40, "spent_before": 80, "spent_after": 120}
    out = w.gw._record(req, req["body"], "committed", "", None, ta.content_hash(payload), w.now, state)
    verdict = ta.verify_evidence(ta.evidence_bundle(req, out, chain), w.directory)
    assert verdict.status == ta.INVALID and "budget" in verdict.reasons[0]


def test_item27_verification_depth_limit_fails_closed(monkeypatch):
    w, _, _, _, _, c = output_chain()
    monkeypatch.setattr(ta, "MAX_LINEAGE_DEPTH", 1)
    verdict = ta.verify_evidence(c, w.directory)
    assert verdict.status == ta.INDETERMINATE
    assert "limit" in verdict.reasons[0]


def test_item2_another_principals_record_cannot_authorize_action():
    w = World()
    record = ta.issue_agent_record(w.impostor, w.impostor_id, w.sub.public_key_hex,
        ta.shake256("code"), ta.shake256("model"), ta.shake256("prompt"), w.now - 1)
    w.directory.register_agent(record)
    out = w.submit(w.edit(agent_record=record))
    assert out["receipt"]["body"]["decision"] == "rejected"
    assert "principal does not match" in out["receipt"]["body"]["reason"]


# --- Item 22: missing monitoring counts as unknown ----------------------------

def committed_bundle():
    w = World()
    req = w.edit()
    out = w.submit(req)
    assert out["receipt"]["body"]["decision"] == "committed"
    return w, req, out, w.bundle(req, out)


def test_item22_unknown_is_its_own_status_and_the_old_name_still_works():
    assert ta.UNKNOWN == ta.INDETERMINATE == "unknown"
    assert len({ta.VALID, ta.INVALID, ta.UNKNOWN}) == 3


@pytest.mark.parametrize("missing", ["checkpoint", "proof", "request", "delegation", "receipt"])
def test_item22_each_missing_piece_gives_unknown_not_valid(missing):
    w, req, out, bundle = committed_bundle()
    if missing == "delegation":
        bundle["delegations"] = [w.root]
    else:
        del bundle[missing]
    verdict = ta.verify_evidence(bundle, w.directory)
    assert verdict.status == ta.UNKNOWN, verdict.reasons


def test_item22_registry_snapshot_unavailable_gives_unknown():
    w, req, out, bundle = committed_bundle()
    assert ta.verify_evidence(bundle, w.directory).status == ta.VALID
    verdict = ta.verify_evidence(bundle, w.directory.without_registry())
    assert verdict.status == ta.UNKNOWN and "registry" in verdict.reasons[0]


def test_item22_registry_outage_hides_a_revocation_but_never_makes_it_valid():
    w = World()
    rv = ta.issue_revocation(w.principal, w.principal_id, w.root_id, w.now - 10)
    w.directory.publish_revocation(rv, w.now - 10)
    blind = w.directory.without_registry()
    blind.registry_available = True  # a dishonest site pretends it checked
    rogue_site = ta.SiteGateway(w.site_key, w.site_id, blind, lambda: w.now)
    rogue_site.store[PLAN] = b"balance=0"
    req = w.edit(base=b"balance=0")
    out = rogue_site.submit(req, [w.root, w.child], (), b"balance=+100")
    bundle = w.bundle(req, out)
    assert ta.verify_evidence(bundle, w.directory).status == ta.INVALID
    assert ta.verify_evidence(bundle, w.directory.without_registry()).status == ta.UNKNOWN


@pytest.mark.parametrize("fault", ["receipt", "proof", "scope"])
def test_item22_provably_wrong_evidence_stays_invalid(fault):
    w, req, out, bundle = committed_bundle()
    snapshot = w.directory.without_registry()
    if fault == "receipt":
        bundle["receipt"]["body"]["after_hash"] = ta.shake256("other")
        del bundle["checkpoint"]  # missing evidence does not hide a bad signature
    elif fault == "proof":
        bundle["proof"] = [{"hash": "00" * 32, "position": "left"}]
    else:
        bad = w.edit(action="delete")
        body = bad["body"]
        before = ta.content_hash(w.gw.store.pop(PLAN))
        bundle = w.bundle(bad, w.gw._record(bad, body, "committed", "", before, None, w.now))
    assert ta.verify_evidence(bundle, snapshot).status == ta.INVALID


def test_item22_gateway_without_registry_refuses_and_logs_it():
    w = World()
    gw = ta.SiteGateway(w.site_key, w.site_id, w.directory.without_registry(), lambda: w.now)
    gw.store[PLAN] = b"balance=0"
    req = w.edit()
    out = gw.submit(req, [w.root, w.child], (), b"balance=+100")
    assert out["receipt"]["body"]["decision"] == "rejected"
    assert "registry unavailable" in out["receipt"]["body"]["reason"]
    assert gw.store[PLAN] == b"balance=0"
    assert ta.verify_evidence(w.bundle(req, out), w.directory).status == ta.VALID


# --- Item 20: personal data never enters the log ------------------------------

def _logged_bytes(gw, outcomes):
    """Everything the site keeps or sends as evidence: Receipts, Seals, proofs
    and the log's own entries."""
    return ta.canonical_json({"outcomes": outcomes, "log": list(gw.log)})


def test_item20_receipts_and_log_hold_no_patient_path_or_pseudonym():
    from test_privacy_convergence import PATIENTS, Ward
    ward = Ward()
    sink = []
    ward.gw.evidence_sink = lambda outcome: sink.append(outcome) is None
    req, out = ward.read(0, 3)
    assert out["receipt"]["body"]["decision"] == "committed"
    path = f"{PATIENTS}p3/summary"
    logged = _logged_bytes(ward.gw, sink)
    for secret in (path, "patients/p3", ward.gw.subject_of[path]):
        assert secret not in logged
    assert "resource" not in out["receipt"]["body"]
    assert out["receipt"]["body"]["resource_ref"] == ward.gw.resource_ref(path)
    bundle = ta.evidence_bundle(req, out, [ward.mandates[0]])
    assert ta.verify_evidence(bundle, ward.directory).status == ta.VALID
    assert ta.verify_evidence(bundle, ward.directory, resource_check=ward.gw.check_resource_ref).status == ta.VALID
    # The presenter holds the request, so the answer still names the record.
    assert ta.verify_evidence(bundle, ward.directory).answers["what_it_did"]["resource"] == path


def test_item20_refusal_reasons_do_not_leak_the_path():
    from test_privacy_convergence import EXPOSURE, HOUR, PATIENTS, PURPOSE, T0, Ward
    ward = Ward()
    narrow = ta.issue_delegation(ward.hospital, ward.hospital_id, ward.agents[0].public_key_hex,
        ta.make_scope(["read"], [f"{PATIENTS}p1/"]), T0 - HOUR, T0 + HOUR, exposure=dict(EXPOSURE))
    req = ta.make_request(ward.agents[0], [ta.record_id(narrow)], "read", f"{PATIENTS}p3/summary",
                          ward.now, purpose=PURPOSE)
    out = ward.gw.submit(req, [narrow])
    assert out["receipt"]["body"]["decision"] == "rejected"
    assert "outside the delegated scope" in out["receipt"]["body"]["reason"]
    assert "patients/p3" not in ta.canonical_json(out["receipt"]["body"])
    assert ta.verify_evidence(ta.evidence_bundle(req, out, [narrow]), ward.directory).status == ta.VALID


def test_item20_unmapped_path_under_a_personal_prefix_is_also_hidden():
    from test_privacy_convergence import PATIENTS, Ward
    ward = Ward()
    ward.gw.personal_prefixes.append(PATIENTS)
    req, out = ward.read(0, 99)  # no such patient record: refused, still hidden
    assert out["receipt"]["body"]["decision"] == "rejected"
    assert "patients/p99" not in ta.canonical_json(out["receipt"]["body"])


def test_item20_ordinary_resources_keep_their_path():
    w, req, out, bundle = committed_bundle()
    assert out["receipt"]["body"]["resource"] == PLAN
    assert "resource_ref" not in out["receipt"]["body"]


def _resigned(site, site_id, receipt, **changes):
    body = {k: v for k, v in receipt["body"].items() if k not in ("sig_alg", "hash_alg")}
    body.update(changes)
    fake = site.sign_body(body)
    log = ta.IncrementalMerkleLog([ta.record_id(fake)])
    cp = site.sign_body({"schema": ta.SCHEMA, "type": "checkpoint", "site": site_id,
                         "site_key": site.public_key_hex, "size": 1, "root": log.root,
                         "at": receipt["body"]["decided_at"]})
    return {"receipt": fake, "proof": log.proof(0), "checkpoint": cp}


def test_item20_reference_that_does_not_match_its_request_is_rejected():
    from test_privacy_convergence import PATIENTS, Ward
    ward = Ward()
    req, out = ward.read(0, 3)
    wrong = ward.gw.resource_ref(f"{PATIENTS}p4/summary")
    fake = _resigned(ward.site, ward.site_id, out["receipt"], resource_ref=wrong, log_index=0)
    bundle = ta.evidence_bundle(req, fake, [ward.mandates[0]])
    verdict = ta.verify_evidence(bundle, ward.directory, resource_check=ward.gw.check_resource_ref)
    assert verdict.status == ta.INVALID and "reference does not match" in verdict.reasons[0]
    both = _resigned(ward.site, ward.site_id, out["receipt"], resource=f"{PATIENTS}p3/summary", log_index=0)
    verdict = ta.verify_evidence(ta.evidence_bundle(req, both, [ward.mandates[0]]), ward.directory)
    assert verdict.status == ta.INVALID and "either the resource or one reference" in verdict.reasons[0]


def test_item20_receipt_for_another_patients_request_is_rejected_without_the_pepper():
    from test_privacy_convergence import Ward
    ward = Ward()
    req3, out3 = ward.read(0, 3)
    req4, _ = ward.read(0, 4)
    # The reference is opaque to an outside verifier, but the Receipt names its
    # request by record id, and that id covers the resource the agent signed.
    verdict = ta.verify_evidence(ta.evidence_bundle(req4, out3, [ward.mandates[0]]), ward.directory)
    assert verdict.status == ta.INVALID and "different request" in verdict.reasons[0]


def test_item20_pepper_is_a_site_secret():
    w = World()
    other = ta.SiteGateway(w.site_key, w.site_id, w.directory, lambda: w.now)
    assert w.gw.resource_ref(PLAN) != other.resource_ref(PLAN)
    fixed = ta.SiteGateway(w.site_key, w.site_id, w.directory, lambda: w.now, resource_pepper=b"k" * 32)
    assert fixed.resource_ref(PLAN) == ta.shake256(b"k" * 32 + PLAN.encode())
    with pytest.raises(ValueError):
        ta.SiteGateway(w.site_key, w.site_id, w.directory, lambda: w.now, resource_pepper=b"short")


# --- Item 3: each site publishes its receipt key -------------------------------

def published_site_world():
    w = World()
    w.directory.register(w.principal_id, w.principal.public_key_hex, role="principal")
    w.directory.register(w.site_id, w.site_key.public_key_hex, role="site")
    return w


def site_bundle(w, signer, site_id, at):
    w.now = at
    gw = ta.SiteGateway(signer, site_id, w.directory, lambda: w.now)
    gw.store[PLAN] = b"balance=0"
    req = w.edit(base=b"balance=0")
    out = gw.submit(req, [w.root, w.child], (), b"balance=+100")
    assert out["receipt"]["body"]["decision"] == "committed"
    return w.bundle(req, out)


def test_item3_published_site_key_verifies():
    w = published_site_world()
    assert w.directory.role_of(w.site_id) == "site"
    assert w.directory.site_key_history(w.site_id)[0]["key"] == w.site_key.public_key_hex
    assert ta.verify_evidence(site_bundle(w, w.site_key, w.site_id, w.now), w.directory).status == ta.VALID


def test_item3_receipt_signed_by_an_unpublished_key_is_rejected():
    w = published_site_world()
    verdict = ta.verify_evidence(site_bundle(w, w.rogue, w.site_id, w.now), w.directory)
    assert verdict.status == ta.INVALID and "published key" in verdict.reasons[0]


def test_item3_identity_with_another_role_cannot_sign_receipts():
    w = published_site_world()
    # The principal's own TIP-ID and key, used to run a "site".
    verdict = ta.verify_evidence(site_bundle(w, w.principal, w.principal_id, w.now), w.directory)
    assert verdict.status == ta.INVALID and "registered as a principal, not a site" in verdict.reasons[0]
    with pytest.raises(ValueError, match="different role"):
        w.directory.register(w.principal_id, w.principal.public_key_hex, role="site")
    with pytest.raises(ValueError, match="only a site"):
        w.directory.publish_site_key(w.principal_id, w.rogue.public_key_hex, w.now)


def test_item3_rotated_key_is_refused_after_rotation_and_kept_before():
    w = published_site_world()
    T = w.now
    before = site_bundle(w, w.site_key, w.site_id, T)
    new_key = ta.Signer.generate()
    w.directory.publish_site_key(w.site_id, new_key.public_key_hex, T + 1000)
    assert ta.verify_evidence(before, w.directory).status == ta.VALID  # history stands
    late_old = site_bundle(w, w.site_key, w.site_id, T + 2000)
    verdict = ta.verify_evidence(late_old, w.directory)
    assert verdict.status == ta.INVALID and f"not the site's published key at {T + 2000}" in verdict.reasons[0]
    assert ta.verify_evidence(site_bundle(w, new_key, w.site_id, T + 2000), w.directory).status == ta.VALID
    early_new = site_bundle(w, new_key, w.site_id, T + 500)  # new key used before it was published
    assert ta.verify_evidence(early_new, w.directory).status == ta.INVALID
    with pytest.raises(ValueError, match="forward in time"):
        w.directory.publish_site_key(w.site_id, ta.Signer.generate().public_key_hex, T)


def test_item3_seal_signed_by_a_rotated_out_key_is_rejected():
    w = published_site_world()
    T = w.now
    new_key = ta.Signer.generate()
    w.directory.publish_site_key(w.site_id, new_key.public_key_hex, T + 1000)
    bundle = site_bundle(w, new_key, w.site_id, T + 2000)
    cb = {k: v for k, v in bundle["checkpoint"]["body"].items() if k not in ("sig_alg", "hash_alg")}
    bundle["checkpoint"] = w.site_key.sign_body({**cb, "site_key": w.site_key.public_key_hex})
    verdict = ta.verify_evidence(bundle, w.directory)
    assert verdict.status == ta.INVALID and verdict.reasons[0].startswith("log checkpoint")


def test_item3_run_verifier_uses_the_published_key_too():
    from assurance import verify_run
    w = published_site_world()
    receipts = []
    for i in range(2):
        out = w.submit(w.edit(content=f"r{i}".encode()), content=f"r{i}".encode())
        receipts.append(out["receipt"])
    assert verify_run(receipts, out["checkpoint"], w.directory).status == ta.VALID
    w.directory.publish_site_key(w.site_id, ta.Signer.generate().public_key_hex, w.now - 1)
    assert verify_run(receipts, out["checkpoint"], w.directory).status == ta.INVALID


# --- Item 13: Stop All with recovery -------------------------------------------

def two_site_world():
    w = World()
    other = ta.Signer.generate()
    other_id = ta.tip_id("IN", other.public_key_hex)
    w.directory.register(other_id, other.public_key_hex)
    second = ta.SiteGateway(other, other_id, w.directory, lambda: w.now)
    second.store[PLAN] = b"balance=0"
    return w, second


def test_item13_one_stop_all_refuses_every_agent_at_every_gateway():
    w, second = two_site_world()
    stop = ta.issue_stop_all(w.principal, w.principal_id, w.now)
    assert w.directory.publish_stop(stop, w.now) == ta.record_id(stop)
    direct = ta.issue_delegation(w.principal, w.principal_id, w.agent.public_key_hex,
        ta.make_scope(["edit"], [DOCS]), w.now - 1, w.now + 1000)
    for gw in (w.gw, second):
        for signer, chain in ((w.sub, [w.root, w.child]), (w.agent, [direct])):
            req = ta.make_request(signer, [ta.record_id(m) for m in chain], "edit", PLAN, w.now,
                                  content=b"balance=+100", base=b"balance=0")
            out = gw.submit(req, chain, (), b"balance=+100")
            body = out["receipt"]["body"]
            assert body["decision"] == "rejected" and "Stop All" in body["reason"]
            assert ta.verify_evidence(w.bundle(req, out, delegations=chain), w.directory).status == ta.VALID
    assert w.gw.store[PLAN] == second.store[PLAN] == b"balance=0"


def test_item13_other_principals_are_unaffected():
    w, _ = two_site_world()
    w.directory.publish_stop(ta.issue_stop_all(w.principal, w.principal_id, w.now), w.now)
    helper = ta.Signer.generate()
    grant = ta.issue_delegation(w.impostor, w.impostor_id, helper.public_key_hex,
        ta.make_scope(["edit"], [DOCS]), w.now - 1, w.now + 1000)
    req = ta.make_request(helper, [ta.record_id(grant)], "edit", PLAN, w.now, content=b"x", base=b"balance=0")
    out = w.gw.submit(req, [grant], (), b"x")
    assert out["receipt"]["body"]["decision"] == "committed"
    assert ta.verify_evidence(ta.evidence_bundle(req, out, [grant]), w.directory).status == ta.VALID


def _fresh_mandate(w, issued_at):
    """A Mandate the principal signs straight to w.agent at `issued_at`."""
    return ta.issue_delegation(w.principal, w.principal_id, w.agent.public_key_hex,
        ta.make_scope(["edit"], [DOCS]), issued_at, issued_at + 100_000, issued_at=issued_at)


def _submit_with(w, mandate):
    req = ta.make_request(w.agent, [ta.record_id(mandate)], "edit", PLAN, w.now,
                          content=b"balance=+100", base=w.gw.store[PLAN])
    return req, w.gw.submit(req, [mandate], (), b"balance=+100")


def test_item13_stop_ends_every_earlier_mandate_for_good():
    w, _ = two_site_world()
    T = w.now
    old = _fresh_mandate(w, T - 10)
    w.directory.publish_stop(ta.issue_stop_all(w.principal, w.principal_id, T), T)
    for later in (T + 1, T + 50_000):
        w.now = later
        _, out = _submit_with(w, old)
        assert out["receipt"]["body"]["decision"] == "rejected"
        assert "Stop All" in out["receipt"]["body"]["reason"]


def test_item13_a_resume_record_is_not_accepted():
    w, _ = two_site_world()
    T = w.now
    w.directory.publish_stop(ta.issue_stop_all(w.principal, w.principal_id, T), T)
    resume = w.principal.sign_body({"schema": ta.SCHEMA, "type": "resume", "issuer": w.principal_id,
        "issuer_key": w.principal.public_key_hex, "declared_at": T + 10, "nonce": "00" * 16})
    assert w.directory.publish_stop(resume, T + 10) is None
    w.now = T + 20
    _, out = _submit_with(w, _fresh_mandate(w, T - 10))
    assert out["receipt"]["body"]["decision"] == "rejected"


def test_item13_new_mandates_signed_after_the_stop_work():
    w, _ = two_site_world()
    T = w.now
    w.directory.publish_stop(ta.issue_stop_all(w.principal, w.principal_id, T), T)
    w.now = T + 1000
    fresh = _fresh_mandate(w, T + 500)
    req, out = _submit_with(w, fresh)
    assert out["receipt"]["body"]["decision"] == "committed"
    assert ta.verify_evidence(ta.evidence_bundle(req, out, [fresh]), w.directory).status == ta.VALID


def test_item13_a_mandate_issued_at_the_stop_or_back_dated_before_it_stays_ended():
    w, _ = two_site_world()
    T = w.now
    w.directory.publish_stop(ta.issue_stop_all(w.principal, w.principal_id, T), T)
    w.now = T + 1000
    for issued in (T, T - 5000):
        _, out = _submit_with(w, _fresh_mandate(w, issued))
        assert out["receipt"]["body"]["decision"] == "rejected"


def blind_site(w):
    """A dishonest site whose registry copy leaves out Stop All records."""
    blind = copy.deepcopy(w.directory)
    blind._stops = {}
    site = ta.SiteGateway(w.site_key, w.site_id, blind, lambda: w.now)
    site.store[PLAN] = w.gw.store[PLAN]
    return site


def test_item13_verifier_still_catches_an_ignored_stop_later():
    w, _ = two_site_world()
    T = w.now
    w.directory.publish_stop(ta.issue_stop_all(w.principal, w.principal_id, T + 1000), T + 1000)
    w.now = T + 2000
    req = w.edit()
    assert w.submit(req)["receipt"]["body"]["decision"] == "rejected"
    ignored = blind_site(w).submit(req, [w.root, w.child], (), b"balance=+100")
    assert ignored["receipt"]["body"]["decision"] == "committed"
    w.now = T + 5000
    verdict = ta.verify_evidence(w.bundle(req, ignored), w.directory)
    assert verdict.status == ta.INVALID and "Stop All" in verdict.reasons[0]


def test_item13_back_dated_stop_cannot_invalidate_earlier_receipts():
    w, _ = two_site_world()
    T = w.now
    req = w.edit()
    out = w.submit(req)
    assert out["receipt"]["body"]["decision"] == "committed"
    w.directory.publish_stop(ta.issue_stop_all(w.principal, w.principal_id, T - 10 * 60_000), T + 1000)
    assert ta.verify_evidence(w.bundle(req, out), w.directory).status == ta.VALID
    w.now = T + 1000
    assert w.submit(w.edit())["receipt"]["body"]["decision"] == "rejected"


def test_item13_verifier_catches_a_site_that_ignored_a_published_stop():
    w, _ = two_site_world()
    w.directory.publish_stop(ta.issue_stop_all(w.principal, w.principal_id, w.now), w.now)
    req = w.edit()
    out = blind_site(w).submit(req, [w.root, w.child], (), b"balance=+100")
    assert out["receipt"]["body"]["decision"] == "committed"
    verdict = ta.verify_evidence(w.bundle(req, out), w.directory)
    assert verdict.status == ta.INVALID and "Stop All" in verdict.reasons[0]


def test_item13_only_the_principals_registered_key_can_stop_it():
    w, _ = two_site_world()
    forged = ta.issue_stop_all(w.impostor, w.principal_id, w.now)  # impostor key, principal's name
    assert w.directory.publish_stop(forged, w.now) is None
    assert w.submit(w.edit())["receipt"]["body"]["decision"] == "committed"


# --- Item 18: human approval signed separately ---------------------------------

class ApprovalWorld:
    def __init__(self, child_requirement="inherit"):
        self.w = w = World()
        self.human = ta.Signer.generate()
        self.human_id = ta.tip_id("IN", self.human.public_key_hex)
        w.directory.register(self.human_id, self.human.public_key_hex, role="person")
        self.root = ta.issue_delegation(w.principal, w.principal_id, w.agent.public_key_hex,
            ta.make_scope(["edit", "delete"], [DOCS]), w.now - 1, w.now + 10_000,
            approval_required=["delete"])
        kw = {} if child_requirement == "inherit" else {"approval_required": child_requirement}
        self.child = ta.issue_delegation(w.agent, w.agent_id, w.sub.public_key_hex,
            ta.make_scope(["edit", "delete"], [DOCS]), w.now - 1, w.now + 10_000,
            parent=ta.record_id(self.root), **kw)
        self.chain = [self.root, self.child]

    def delete(self):
        return ta.make_request(self.w.sub, [ta.record_id(m) for m in self.chain], "delete", PLAN,
                               self.w.now, base=b"balance=0")

    def approve(self, request, signer=None, identity=None, expires_in=5_000):
        return ta.issue_approval(signer or self.human, identity or self.human_id, request,
                                 self.w.now, self.w.now + expires_in)

    def submit(self, request, approval=None):
        return self.w.gw.submit(request, self.chain, approval=approval)

    def bundle(self, request, outcome, approval=None):
        return ta.evidence_bundle(request, outcome, self.chain, approval=approval)


def refused(outcome, text):
    body = outcome["receipt"]["body"]
    return body["decision"] == "rejected" and text in body["reason"]


def test_item18_valid_approval_commits_and_verifies():
    a = ApprovalWorld()
    req = a.delete()
    approval = a.approve(req)
    out = a.submit(req, approval)
    assert out["receipt"]["body"]["decision"] == "committed", out["receipt"]["body"]["reason"]
    assert out["receipt"]["body"]["approval"] == ta.record_id(approval)
    assert PLAN not in a.w.gw.store
    assert ta.verify_evidence(a.bundle(req, out, approval), a.w.directory).status == ta.VALID
    assert ta.verify_evidence(a.bundle(req, out), a.w.directory).status == ta.UNKNOWN  # approval withheld


def test_item18_missing_approval_is_refused():
    a = ApprovalWorld()
    out = a.submit(a.delete())
    assert refused(out, "needs a separately signed human approval")
    assert a.w.gw.store[PLAN] == b"balance=0"


def test_item18_actions_without_a_requirement_need_no_approval():
    a = ApprovalWorld()
    req = ta.make_request(a.w.sub, [ta.record_id(m) for m in a.chain], "edit", PLAN, a.w.now,
                          content=b"balance=+1", base=b"balance=0")
    assert a.w.gw.submit(req, a.chain, content=b"balance=+1")["receipt"]["body"]["decision"] == "committed"


def test_item18_approval_for_a_different_request_is_refused():
    a = ApprovalWorld()
    other = a.delete()
    req = a.delete()  # same action, new nonce: a different request
    assert refused(a.submit(req, a.approve(other)), "approval is for a different request")


def test_item18_expired_approval_is_refused():
    a = ApprovalWorld()
    req = a.delete()
    approval = a.approve(req, expires_in=1_000)
    a.w.now += 1_000  # still inside the request's clock-skew window
    assert refused(a.submit(req, approval), "approval not valid at")


@pytest.mark.parametrize("who", ["acting-agent", "parent-agent"])
def test_item18_an_agent_cannot_approve_its_own_action(who):
    a = ApprovalWorld()
    signer = a.w.sub if who == "acting-agent" else a.w.agent
    # Even with its key registered as a person's TIP-ID, an agent in the chain cannot approve.
    identity = ta.tip_id("IN", signer.public_key_hex)
    a.w.directory.register(identity, signer.public_key_hex, role="person")
    req = a.delete()
    assert refused(a.submit(req, a.approve(req, signer, identity)), "cannot approve its own action")


def test_item18_approver_must_be_a_registered_person():
    a = ApprovalWorld()
    req = a.delete()
    stranger = ta.Signer.generate()
    assert refused(a.submit(req, a.approve(req, stranger, ta.tip_id("IN", stranger.public_key_hex))),
                   "no TIP identity record for approver")
    a.w.directory.register(a.w.site_id, a.w.site_key.public_key_hex, role="site")
    req = a.delete()
    assert refused(a.submit(req, a.approve(req, a.w.site_key, a.w.site_id)), "not a person")


@pytest.mark.parametrize("child", [[], ["edit"]])
def test_item18_sub_mandate_cannot_drop_the_requirement(child):
    a = ApprovalWorld(child_requirement=child)
    out = a.submit(a.delete())
    assert refused(out, "sub-Mandate drops an approval requirement")


def test_item18_sub_mandate_may_add_a_requirement():
    a = ApprovalWorld(child_requirement=["delete", "edit"])
    req = ta.make_request(a.w.sub, [ta.record_id(m) for m in a.chain], "edit", PLAN, a.w.now,
                          content=b"balance=+1", base=b"balance=0")
    assert refused(a.w.gw.submit(req, a.chain, content=b"balance=+1"), "human approval")


def test_item18_verifier_rejects_a_commit_without_or_with_a_bad_approval():
    a = ApprovalWorld()
    req = a.delete()
    body = req["body"]
    before = ta.content_hash(a.w.gw.store.pop(PLAN))
    unapproved = a.w.gw._record(req, body, "committed", "", before, None, a.w.now)
    verdict = ta.verify_evidence(a.bundle(req, unapproved), a.w.directory)
    assert verdict.status == ta.INVALID and "without one" in verdict.reasons[0]
    expired = ta.issue_approval(a.human, a.human_id, req, a.w.now - 10, a.w.now - 1)
    stale = a.w.gw._record(req, body, "committed", "", before, None, a.w.now,
                           extra={"approval": ta.record_id(expired)})
    verdict = ta.verify_evidence(a.bundle(req, stale, expired), a.w.directory)
    assert verdict.status == ta.INVALID and "approval not valid" in verdict.reasons[0]
    swapped = a.approve(a.delete())
    verdict = ta.verify_evidence(a.bundle(req, stale, swapped), a.w.directory)
    assert verdict.status == ta.INVALID and "differs from the one the Receipt names" in verdict.reasons[0]


def test_item18_malformed_requirement_fails_closed():
    w = World()
    bad = ta.issue_delegation(w.principal, w.principal_id, w.agent.public_key_hex,
        ta.make_scope(["edit"], [DOCS]), w.now - 1, w.now + 1000, approval_required=["edti"])
    req = w.edit(signer=w.agent, chain=[ta.record_id(bad)])
    assert refused(w.submit(req, delegations=[bad]), "malformed Mandate approval requirement")


# --- Item 21: purpose on every permission --------------------------------------

def purpose_world(root_purpose="pricing-review", child_purpose="inherit", require_purpose=False):
    w = World()
    w.root = ta.issue_delegation(w.principal, w.principal_id, w.agent.public_key_hex,
        ta.make_scope(["read", "create", "edit"], [DOCS]), w.now - 1, w.now + 1000, purpose=root_purpose)
    w.root_id = ta.record_id(w.root)
    kw = {} if child_purpose == "inherit" else {"purpose": child_purpose}
    w.child = ta.issue_delegation(w.agent, w.agent_id, w.sub.public_key_hex,
        ta.make_scope(["edit"], [DOCS + "pricing/"]), w.now - 1, w.now + 1000, parent=w.root_id, **kw)
    w.child_id = ta.record_id(w.child)
    w.gw.require_purpose = require_purpose
    return w


def test_item21_any_mandate_can_state_a_purpose_and_requests_must_match():
    w = purpose_world()
    req = w.edit(purpose="pricing-review")
    out = w.submit(req)
    assert out["receipt"]["body"]["decision"] == "committed", out["receipt"]["body"]["reason"]
    assert ta.verify_evidence(w.bundle(req, out), w.directory).status == ta.VALID
    assert refused(w.submit(w.edit(purpose="marketing")), "purpose does not match")
    assert refused(w.submit(w.edit()), "does not state the Mandate's purpose")


def test_item21_sub_mandate_cannot_change_the_purpose():
    w = purpose_world(child_purpose="marketing")
    assert refused(w.submit(w.edit(purpose="marketing")), "sub-Mandate cannot change the purpose")
    w = purpose_world(child_purpose="pricing-review")  # repeating it is fine
    assert w.submit(w.edit(purpose="pricing-review"))["receipt"]["body"]["decision"] == "committed"
    w = purpose_world(root_purpose=None, child_purpose="pricing-review")  # nor can it add one
    assert refused(w.submit(w.edit(purpose="pricing-review")), "sub-Mandate cannot change the purpose")


@pytest.mark.parametrize("case", ["no-request-purpose", "no-mandate-purpose", "different"])
def test_item21_site_requiring_purpose_refuses_gaps(case):
    if case == "no-mandate-purpose":
        w = purpose_world(root_purpose=None, require_purpose=True)
        req, text = w.edit(purpose="pricing-review"), "root Mandate states none"
    elif case == "no-request-purpose":
        w = purpose_world(require_purpose=True)
        req, text = w.edit(), "does not state the Mandate's purpose"
    else:
        w = purpose_world(require_purpose=True)
        req, text = w.edit(purpose="marketing"), "purpose does not match"
    out = w.submit(req)
    assert refused(out, text)
    assert w.gw.store[PLAN] == b"balance=0"
    assert ta.verify_evidence(w.bundle(req, out), w.directory).status == ta.VALID


def test_item21_purpose_is_optional_by_default():
    w = purpose_world(root_purpose=None)
    assert w.submit(w.edit())["receipt"]["body"]["decision"] == "committed"
    w = purpose_world(root_purpose=None, require_purpose=True)
    assert refused(w.submit(w.edit()), "root Mandate states none")


def test_item21_mandate_purpose_must_agree_with_its_exposure_purpose():
    from test_privacy_convergence import EXPOSURE, HOUR, PATIENTS, T0, Ward
    ward = Ward()
    mixed = ta.issue_delegation(ward.hospital, ward.hospital_id, ward.agents[0].public_key_hex,
        ta.make_scope(["read"], [PATIENTS]), T0 - HOUR, T0 + HOUR, exposure=dict(EXPOSURE), purpose="research")
    _, out = ward.read(0, 1, purpose="research", mandate=mixed)
    assert refused(out, "differs from its exposure purpose")
    # An exposure purpose alone still counts as the Mandate's purpose under require_purpose.
    ward.gw.require_purpose = True
    assert ward.read(0, 1)[1]["receipt"]["body"]["decision"] == "committed"


def test_item21_verifier_rejects_a_commit_with_another_purpose():
    w = purpose_world()
    req = w.edit(purpose="marketing")
    out = w.gw._record(req, req["body"], "committed", "", ta.content_hash(b"balance=0"),
                       ta.content_hash(b"balance=+100"), w.now)
    verdict = ta.verify_evidence(w.bundle(req, out), w.directory)
    assert verdict.status == ta.INVALID and "purpose" in verdict.reasons[0]
    silent = w.edit()
    out = w.gw._record(silent, silent["body"], "committed", "", ta.content_hash(b"balance=0"),
                       ta.content_hash(b"balance=+100"), w.now)
    assert ta.verify_evidence(w.bundle(silent, out), w.directory).status == ta.INVALID


# --- Item 23: early warning before a limit -------------------------------------

def warning_world(**gateway_options):
    w = World()
    for name, value in gateway_options.items():
        setattr(w.gw, name, value)
    root = ta.issue_delegation(w.principal, w.principal_id, w.agent.public_key_hex,
        ta.make_scope(["create"], [PAYMENTS]), w.now - 1, w.now + 1000,
        budget={**BUDGET, "per_action": 100})
    return w, root


def pay(w, root, index, amount, content=None):
    req, payload, chain = payment(w, root, None, w.agent, index, amount)
    out = w.gw.submit(req, chain, content=payload if content is None else content)
    return req, out, chain


def test_item23_budget_warning_at_eighty_percent_not_seventy_five():
    w, root = warning_world()
    _, out, _ = pay(w, root, 0, 75)
    assert out["receipt"]["body"]["decision"] == "committed"
    assert "warning" not in out["receipt"]["body"] and w.gw.alerts == []
    req, out, chain = pay(w, root, 1, 5)
    assert out["receipt"]["body"]["warning"] == {"kind": "budget", "used": 80, "limit": 100, "ratio": 80}
    assert len(w.gw.alerts) == 1
    alert = w.gw.alerts[0]
    assert (alert["kind"], alert["principal"], alert["limit_id"]) == ("budget", w.principal_id, BUDGET["id"])
    assert alert["receipt"] == ta.record_id(out["receipt"])
    assert ta.verify_evidence(ta.evidence_bundle(req, out, chain), w.directory).status == ta.VALID


def test_item23_exposure_warning_counts_distinct_people():
    from test_privacy_convergence import Ward
    ward = Ward()  # limit of four patients
    for patient in (1, 2, 3):
        req, out = ward.read(0, patient)
    assert out["receipt"]["body"]["exposure"]["subjects_after"] == 3  # 75%
    assert "warning" not in out["receipt"]["body"] and ward.gw.alerts == []
    req, out = ward.read(1, 4)
    assert out["receipt"]["body"]["warning"] == {"kind": "exposure", "used": 4, "limit": 4, "ratio": 100}
    assert ward.gw.alerts[0]["kind"] == "exposure"
    assert "patients" not in ta.canonical_json(ward.gw.alerts)  # alerts hold no record paths
    assert ta.verify_evidence(ta.evidence_bundle(req, out, [ward.mandates[1]]), ward.directory).status == ta.VALID


def test_item23_refusals_do_not_raise_warnings():
    w, root = warning_world()
    pay(w, root, 0, 80)
    alerts = list(w.gw.alerts)
    _, out, _ = pay(w, root, 1, 30)  # would cross the total: refused
    assert out["receipt"]["body"]["decision"] == "rejected"
    assert "warning" not in out["receipt"]["body"]
    w2, root2 = warning_world()
    _, out, _ = pay(w2, root2, 0, 90, content=b"not the payment")  # refused for another reason
    assert out["receipt"]["body"]["decision"] == "rejected"
    assert "warning" not in out["receipt"]["body"] and w2.gw.alerts == []
    assert w.gw.alerts == alerts


def test_item23_no_alert_when_evidence_is_not_acknowledged():
    w, root = warning_world()
    w.gw.evidence_sink = lambda outcome: False
    with pytest.raises(ConnectionError):
        pay(w, root, 0, 90)
    assert w.gw.alerts == []


def test_item23_warning_ratio_is_configurable_and_bounded():
    w, root = warning_world(warn_ratio=ta.Fraction(1, 2))
    assert "warning" in pay(w, root, 0, 50)[1]["receipt"]["body"]
    strict = ta.SiteGateway(w.site_key, w.site_id, w.directory, lambda: w.now, warn_ratio=0.5)
    assert strict.warn_ratio == ta.Fraction(1, 2)
    for bad in (0, 1.5, -0.1):
        with pytest.raises(ValueError):
            ta.SiteGateway(w.site_key, w.site_id, w.directory, lambda: w.now, warn_ratio=bad)


def test_item23_verifier_rejects_a_warning_that_does_not_match_the_counters():
    w, root = warning_world()
    req, out, chain = pay(w, root, 0, 85)
    receipt = out["receipt"]
    fake = _resigned(w.site_key, w.site_id, receipt, log_index=0,
                     warning={**receipt["body"]["warning"], "used": 40, "ratio": 40})
    verdict = ta.verify_evidence(ta.evidence_bundle(req, fake, chain), w.directory)
    assert verdict.status == ta.INVALID and "warning" in verdict.reasons[0]


# --- Item 17: concurrent edits stay consistent ---------------------------------

def two_editors():
    """Two independent agents of one principal, both allowed to edit and delete PLAN."""
    w = World()
    editors = []
    for _ in range(2):
        agent = ta.Signer.generate()
        grant = ta.issue_delegation(w.principal, w.principal_id, agent.public_key_hex,
            ta.make_scope(["edit", "delete"], [DOCS]), w.now - 1, w.now + 1000)
        editors.append((agent, grant))
    return w, editors


def edit_from(w, editor, content, base=b"balance=0", action="edit"):
    agent, grant = editor
    req = ta.make_request(agent, [ta.record_id(grant)], action, PLAN, w.now,
                          content=None if action == "delete" else content, base=base)
    return req, [grant], (None if action == "delete" else content)


def test_item17_second_edit_from_the_same_base_is_refused_and_both_receipts_verify():
    from assurance import verify_run
    w, (first, second) = two_editors()
    req_a, chain_a, body_a = edit_from(w, first, b"balance=+100")
    req_b, chain_b, body_b = edit_from(w, second, b"balance=+200")  # both read balance=0
    out_a = w.gw.submit(req_a, chain_a, content=body_a)
    out_b = w.gw.submit(req_b, chain_b, content=body_b)
    a, b = out_a["receipt"]["body"], out_b["receipt"]["body"]
    assert a["decision"] == "committed"
    assert b["decision"] == "rejected" and "changed since the agent read it" in b["reason"]
    assert w.gw.store[PLAN] == b"balance=+100"  # no lost update
    assert b["before_hash"] == b["after_hash"] == a["after_hash"]  # refusal records the state it saw
    for req, out, chain in ((req_a, out_a, chain_a), (req_b, out_b, chain_b)):
        assert ta.verify_evidence(ta.evidence_bundle(req, out, chain), w.directory).status == ta.VALID
    assert verify_run([out_a["receipt"], out_b["receipt"]], out_b["checkpoint"], w.directory).status == ta.VALID
    # Re-reading and retrying from the new base succeeds.
    req_c, chain_c, body_c = edit_from(w, second, b"balance=+300", base=b"balance=+100")
    assert w.gw.submit(req_c, chain_c, content=body_c)["receipt"]["body"]["decision"] == "committed"


def test_item17_racing_threads_commit_exactly_one_edit():
    from concurrent.futures import ThreadPoolExecutor
    from assurance import verify_run
    w, editors = two_editors()
    attempts = [edit_from(w, e, c) for e, c in zip(editors, (b"balance=+100", b"balance=+200"))]
    barrier = __import__("threading").Barrier(2)
    def submit(attempt):
        req, chain, content = attempt
        barrier.wait()
        return w.gw.submit(req, chain, content=content)
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(submit, attempts))
    decisions = [o["receipt"]["body"]["decision"] for o in outcomes]
    assert sorted(decisions) == ["committed", "rejected"]
    winner = attempts[decisions.index("committed")]
    assert w.gw.store[PLAN] == winner[2]
    receipts = sorted((o["receipt"] for o in outcomes), key=lambda r: r["body"]["log_index"])
    final = max(outcomes, key=lambda o: o["checkpoint"]["body"]["size"])["checkpoint"]
    assert verify_run(receipts, final, w.directory).status == ta.VALID
    for (req, chain, _), out in zip(attempts, outcomes):
        assert ta.verify_evidence(ta.evidence_bundle(req, out, chain), w.directory).status == ta.VALID


@pytest.mark.parametrize("order", ["delete-first", "edit-first"])
def test_item17_edit_and_delete_from_the_same_base(order):
    w, (first, second) = two_editors()
    edit = edit_from(w, first, b"balance=+100")
    delete = edit_from(w, second, None, action="delete")
    attempts = [delete, edit] if order == "delete-first" else [edit, delete]
    outs = [w.gw.submit(req, chain, content=content) for req, chain, content in attempts]
    assert outs[0]["receipt"]["body"]["decision"] == "committed"
    loser = outs[1]["receipt"]["body"]
    assert loser["decision"] == "rejected"
    assert ("does not exist" if order == "delete-first" else "changed since") in loser["reason"]
    assert (PLAN in w.gw.store) == (order == "edit-first")
    for (req, chain, _), out in zip(attempts, outs):
        assert ta.verify_evidence(ta.evidence_bundle(req, out, chain), w.directory).status == ta.VALID


# --- Item 6: reconcile the agent's claims with the site's Receipts -------------

def claimed_run():
    """Three actions by one agent; the agent logs a claim for each Receipt it got."""
    w = World()
    requests, outcomes, claims = [], [], []
    for i, content in enumerate((b"balance=+1", b"balance=+2", b"balance=+3")):
        req = w.edit(content=content)
        out = w.submit(req, content=content)
        requests.append(req)
        outcomes.append(out)
        claims.append(ta.claim_from_outcome(w.sub, req, out, w.now + i))
    return w, requests, outcomes, claims


def test_item6_clean_run_matches_every_claim_to_its_receipt():
    w, _, outcomes, claims = claimed_run()
    result = ta.reconcile(claims, [o["receipt"] for o in outcomes], directory=w.directory)
    assert result.clean
    assert [r for _, r in result.matched] == [ta.record_id(o["receipt"]) for o in outcomes]


def test_item6_claim_without_a_receipt_is_missing():
    w, _, outcomes, claims = claimed_run()
    withheld = [outcomes[0]["receipt"], outcomes[2]["receipt"]]  # the site holds back one Receipt
    result = ta.reconcile(claims, withheld)
    assert not result.clean
    assert [m["claim"] for m in result.missing] == [claims[1]]
    assert not result.altered and not result.unclaimed and len(result.matched) == 2


def test_item6_receipt_without_a_claim_is_unclaimed():
    w, requests, outcomes, claims = claimed_run()
    replay = w.submit(requests[0], content=b"balance=+1")  # someone resends the agent's request
    assert refused(replay, "replayed request")
    result = ta.reconcile(claims, [o["receipt"] for o in outcomes] + [replay["receipt"]])
    assert [u["receipt"] for u in result.unclaimed] == [replay["receipt"]]
    assert len(result.matched) == 3 and not result.missing and not result.altered
    # Receipts of other agents are not this agent's business.
    other = ta.make_request(w.agent, [w.root_id], "read", PLAN, w.now)
    stranger = w.gw.submit(other, [w.root])
    assert ta.reconcile(claims, [o["receipt"] for o in outcomes] + [stranger["receipt"]]).clean


@pytest.mark.parametrize("field,value", [("decision", "rejected"), ("after_hash", "0" * 64),
                                         ("before_hash", None), ("action", "delete")])
def test_item6_claim_and_receipt_that_disagree_are_altered(field, value):
    w, requests, outcomes, claims = claimed_run()
    cb = {k: v for k, v in claims[1]["body"].items()}
    args = dict(site=cb["site"], decision=cb["decision"], before_hash=cb["before_hash"],
                after_hash=cb["after_hash"], claimed_at=cb["claimed_at"])
    if field == "action":
        req = copy.deepcopy(requests[1])
        req["body"]["action"] = value  # the claim is built from a doctored request copy
        claim = ta.issue_claim(w.sub, req, **args)
        claim["body"]["request"] = cb["request"]
        claim = w.sub.sign_body({k: v for k, v in claim["body"].items() if k not in ("sig_alg", "hash_alg")})
    else:
        args[field] = value
        claim = ta.issue_claim(w.sub, requests[1], **args)
    result = ta.reconcile([claims[0], claim, claims[2]], [o["receipt"] for o in outcomes])
    assert len(result.altered) == 1 and result.altered[0]["fields"] == [field]
    assert result.altered[0]["receipt"] == outcomes[1]["receipt"]
    assert not result.missing and not result.unclaimed


def test_item6_forged_claims_and_receipts_are_reported_invalid():
    w, _, outcomes, claims = claimed_run()
    forged = copy.deepcopy(claims[0])
    forged["body"]["decision"] = "rejected"
    edited = copy.deepcopy(outcomes[1]["receipt"])
    edited["body"]["after_hash"] = "0" * 64
    result = ta.reconcile([forged] + claims[1:], [outcomes[0]["receipt"], edited, outcomes[2]["receipt"]])
    assert [i["kind"] for i in result.invalid] == ["claim", "receipt"]
    assert [m["claim"] for m in result.missing] == [claims[1]]  # its only Receipt was the edited one
    assert [u["receipt"] for u in result.unclaimed] == [outcomes[0]["receipt"]]
    # A Receipt signed by a key the site never published is invalid too.
    w.directory.register(w.site_id, w.site_key.public_key_hex, role="site")
    fake = _resigned(w.rogue, w.site_id, outcomes[0]["receipt"], site_key=w.rogue.public_key_hex)
    result = ta.reconcile(claims[:1], [fake["receipt"]], directory=w.directory)
    assert result.invalid and result.missing


# --- Item 11: revocation and Stop All reach every gateway -----------------------

@pytest.mark.parametrize("kind", ["stop_all", "revocation"])
def test_item11_every_gateway_refuses_the_very_next_request(kind):
    from benchmark import NOW, PAYLOAD, RESOURCE, propagation_world
    directory, principal, pid, gateways = propagation_world(4)
    pending = []
    for gateway, agent, mandate in gateways:
        chain = [ta.record_id(mandate)]
        first = ta.make_request(agent, chain, "edit", RESOURCE, NOW, PAYLOAD, PAYLOAD)
        assert gateway.submit(first, [mandate], content=PAYLOAD)["receipt"]["body"]["decision"] == "committed"
        pending.append((gateway, mandate, ta.make_request(agent, chain, "edit", RESOURCE, NOW, PAYLOAD, PAYLOAD)))
    if kind == "stop_all":
        assert directory.publish_stop(ta.issue_stop_all(principal, pid, NOW), NOW)
        expected = "Stop All"
    else:
        for _, _, mandate in gateways:
            assert directory.publish_revocation(ta.issue_revocation(principal, pid, ta.record_id(mandate), NOW), NOW)
        expected = "revoked"
    for gateway, mandate, req in pending:  # nothing is refreshed or re-sent in between
        out = gateway.submit(req, [mandate], content=PAYLOAD)
        assert refused(out, expected)
        assert gateway.store[RESOURCE] == PAYLOAD
        assert ta.verify_evidence(ta.evidence_bundle(req, out, [mandate]), directory).status == ta.VALID


def test_item11_benchmark_reports_refusal_on_the_next_request():
    from benchmark import measure_propagation
    for kind in ("stop_all", "revocation"):
        row = measure_propagation(3, kind)
        assert row["all_refused_next_request"] and row["gateways"] == 3
        assert [r["requests_until_refusal"] for r in row["per_gateway"]] == [1, 1, 1]
        assert row["ms_until_every_gateway_refused"] >= row["publish_ms"] >= 0
    with pytest.raises(ValueError):
        measure_propagation(1, "email")


# --- Item 24: signed conformance report ----------------------------------------

def report_fixture(tmp_path, result="PASSED"):
    import shutil
    import conformance_report as cr
    here = Path(__file__).resolve().parent
    for name in ("tip_agentic.py", "conformance_report.py"):
        shutil.copy(here / name, tmp_path / name)
    results = {"passed": ["test_conformance.py::test_item6_clean_run_matches_every_claim_to_its_receipt"],
               "failed": [] if result == "PASSED" else ["test_conformance.py::test_x"],
               "skipped": [], "deselected": list(cr.DEFAULT_DESELECT),
               "exit_code": 0 if result == "PASSED" else 1, "argv": ["python", "-m", "pytest"]}
    signer = ta.Signer.generate()
    statement = cr.build_statement(results, base_dir=tmp_path, timestamp="2026-11-19T00:00:00Z")
    return cr, signer, statement, cr.sign_statement(statement, signer)


def test_item24_report_is_an_in_toto_statement_in_a_signed_envelope(tmp_path):
    import base64
    cr, signer, statement, envelope = report_fixture(tmp_path)
    assert set(envelope) == {"payloadType", "payload", "signatures"}
    assert envelope["payloadType"] == "application/vnd.in-toto+json"
    decoded = json.loads(base64.b64decode(envelope["payload"]))
    assert decoded == statement
    assert decoded["_type"] == "https://in-toto.io/Statement/v1"
    assert decoded["predicateType"] == "https://in-toto.io/attestation/test-result/v0.1"
    assert [s["name"] for s in decoded["subject"]] == ["conformance_report.py", "tip_agentic.py"]
    assert set(decoded["subject"][1]["digest"]) == {"sha256", "shake256"}
    p = decoded["predicate"]
    assert p["result"] == "PASSED" and p["failedTests"] == [] and p["passedTests"]
    assert {"python", "pytest", "cryptography"} <= set(p["toolVersions"]) and p["timestamp"]
    assert cr.pae("t", b"ab") == b"DSSEv1 1 t 2 ab"  # DSSE pre-authentication encoding
    verdict = cr.verify_report(envelope, signer.public_key_hex, tmp_path)
    assert verdict.status == ta.VALID and verdict.answers["result"] == "PASSED"


def test_item24_edited_payload_or_another_key_fails(tmp_path):
    import base64
    cr, signer, statement, envelope = report_fixture(tmp_path, result="FAILED")
    assert cr.verify_report(envelope, signer.public_key_hex, tmp_path).answers["result"] == "FAILED"
    edited = copy.deepcopy(statement)
    edited["predicate"].update(result="PASSED", failedTests=[])
    forged = dict(envelope, payload=base64.b64encode(ta.canonical_json(edited).encode()).decode())
    verdict = cr.verify_report(forged, signer.public_key_hex, tmp_path)
    assert verdict.status == ta.INVALID and "signature" in verdict.reasons[0]
    other = ta.Signer.generate()
    assert cr.verify_report(envelope, other.public_key_hex, tmp_path).status == ta.INVALID
    resigned = cr.sign_statement(edited, other)  # validly signed, but not by the trusted key
    assert cr.verify_report(resigned, signer.public_key_hex, tmp_path).status == ta.INVALID
    assert cr.verify_report({"payloadType": "text/plain"}, signer.public_key_hex, tmp_path).status == ta.INVALID


def test_item24_code_changed_after_signing_fails_the_subject_check(tmp_path):
    cr, signer, statement, envelope = report_fixture(tmp_path)
    target = tmp_path / "tip_agentic.py"
    target.write_text(target.read_text() + "\n# changed after the report was signed\n")
    verdict = cr.verify_report(envelope, signer.public_key_hex, tmp_path)
    assert verdict.status == ta.INVALID and "changed after the report was signed" in verdict.reasons[0]
    target.unlink()
    assert "missing" in cr.verify_report(envelope, signer.public_key_hex, tmp_path).reasons[0]


def test_item24_subject_names_cannot_leave_the_directory(tmp_path):
    cr, signer, statement, _ = report_fixture(tmp_path)
    statement["subject"][0]["name"] = "../tip_agentic.py"
    verdict = cr.verify_report(cr.sign_statement(statement, signer), signer.public_key_hex, tmp_path)
    assert verdict.status == ta.INVALID and "malformed subject" in verdict.reasons[0]


def test_item24_runner_records_passed_failed_and_deselected_test_names(tmp_path):
    import conformance_report as cr
    (tmp_path / "test_tiny.py").write_text(
        "def test_ok():\n    pass\n\ndef test_broken():\n    assert False\n\ndef test_left_out():\n    pass\n")
    results = cr.run_tests(["test_tiny.py"], deselect=["test_tiny.py::test_left_out"], cwd=tmp_path)
    assert results["passed"] == ["test_tiny.py::test_ok"]
    assert results["failed"] == ["test_tiny.py::test_broken"]
    assert results["deselected"] == ["test_tiny.py::test_left_out"] and results["exit_code"] == 1
    signer = ta.Signer.generate()
    statement = cr.build_statement(results, ["test_tiny.py"], tmp_path)
    assert statement["predicate"]["result"] == "FAILED"
    assert cr.verify_report(cr.sign_statement(statement, signer), signer.public_key_hex, tmp_path).status == ta.VALID


# --- Items 25 and 26: output and input fingerprints -----------------------------

AI = ta.IPTC_DIGITAL_SOURCE_TYPE + "trainedAlgorithmicMedia"
COMPOSITE = ta.IPTC_DIGITAL_SOURCE_TYPE + "compositeWithTrainedAlgorithmicMedia"
SOURCE_A, SOURCE_B = b"synthetic source document A", b"synthetic source document B"


def write_output(w, index, content=None, **kw):
    agent = ta.Signer.generate()
    mandate = output_mandate(w, agent)
    content = content or f"synthetic summary {index}".encode()
    req = ta.make_request(agent, [ta.record_id(mandate)], "create", OUTPUTS + str(index), w.now,
                          content=content, **kw)
    out = w.gw.submit(req, [mandate], content=content)
    return req, out, [mandate], content


def test_item25_receipt_records_output_hash_source_type_and_origin_code():
    w = World()
    req, out, chain, content = write_output(w, 1, digital_source_type=AI)
    rb = out["receipt"]["body"]
    assert rb["decision"] == "committed", rb["reason"]
    assert rb["output_hash"] == rb["after_hash"] == ta.content_hash(content)
    assert (rb["digital_source_type"], rb["origin_code"]) == (AI, "AG")
    assert ta.verify_evidence(ta.evidence_bundle(req, out, chain), w.directory).status == ta.VALID
    _, out2, _, _ = write_output(w, 2, digital_source_type=COMPOSITE)
    assert out2["receipt"]["body"]["origin_code"] == "MX"
    _, out3, _, _ = write_output(w, 3, origin_code="AA")  # AI-assisted edit: no IPTC term mapped
    assert "digital_source_type" not in out3["receipt"]["body"] and out3["receipt"]["body"]["origin_code"] == "AA"
    # Plain writes still get an output hash; reads and refusals do not.
    assert w.submit(w.edit())["receipt"]["body"]["output_hash"] == ta.content_hash(b"balance=+100")
    assert "output_hash" not in w.gw.submit(ta.make_request(w.agent, [w.root_id], "read", PLAN, w.now),
                                            [w.root])["receipt"]["body"]


@pytest.mark.parametrize("declared,reason", [
    ({"digital_source_type": AI, "origin_code": "AA"}, "does not match the digital source type"),
    ({"digital_source_type": ta.IPTC_DIGITAL_SOURCE_TYPE + "madeUp"}, "unknown digital source type"),
    ({"origin_code": "XX"}, "unknown origin code")])
def test_item25_inconsistent_or_unknown_origin_declarations_are_refused(declared, reason):
    w = World()
    _, out, _, _ = write_output(w, 1, **declared)
    assert refused(out, reason)
    assert OUTPUTS + "1" not in w.gw.store


def test_item25_which_action_made_finds_the_producing_receipt():
    w = World()
    first_req, first, _, content = write_output(w, 1, digital_source_type=AI)
    write_output(w, 2)
    edit = w.edit(content=b"balance=+7")
    assert w.submit(edit, content=b"balance=+7")["receipt"]["body"]["decision"] == "committed"
    found = ta.which_action_made(ta.content_hash(content), w.gw)
    assert found == first["receipt"] and found["body"]["request"] == ta.record_id(first_req)
    assert ta.which_action_made(ta.content_hash(b"balance=+7"), w.gw)["body"]["request"] == ta.record_id(edit)
    assert ta.which_action_made(ta.content_hash(b"never written"), w.gw) is None
    _, again, _, _ = write_output(w, 1, content=content)  # refused (exists): never a producer
    assert again["receipt"]["body"]["decision"] == "rejected"
    assert ta.which_action_made(ta.content_hash(content), w.gw) == first["receipt"]
    # A refusal records the content it found; that does not make it the producer.
    seeded = ta.content_hash(b"balance=0")  # put in the store directly, by no action
    w.gw.store[DOCS + "seeded"] = b"balance=0"
    refusal = w.gw.submit(ta.make_request(w.sub, [w.root_id, w.child_id], "edit", DOCS + "seeded", w.now,
                                          content=b"y", base=b"balance=0"), [w.root, w.child], (), b"y")
    assert refused(refusal, "outside the delegated scope") and refusal["receipt"]["body"]["after_hash"] == seeded
    assert ta.which_action_made(seeded, w.gw) is None
    forged = copy.deepcopy(w.gw.receipts)
    forged[0]["body"]["output_hash"] = ta.content_hash(b"claimed by a forger")
    assert ta.which_action_made(ta.content_hash(b"claimed by a forger"), forged) is None
    # With the directory, only Receipts under the site's published key count.
    w.directory.register(w.site_id, w.site_key.public_key_hex, role="site")
    rogue = _resigned(w.rogue, w.site_id, first["receipt"], site_key=w.rogue.public_key_hex)["receipt"]
    assert ta.which_action_made(ta.content_hash(content), [rogue]) == rogue
    assert ta.which_action_made(ta.content_hash(content), [rogue], w.directory) is None


def test_item26_request_ingredients_are_recorded_in_the_receipt():
    w = World()
    used = [ta.ingredient(SOURCE_A), ta.ingredient(SOURCE_B, "componentOf")]
    req, out, chain, _ = write_output(w, 1, ingredients=used, digital_source_type=AI)
    rb = out["receipt"]["body"]
    assert rb["decision"] == "committed" and rb["ingredients"] == used == req["body"]["ingredients"]
    assert used[0] == {"alg": "SHAKE-256", "hash": ta.content_hash(SOURCE_A), "relationship": "inputTo"}
    assert ta.verify_evidence(ta.evidence_bundle(req, out, chain), w.directory).status == ta.VALID


@pytest.mark.parametrize("bad", ["sha256-alg", "short-hash", "relationship", "duplicate", "extra-field"])
def test_item26_malformed_ingredients_are_refused(bad):
    w = World()
    item = ta.ingredient(SOURCE_A)
    items = {"sha256-alg": [{**item, "alg": "SHA-256"}], "short-hash": [{**item, "hash": "ab"}],
             "relationship": [{**item, "relationship": "usedBy"}], "duplicate": [item, dict(item)],
             "extra-field": [{**item, "note": "x"}]}[bad]
    _, out, _, _ = write_output(w, 1, ingredients=items)
    assert refused(out, "malformed ingredients")
    with pytest.raises(ValueError):
        ta.ingredient(SOURCE_A, "usedBy")


def test_item26_provenance_fields_only_on_writes():
    w = World()
    req = ta.make_request(w.agent, [w.root_id], "read", PLAN, w.now, ingredients=[ta.ingredient(SOURCE_A)])
    assert refused(w.gw.submit(req, [w.root]), "only on actions that write content")


@pytest.mark.parametrize("change", ["ingredients", "output_hash", "digital_source_type", "origin_code"])
def test_item26_verifier_rejects_a_receipt_that_misstates_inputs_or_output(change):
    w = World()
    req, out, chain, _ = write_output(w, 1, ingredients=[ta.ingredient(SOURCE_A)], digital_source_type=AI)
    value = {"ingredients": [ta.ingredient(SOURCE_B)], "output_hash": ta.content_hash(b"other"),
             "digital_source_type": COMPOSITE, "origin_code": "OH"}[change]
    fake = _resigned(w.site_key, w.site_id, out["receipt"], log_index=0, **{change: value})
    verdict = ta.verify_evidence(ta.evidence_bundle(req, fake, chain), w.directory)
    assert verdict.status == ta.INVALID, verdict.reasons
    assert ("ingredients" if change == "ingredients" else
            "output hash" if change == "output_hash" else "Origin Code") in verdict.reasons[0]


# --- Shared limits across sites, with escrow leases for outages ----------------

class LedgerWorld:
    """One principal budget counted by one ledger, used by gateways at two sites."""

    def __init__(self, budget_outage="closed"):
        from shared_ledger import LedgerLink, SharedLimitLedger
        self.w = w = World()
        key = ta.Signer.generate()
        self.ledger_id = ta.tip_id("IN", key.public_key_hex)
        w.directory.register(self.ledger_id, key.public_key_hex)
        self.ledger = SharedLimitLedger(key, self.ledger_id, lambda: w.now)
        self.links, self.gws = [], []
        for i in range(2):
            site = ta.Signer.generate() if i else w.site_key
            site_id = ta.tip_id("IN", site.public_key_hex)
            w.directory.register(site_id, site.public_key_hex)
            link = LedgerLink(self.ledger, site_id)
            self.links.append(link)
            self.gws.append(ta.SiteGateway(site, site_id, w.directory, lambda: w.now, shared_ledger=link,
                                           budget_outage=budget_outage))
        self.root = ta.issue_delegation(w.principal, w.principal_id, w.agent.public_key_hex,
            ta.make_scope(["create"], [PAYMENTS]), w.now - 1, w.now + 10 * HOUR_MS, budget=BUDGET)
        self.limit = ta.shared_limit_id(w.principal_id, "budget", BUDGET["id"])
        self.ledger.ensure_limit(self.limit, BUDGET["total"], BUDGET["unit"])  # set up by the principal
        self.count = 0

    def pay(self, site, amount):
        self.count += 1
        payload = ta.canonical_json({"amount": amount, "unit": BUDGET["unit"]}).encode()
        req = ta.make_request(self.w.agent, [ta.record_id(self.root)], "create", PAYMENTS + str(self.count),
                              self.w.now, content=payload, spend={"amount": amount, "unit": BUDGET["unit"]})
        out = self.gws[site].submit(req, [self.root], content=payload)
        return req, out

    def decision(self, site, amount):
        return self.pay(site, amount)[1]["receipt"]["body"]["decision"]


HOUR_MS = 3_600_000


def test_shared_limit_two_sites_cannot_together_exceed_the_total():
    from shared_ledger import verify_ledger_checkpoint
    lw = LedgerWorld()
    assert lw.decision(0, 40) == lw.decision(1, 40) == "committed"
    req, out = lw.pay(0, 40)
    assert refused(out, "combined spend exceeds the principal budget (shared across sites)")
    assert out["receipt"]["body"]["budget"]["spent_before"] == 80
    assert lw.ledger.state(lw.limit)["consumed"] == 80
    assert ta.verify_evidence(ta.evidence_bundle(req, out, [lw.root]), lw.w.directory).status == ta.VALID
    req, out = lw.pay(1, 20)
    assert out["receipt"]["body"]["shared_limit"] == [{"kind": "budget", "mode": "ledger", "ledger": lw.ledger_id}]
    assert ta.verify_evidence(ta.evidence_bundle(req, out, [lw.root]), lw.w.directory).status == ta.VALID
    checkpoint = lw.ledger.checkpoint(lw.limit)
    assert checkpoint["body"]["consumed"] == 100 and verify_ledger_checkpoint(checkpoint, lw.w.directory).status == ta.VALID
    tampered = copy.deepcopy(checkpoint)
    tampered["body"]["consumed"] = 10
    assert verify_ledger_checkpoint(tampered, lw.w.directory).status == ta.INVALID
    # Control: the same two sites with their own counters each allow 80.
    plain = LedgerWorld()
    for gw in plain.gws:
        gw.shared_ledger = None
    assert [plain.decision(s, 40) for s in (0, 0, 1, 1)] == ["committed"] * 4  # 160 of a 100 budget


def test_shared_limit_offline_site_spends_only_its_lease():
    from tip_agentic import LedgerUnavailable
    lw = LedgerWorld()
    lw.gws[1].take_lease(lw.w.principal_id, "budget", BUDGET["id"], 30, lw.w.now + HOUR_MS)
    assert lw.ledger.state(lw.limit)["available"] == 70
    lw.links[1].online = False
    req, out = lw.pay(1, 20)
    assert out["receipt"]["body"]["decision"] == "committed"
    assert out["receipt"]["body"]["shared_limit"][0]["mode"] == "lease"
    assert ta.verify_evidence(ta.evidence_bundle(req, out, [lw.root]), lw.w.directory).status == ta.VALID
    assert refused(lw.pay(1, 20)[1], "would exceed this site's lease while the limit service is unavailable")
    assert lw.decision(1, 10) == "committed"  # exactly the lease
    lw.links[0].online = False
    with pytest.raises(LedgerUnavailable):  # no new leases during an outage
        lw.gws[0].take_lease(lw.w.principal_id, "budget", BUDGET["id"], 10, lw.w.now + HOUR_MS)
    lw.links[0].online = True
    # The connected site can use only what is not leased out.
    assert lw.decision(0, 60) == "committed"
    assert refused(lw.pay(0, 20)[1], "shared across sites")
    lw.links[1].online = True
    assert lw.gws[1].settle_leases(expired_only=False) == 0
    state = lw.ledger.state(lw.limit)
    assert (state["consumed"], state["leased"], state["available"]) == (90, 0, 10)


def test_shared_limit_leases_expire_and_return_unused_units():
    lw = LedgerWorld()
    T = lw.w.now
    lw.gws[1].take_lease(lw.w.principal_id, "budget", BUDGET["id"], 30, T + 1000)
    lw.links[1].online = False
    assert lw.decision(1, 10) == "committed"
    lw.w.now = T + 1000  # lease expired by the site's clock
    assert refused(lw.pay(1, 5)[1], "limit service unavailable")
    assert lw.ledger.state(lw.limit)["leased"] == 30  # unsettled: still held, never assumed unused
    lw.links[1].online = True
    assert lw.decision(1, 5) == "committed"  # reconnecting settles the expired lease first
    state = lw.ledger.state(lw.limit)
    assert (state["consumed"], state["leased"], state["available"]) == (15, 0, 85)
    assert lw.gws[1].leases == {}


def test_shared_limit_personal_data_fails_closed_without_the_ledger():
    from shared_ledger import LedgerLink, SharedLimitLedger
    from test_privacy_convergence import PATIENTS, Ward
    ward = Ward()
    key = ta.Signer.generate()
    ledger_id = ta.tip_id("IN", key.public_key_hex)
    ward.directory.register(ledger_id, key.public_key_hex)
    ledger = SharedLimitLedger(key, ledger_id, lambda: ward.now)
    link = ward.gw.shared_ledger = LedgerLink(ledger, ward.site_id)
    other_key = ta.Signer.generate()
    other_id = ta.tip_id("IN", other_key.public_key_hex)
    ward.directory.register(other_id, other_key.public_key_hex)
    other = ta.SiteGateway(other_key, other_id, ward.directory, lambda: ward.now,
                           shared_ledger=LedgerLink(ledger, other_id))
    other.store, other.subject_of = dict(ward.gw.store), dict(ward.gw.subject_of)
    # The same patient read at two sites counts once; four patients fill the limit.
    assert ward.read(0, 1)[1]["receipt"]["body"]["exposure"]["subjects_after"] == 1
    for agent, patient in ((1, 1), (1, 2), (2, 3), (2, 4)):
        mandate = ward.mandates[agent]
        req = ta.make_request(ward.agents[agent], [ta.record_id(mandate)], "read",
                              f"{PATIENTS}p{patient}/summary", ward.now, purpose="claim-preparation")
        assert other.submit(req, [mandate])["receipt"]["body"]["decision"] == "committed"
    assert refused(ward.read(0, 5)[1], "data-subject limit (shared across sites)")
    assert ward.read(0, 1, doc="bill")[1]["receipt"]["body"]["decision"] == "committed"  # already counted
    link.online = False
    req, out = ward.read(0, 1)  # even a patient already counted: the site cannot check
    assert refused(out, "limit service unavailable")
    assert ta.verify_evidence(ta.evidence_bundle(req, out, [ward.mandates[0]]), ward.directory).status == ta.VALID


@pytest.mark.parametrize("outage", ["closed", "open"])
def test_shared_limit_money_budget_outage_mode_is_configurable(outage):
    lw = LedgerWorld(budget_outage=outage)
    lw.links[0].online = False
    req, out = lw.pay(0, 40)
    if outage == "closed":
        assert refused(out, "limit service unavailable")
    else:
        body = out["receipt"]["body"]
        assert body["decision"] == "committed"
        assert body["shared_limit"][0]["mode"] == "fail-open"
        assert lw.gws[0]._budget_spend[(lw.w.principal_id, BUDGET["id"])] == 40  # local counter only
    assert ta.verify_evidence(ta.evidence_bundle(req, out, [lw.root]), lw.w.directory).status == ta.VALID
    with pytest.raises(ValueError):
        ta.SiteGateway(lw.w.site_key, lw.w.site_id, lw.w.directory, lambda: lw.w.now, budget_outage="maybe")


def test_shared_limit_refused_or_released_reservations_consume_nothing():
    from tip_agentic import LimitExceeded
    lw = LedgerWorld()
    assert lw.decision(0, 60) == "committed"
    start = lw.ledger.state(lw.limit)
    with pytest.raises(LimitExceeded):
        lw.ledger.reserve(lw.limit, 41)
    assert lw.ledger.state(lw.limit)["reserved"] == start["reserved"]
    token = lw.ledger.reserve(lw.limit, 40)["token"]
    lw.ledger.release(token)
    with pytest.raises(ValueError):
        lw.ledger.commit(token)  # a released reservation cannot be spent later
    after = lw.ledger.state(lw.limit)
    assert (after["reserved"], after["consumed"]) == (start["reserved"], start["consumed"]) == (0, 60)
    # A gateway refusal and an unacknowledged action both give their hold back.
    assert refused(lw.pay(0, 41)[1], "shared across sites")
    lw.gws[0].evidence_sink = lambda outcome: False
    with pytest.raises(ConnectionError):
        lw.pay(0, 40)
    after = lw.ledger.state(lw.limit)
    assert (after["reserved"], after["consumed"]) == (0, 60)
    lw.gws[0].evidence_sink = None
    assert lw.decision(0, 40) == "committed"


def test_shared_limit_root_mandate_cannot_reset_the_ledger_total():
    lw = LedgerWorld()
    assert lw.decision(0, 10) == "committed"
    lw.root = ta.issue_delegation(lw.w.principal, lw.w.principal_id, lw.w.agent.public_key_hex,
        ta.make_scope(["create"], [PAYMENTS]), lw.w.now - 1, lw.w.now + 1000, budget={**BUDGET, "total": 500})
    assert refused(lw.pay(1, 10)[1], "conflicts with the established principal budget")


def test_shared_limit_one_subject_held_at_two_sites_at_once_counts_once():
    lw = LedgerWorld()
    limit = ta.shared_limit_id(lw.w.principal_id, "exposure", "batch")
    lw.ledger.ensure_limit(limit, 2, "data-subjects:claims")
    first = lw.ledger.reserve(limit, 1, "student-a")   # two sites, same new student, in flight together
    second = lw.ledger.reserve(limit, 1, "student-a")
    assert first["amount"] == second["amount"] == 1     # held twice while unknown: never under-counted
    lw.ledger.commit(first["token"])
    lw.ledger.commit(second["token"])
    assert lw.ledger.state(limit)["consumed"] == 1 and lw.ledger.state(limit)["reserved"] == 0


def test_shared_limit_hold_is_given_back_when_a_later_check_refuses():
    lw = LedgerWorld()
    exposure = {"id": "payees", "purpose": "pay-suppliers", "max_subjects": 1}
    lw.root = ta.issue_delegation(lw.w.principal, lw.w.principal_id, lw.w.agent.public_key_hex,
        ta.make_scope(["create"], [PAYMENTS]), lw.w.now - 1, lw.w.now + 1000, budget=BUDGET, exposure=exposure)
    for n, payee in ((1, "payee-a"), (2, "payee-b")):
        lw.gws[0].subject_of[PAYMENTS + str(n)] = payee
    payload = ta.canonical_json({"amount": 10, "unit": BUDGET["unit"]}).encode()
    decisions = []
    for n in (1, 2):
        req = ta.make_request(lw.w.agent, [ta.record_id(lw.root)], "create", PAYMENTS + str(n), lw.w.now,
            content=payload, spend={"amount": 10, "unit": BUDGET["unit"]}, purpose="pay-suppliers")
        decisions.append(lw.gws[0].submit(req, [lw.root], content=payload))
    assert decisions[0]["receipt"]["body"]["decision"] == "committed"
    assert refused(decisions[1], "data-subject limit")  # refused after the budget was held
    state = lw.ledger.state(lw.limit)
    assert (state["reserved"], state["consumed"]) == (0, 10)


# --- Retention by jurisdiction (configurable examples, not legal advice) -------

RECORDS = "https://site.example/docs/records/"


def retention_world(log_retention=()):
    from assurance import EncryptedRecordStore
    w = World()
    w.gw = ta.SiteGateway(w.site_key, w.site_id, w.directory, lambda: w.now, log_retention=log_retention)
    w.gw.store = EncryptedRecordStore()
    grant = ta.issue_delegation(w.principal, w.principal_id, w.agent.public_key_hex,
        ta.make_scope(["create", "edit", "delete", "read"], [DOCS]), w.now - 1, w.now + 20 * 365 * 24 * HOUR_MS)
    return w, grant


def keep(w, grant, name, content, retention=None):
    req = ta.make_request(w.agent, [ta.record_id(grant)], "create", RECORDS + name, w.now, content=content,
                          retention=retention)
    return req, w.gw.submit(req, [grant], content=content)


def erase(w, grant, name, base):
    req = ta.make_request(w.agent, [ta.record_id(grant)], "delete", RECORDS + name, w.now, base=base)
    return req, w.gw.submit(req, [grant])


def test_retention_profiles_are_labeled_examples_with_their_basis():
    for profile in ta.RETENTION_PROFILES.values():
        assert profile.example and profile.basis
    p = ta.RETENTION_PROFILES
    assert p["eu-ai-act-high-risk-logs"].min_months == 6 and p["eu-ai-act-high-risk-logs"].applies_to == ("logs",)
    assert p["hipaa-documentation"].min_months == 72
    dpdp = p["india-dpdp-rules-2025"]
    assert dpdp.min_months == 12 and dpdp.applies_from == 1_810_146_600_000  # 13 May 2027, 00:00 IST
    assert p["ferpa-record-of-disclosures"].with_record
    assert ta.add_months(1_800_000_000_000, 72) == 1_989_388_800_000  # 15 Jan 2033 08:00 UTC, calendar exact


def test_retention_content_is_kept_until_retain_until_then_erasure_leaves_the_log_verifiable():
    from assurance import verify_run
    w, grant = retention_world()
    until = ta.add_months(w.now, 72)
    note = b"synthetic policy document; no real patient"
    req, out = keep(w, grant, "policy", note, {"profile": "hipaa-documentation", "retain_until": until})
    assert out["receipt"]["body"]["decision"] == "committed"
    assert out["receipt"]["body"]["retention"] == {"profile": "hipaa-documentation", "retain_until": until}
    receipts = [out["receipt"]]
    early_req, early = erase(w, grant, "policy", note)
    assert refused(early, f"retained until {until} under hipaa-documentation")  # signed refusal
    assert w.gw.store[RECORDS + "policy"] == note
    receipts.append(early["receipt"])
    w.now = until
    late_req, late = erase(w, grant, "policy", note)
    assert late["receipt"]["body"]["decision"] == "committed"
    receipts.append(late["receipt"])
    assert not w.gw.store.has_key(RECORDS + "policy") and RECORDS + "policy" not in w.gw.retention
    assert verify_run(receipts, late["checkpoint"], w.directory).status == ta.VALID
    for r, o in ((req, out), (early_req, early), (late_req, late)):
        assert ta.verify_evidence(ta.evidence_bundle(r, o, [grant]), w.directory).status == ta.VALID


@pytest.mark.parametrize("retention,reason", [
    ({"profile": "hipaa-documentation", "retain_until": 0}, "earlier than the profile minimum"),
    ({"profile": "eu-ai-act-high-risk-logs", "retain_until": 2**52}, "unknown content retention profile"),
    ({"profile": "made-up", "retain_until": 2**52}, "unknown content retention profile"),
    ({"profile": "hipaa-documentation"}, "malformed retention")])
def test_retention_bad_or_too_short_retention_is_refused(retention, reason):
    w, grant = retention_world()
    assert refused(keep(w, grant, "x", b"synthetic", retention)[1], reason)


def test_retention_cannot_be_shortened_by_a_later_edit():
    w, grant = retention_world()
    long = ta.add_months(w.now, 80)
    keep(w, grant, "doc", b"v1", {"profile": "hipaa-documentation", "retain_until": long})
    req = ta.make_request(w.agent, [ta.record_id(grant)], "edit", RECORDS + "doc", w.now, content=b"v2", base=b"v1",
                          retention={"profile": "hipaa-documentation", "retain_until": ta.add_months(w.now, 72)})
    assert refused(w.gw.submit(req, [grant], content=b"v2"), "retention cannot be shortened")


def test_retention_dpdp_floor_applies_only_from_commencement():
    w, grant = retention_world()
    dpdp = ta.RETENTION_PROFILES["india-dpdp-rules-2025"]
    assert w.now < dpdp.applies_from
    out = keep(w, grant, "before", b"synthetic", {"profile": dpdp.name, "retain_until": w.now})[1]
    assert out["receipt"]["body"]["decision"] == "committed"  # no floor before 13 May 2027
    w.now = dpdp.applies_from + 1000
    assert refused(keep(w, grant, "after", b"synthetic", {"profile": dpdp.name, "retain_until": w.now})[1],
                   "earlier than the profile minimum")


@pytest.mark.parametrize("profile", ["eu-ai-act-high-risk-logs", "india-dpdp-rules-2025"])
def test_retention_logs_cannot_be_purged_before_their_minimum(profile):
    w, grant = retention_world(log_retention=[profile])
    w.now = ta.RETENTION_PROFILES["india-dpdp-rules-2025"].applies_from + 1000  # both profiles in force
    bundles = []
    for i in range(3):
        req, out = keep(w, grant, f"r{i}", b"synthetic")
        bundles.append(ta.evidence_bundle(req, out, [grant]))
    root = w.gw.log.root
    months = ta.RETENTION_PROFILES[profile].min_months
    w.now = ta.add_months(w.now, months) - 1
    with pytest.raises(ta.RetentionError, match=profile):
        w.gw.purge_receipts(2)
    assert all("body" in r for r in w.gw.receipts)  # nothing dropped
    w.now += 1
    assert w.gw.purge_receipts(2) == 2
    assert [("purged" in r) for r in w.gw.receipts] == [True, True, False]
    assert w.gw.log.root == root and len(w.gw.log) == 3  # the log itself is unchanged
    for bundle in bundles:  # Receipts already handed out still verify
        assert ta.verify_evidence(bundle, w.directory).status == ta.VALID


def test_retention_disclosure_log_is_kept_while_the_record_exists():
    w, grant = retention_world(log_retention=["ferpa-record-of-disclosures"])
    keep(w, grant, "transcript", b"synthetic transcript")
    read = ta.make_request(w.agent, [ta.record_id(grant)], "read", RECORDS + "transcript", w.now)
    assert w.gw.submit(read, [grant])["receipt"]["body"]["decision"] == "committed"
    w.now += 10 * 365 * 24 * HOUR_MS
    with pytest.raises(ta.RetentionError, match="while its record exists"):
        w.gw.purge_receipts(2)
    erase(w, grant, "transcript", b"synthetic transcript")
    assert w.gw.purge_receipts(2) == 2  # the record is gone; its disclosure log may go too


def test_retention_unknown_log_profile_is_refused():
    w = World()
    for bad in (["made-up"], ["hipaa-documentation"]):
        with pytest.raises(ValueError):
            ta.SiteGateway(w.site_key, w.site_id, w.directory, lambda: w.now, log_retention=bad)


def test_retention_verifier_rejects_a_receipt_that_changes_the_retention():
    w, grant = retention_world()
    req, out = keep(w, grant, "doc", b"synthetic", {"profile": "hipaa-documentation",
                                                    "retain_until": ta.add_months(w.now, 72)})
    fake = _resigned(w.site_key, w.site_id, out["receipt"], log_index=0,
                     retention={"profile": "hipaa-documentation", "retain_until": w.now})
    verdict = ta.verify_evidence(ta.evidence_bundle(req, fake, [grant]), w.directory)
    assert verdict.status == ta.INVALID and "retention" in verdict.reasons[0]


def test_retention_log_floor_does_not_reach_back_before_commencement():
    w, grant = retention_world(log_retention=["india-dpdp-rules-2025"])
    keep(w, grant, "early", b"synthetic")  # logged in January 2027, before 13 May 2027
    assert w.gw.purge_receipts(1) == 1


# --- Post-quantum encryption of stored content (ML-KEM-768 + HKDF + AES-GCM) ---

def test_pq_seal_round_trip_and_header():
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
    recipient = MLKEM768PrivateKey.generate()
    public = recipient.public_key().public_bytes_raw()
    secret = b"synthetic student record S01, grade D"
    env = ta.pq_seal(public, secret, "site|record")
    assert (env["kem_alg"], env["kdf"], env["aead"]) == ("ML-KEM-768", "HKDF-SHA256", "AES-256-GCM")
    assert len(bytes.fromhex(env["kem_ciphertext"])) == 1088 and env["key_id"] == ta.kem_key_id(public)
    assert secret.hex() not in ta.canonical_json(env)
    assert ta.pq_open(recipient, env, "site|record") == secret
    assert ta.pq_seal(public, secret, "site|record")["ciphertext"] != env["ciphertext"]  # fresh KEM each time


def test_pq_wrong_recipient_key_fails():
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
    recipient, other = MLKEM768PrivateKey.generate(), MLKEM768PrivateKey.generate()
    env = ta.pq_seal(recipient.public_key().public_bytes_raw(), b"synthetic", "ctx")
    with pytest.raises(ValueError, match="different recipient"):
        ta.pq_open(other, env, "ctx")
    relabeled = dict(env, key_id=ta.kem_key_id(other.public_key().public_bytes_raw()))
    with pytest.raises(InvalidTag):  # ML-KEM implicit rejection: wrong secret, tag fails
        ta.pq_open(other, relabeled, "ctx")


@pytest.mark.parametrize("part", ["ciphertext", "kem_ciphertext", "nonce", "context"])
def test_pq_tampered_envelope_fails(part):
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
    recipient = MLKEM768PrivateKey.generate()
    env = ta.pq_seal(recipient.public_key().public_bytes_raw(), b"synthetic grade", "ctx")
    if part == "context":
        with pytest.raises(ValueError, match="different context"):
            ta.pq_open(recipient, env, "another record")
        return
    raw = bytearray(bytes.fromhex(env[part]))
    raw[0] ^= 1
    with pytest.raises(InvalidTag):
        ta.pq_open(recipient, dict(env, **{part: raw.hex()}), "ctx")


def test_pq_gateway_receipt_names_the_ciphertext_never_the_plaintext():
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
    archive = MLKEM768PrivateKey.generate()
    w = World()
    w.gw = ta.SiteGateway(w.site_key, w.site_id, w.directory, lambda: w.now,
                          seal_for=archive.public_key().public_bytes_raw())
    secret = b"synthetic-secret-marksheet-7731"
    req, out, chain, _ = write_output(w, 1, content=secret)
    rb = out["receipt"]["body"]
    assert rb["decision"] == "committed"
    env = w.gw.sealed[OUTPUTS + "1"]
    assert rb["sealed"] == {"kem_alg": "ML-KEM-768", "kdf": "HKDF-SHA256", "aead": "AES-256-GCM",
                            "key_id": env["key_id"], "ciphertext_hash": ta.envelope_hash(env)}
    logged = ta.canonical_json(out)
    assert secret.decode() not in logged and secret.hex() not in logged
    assert ta.check_sealed(out["receipt"], env, archive)
    assert ta.verify_evidence(ta.evidence_bundle(req, out, chain), w.directory).status == ta.VALID
    swapped = ta.pq_seal(archive.public_key().public_bytes_raw(), b"other", env["context"])
    assert not ta.check_sealed(out["receipt"], swapped, archive)
    resealed = ta.pq_seal(archive.public_key().public_bytes_raw(), secret, env["context"])
    assert not ta.check_sealed(out["receipt"], resealed, archive)  # same bytes, not the envelope named
    fake = _resigned(w.site_key, w.site_id, out["receipt"], log_index=0, sealed={**rb["sealed"], "kem_alg": "RSA"})
    assert ta.verify_evidence(ta.evidence_bundle(req, fake, chain), w.directory).status == ta.INVALID
    with pytest.raises(ValueError):
        ta.SiteGateway(w.site_key, w.site_id, w.directory, lambda: w.now, seal_for=b"short")
