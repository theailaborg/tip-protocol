"""The golden vectors (vectors/agent-records-v1.json) hold in Python, and the
same file is checked by TIP's own Node code (verify_vectors.js), so both
implementations sign and read exactly the same bytes."""

import json
import pathlib
import shutil
import subprocess

import pytest

import tip_agentic as ta

HERE = pathlib.Path(__file__).parent
VECTORS = json.loads((HERE / "vectors" / "agent-records-v1.json").read_text(encoding="utf-8"))


def test_the_file_covers_every_record_type():
    types = {r["type"] for r in VECTORS["records"]}
    assert types == {"delegation", "action", "receipt", "checkpoint", "stop_all", "resume", "revocation"}
    assert VECTORS["sig_alg"] == "ML-DSA-65" and VECTORS["hash_alg"] == "SHAKE-256"


@pytest.mark.parametrize("case", VECTORS["canonical_cases"], ids=lambda c: c["name"])
def test_canonical_form(case):
    assert ta.canonical_json(case["value"]) == case["canonical"]


@pytest.mark.parametrize("entry", VECTORS["records"], ids=lambda e: e["name"])
def test_signed_bytes_digest_id_and_signature(entry):
    body = entry["record"]["body"]
    assert ta.canonical_json(body) == entry["canonical"]
    assert ta.shake256(entry["canonical"]) == entry["digest"]
    assert ta.record_id(entry["record"]) == entry["record_id"] == entry["digest"]
    assert body["sig_alg"] == "ML-DSA-65" and body["hash_alg"] == "SHAKE-256"
    assert ta._verify_record(entry["record"], entry["key_field"])


@pytest.mark.parametrize("entry", VECTORS["merkle"], ids=lambda e: e["name"])
def test_receipts_are_in_the_checkpointed_log(entry):
    assert ta.verify_merkle_proof(entry["leaf"], entry["proof"], entry["root"])


@pytest.mark.parametrize("entry", VECTORS["negative"], ids=lambda e: e["name"])
def test_tampered_records_fail(entry):
    assert not ta._verify_record(entry["record"], entry["key_field"])


def test_values_that_cannot_be_signed_are_refused():
    with pytest.raises(TypeError):
        ta.canonical_json({"amount": 1.5})          # floats print differently across languages
    with pytest.raises(ValueError):
        ta.canonical_json({"big": 2**53})           # outside the JS safe range
    with pytest.raises(TypeError):
        ta.canonical_json({1: "non-string key"})


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_tip_node_code_reads_the_same_vectors():
    script = HERE / "verify_vectors.js"
    run = subprocess.run(["node", str(script)], capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "FAIL" not in run.stdout
