"""Executable TIP Agent Conformance Checklist items; synthetic data only.

License: TIPCL-1.0 (see ../../LICENSE.txt).
"""
import json
import math
import subprocess
from pathlib import Path

import pytest
import tip_agentic as ta
from test_tip_agentic import World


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
