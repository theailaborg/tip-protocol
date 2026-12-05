"""The interim-profile vectors, checked in Node with TIP's own crypto
(verify_interim_vectors.js), and a tampered copy refused."""

import copy
import json
import pathlib
import shutil
import subprocess

import pytest

HERE = pathlib.Path(__file__).parent
FILE = HERE / "vectors" / "interim-v1.json"
pytestmark = pytest.mark.skipif(shutil.which("node") is None or not (HERE.parent.parent / "node_modules").is_dir(),
                                reason="needs Node.js and npm install at the repository root")


def run(path):
    return subprocess.run(["node", str(HERE / "verify_interim_vectors.js"), str(path)], capture_output=True,
                          text=True, timeout=120)


def test_node_checks_every_interim_record_and_proof():
    r = run(FILE)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "FAIL" not in r.stdout and r.stdout.strip().endswith("checks passed")
    assert "PASS  tip-live/1: and not without it" in r.stdout      # the context is required
    assert r.stdout.count("PASS  refused:") == 3


@pytest.mark.parametrize("where", ["stop", "live", "seal", "admission", "proof"])
def test_a_tampered_copy_is_refused(tmp_path, where):
    v = json.loads(FILE.read_text())
    bad = copy.deepcopy(v)
    pick = {"stop": "tip-stop/1", "live": "tip-live/1", "seal": "tip-seal/1 second", "admission": "tip-run-admission/1"}
    if where == "proof":
        bad["rfc9162"]["inclusion"][3][0] = "00" * 32
    else:
        rec = next(r for r in bad["records"] if r["name"] == pick[where])
        rec["object"]["body"]["at" if "at" in rec["object"]["body"] else "nonce"] = 1
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(bad))
    r = run(path)
    assert r.returncode == 1 and "FAIL" in r.stdout


def test_a_negative_vector_that_verifies_is_reported(tmp_path):
    v = json.loads(FILE.read_text())
    stop = next(r for r in v["records"] if r["name"] == "tip-stop/1")
    v["negative"][0]["object"] = stop["object"]                     # a valid record where a bad one belongs
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(v))
    r = run(path)
    assert r.returncode == 1 and "FAIL  refused: tip-stop/1 with a changed target" in r.stdout
