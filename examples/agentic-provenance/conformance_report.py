"""
Signed conformance report: run the checklist tests and sign the result.

    python conformance_report.py --out report.json            # run, sign, write
    python conformance_report.py --verify report.json --key report.json.pub

The report is shaped like an in-toto Statement v1 (`_type`, `subject` with
digests of the code under test, `predicateType`, `predicate`) using the
in-toto test-result predicate fields (`result`, `configuration`,
`passedTests`, `warnedTests`, `failedTests`), wrapped in a DSSE-style
envelope (`payloadType`, `payload`, `signatures[{keyid, sig}]`) whose
signature covers DSSE's pre-authentication encoding. The signature is
ML-DSA-65 with a local key. This is not Sigstore: there is no Fulcio
certificate, no OIDC identity and no Rekor transparency-log entry, so a
verifier must already trust the public key it is given.

License: TIPCL-1.0 (see ../../LICENSE.txt).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import platform
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath

import cryptography

import tip_agentic as ta

HERE = Path(__file__).resolve().parent
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://in-toto.io/attestation/test-result/v0.1"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
DEFAULT_TESTS = ("test_conformance.py", "test_education.py")
# Needs Node and the repository's npm packages; recorded as deselected.
DEFAULT_DESELECT = ("test_conformance.py::test_item7_existing_node_verifies_incremental_proofs_and_bundle",)


def file_digests(path: Path) -> dict:
    data = Path(path).read_bytes()
    return {"sha256": hashlib.sha256(data).hexdigest(), "shake256": ta.shake256(data)}


def default_subjects(base_dir: Path = HERE) -> list[str]:
    """Every Python file of the example: the code under test and the tests."""
    return sorted(p.name for p in Path(base_dir).glob("*.py"))


def run_tests(targets=None, deselect=DEFAULT_DESELECT, cwd: Path = HERE) -> dict:
    """Run pytest on the checklist tests and collect test names by outcome."""
    targets = [t for t in (targets or DEFAULT_TESTS) if (Path(cwd) / t.split("::")[0]).exists()]
    with tempfile.TemporaryDirectory() as tmp:
        junit = Path(tmp) / "junit.xml"
        argv = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={junit}",
                *targets, *(f"--deselect={d}" for d in deselect)]
        proc = subprocess.run(argv, cwd=cwd, capture_output=True, text=True)
        passed, failed, skipped = [], [], []
        if junit.exists():
            for case in ET.parse(junit).getroot().iter("testcase"):
                name = case.get("classname", "").replace(".", "/") + ".py::" + case.get("name", "")
                if case.find("failure") is not None or case.find("error") is not None:
                    failed.append(name)
                elif case.find("skipped") is not None:
                    skipped.append(name)
                else:
                    passed.append(name)
    shown = ["python", "-m", "pytest", "-q", *targets, *(f"--deselect={d}" for d in deselect)]
    return {"passed": passed, "failed": failed, "skipped": skipped, "deselected": list(deselect),
            "exit_code": proc.returncode, "argv": shown}


def tool_versions() -> dict:
    import pytest
    return {"python": platform.python_version(), "pytest": pytest.__version__,
            "cryptography": cryptography.__version__}


def build_statement(results: dict, subjects=None, base_dir: Path = HERE, timestamp: str | None = None) -> dict:
    subjects = default_subjects(base_dir) if subjects is None else list(subjects)
    ok = results["exit_code"] == 0 and not results["failed"] and bool(results["passed"])
    return {
        "_type": STATEMENT_TYPE,
        "subject": [{"name": name, "digest": file_digests(Path(base_dir) / name)} for name in subjects],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "result": "PASSED" if ok else "FAILED",
            "configuration": [{"name": "pytest-command", "annotations": {"argv": results["argv"]}}],
            "passedTests": sorted(results["passed"]),
            "warnedTests": [],
            "failedTests": sorted(results["failed"]),
            # Additions beyond the test-result predicate, kept with the result.
            "skippedTests": sorted(results.get("skipped", [])),
            "deselectedTests": sorted(results.get("deselected", [])),
            "exitCode": results["exit_code"],
            "timestamp": timestamp or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "toolVersions": tool_versions(),
        },
    }


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE v1 pre-authentication encoding: what the signature covers."""
    t = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def sign_statement(statement: dict, signer: ta.Signer) -> dict:
    payload = ta.canonical_json(statement).encode("utf-8")
    sig = signer.sign_message(pae(PAYLOAD_TYPE, payload))
    return {"payloadType": PAYLOAD_TYPE, "payload": base64.b64encode(payload).decode("ascii"),
            "signatures": [{"keyid": ta.key_fingerprint(signer.public_key_hex), "sig": base64.b64encode(sig).decode("ascii")}]}


def _safe_name(name) -> bool:
    if not isinstance(name, str) or not name or "\\" in name:
        return False
    path = PurePosixPath(name)
    return not path.is_absolute() and ".." not in path.parts


def verify_report(envelope, public_key_hex: str, base_dir: Path = HERE) -> ta.Verdict:
    """Check the envelope signature with a key the verifier already trusts,
    then check every subject digest against the files as they are now."""
    try:
        if (not isinstance(envelope, dict) or envelope.get("payloadType") != PAYLOAD_TYPE
                or not isinstance(envelope.get("payload"), str) or not isinstance(envelope.get("signatures"), list)):
            return ta.Verdict(ta.INVALID, ["malformed envelope"])
        payload = base64.b64decode(envelope["payload"], validate=True)
        keyid = ta.key_fingerprint(public_key_hex)
        signed = any(isinstance(s, dict) and s.get("keyid") == keyid and isinstance(s.get("sig"), str)
                     and ta.SIGNATURE_VERIFIERS[ta.SIG_ALG](
                         public_key_hex, pae(PAYLOAD_TYPE, payload), base64.b64decode(s["sig"], validate=True).hex())
                     for s in envelope["signatures"])
        if not signed:
            return ta.Verdict(ta.INVALID, ["no valid signature by the trusted key"])
        statement = json.loads(payload)
        predicate = statement.get("predicate")
        if statement.get("_type") != STATEMENT_TYPE or statement.get("predicateType") != PREDICATE_TYPE:
            return ta.Verdict(ta.INVALID, ["unknown statement or predicate type"])
        if not isinstance(predicate, dict) or predicate.get("result") not in ("PASSED", "WARNED", "FAILED"):
            return ta.Verdict(ta.INVALID, ["malformed test-result predicate"])
        subjects = statement.get("subject")
        if not isinstance(subjects, list) or not subjects:
            return ta.Verdict(ta.INVALID, ["report names no subject"])
        for subject in subjects:
            name, digest = subject.get("name"), subject.get("digest")
            if not _safe_name(name) or not isinstance(digest, dict) or not {"sha256", "shake256"} <= set(digest):
                return ta.Verdict(ta.INVALID, [f"malformed subject {name!r}"])
            path = Path(base_dir) / name
            if not path.is_file():
                return ta.Verdict(ta.INVALID, [f"subject {name} is missing"])
            current = file_digests(path)
            if any(digest[alg] != current[alg] for alg in ("sha256", "shake256")):
                return ta.Verdict(ta.INVALID, [f"subject {name} changed after the report was signed"])
    except (ValueError, TypeError, AttributeError, KeyError, binascii.Error):
        return ta.Verdict(ta.INVALID, ["malformed report"])
    return ta.Verdict(ta.VALID, answers={"result": predicate["result"],
                                         "passed": len(predicate.get("passedTests", [])),
                                         "failed": predicate.get("failedTests", []),
                                         "timestamp": predicate.get("timestamp")})


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, help="where to write the signed envelope (key goes to OUT.pub)")
    ap.add_argument("--seed-file", type=Path, help="32-byte ML-DSA-65 seed; a new key is made if omitted")
    ap.add_argument("--verify", type=Path, help="verify this envelope instead of running the tests")
    ap.add_argument("--key", type=Path, help="file holding the trusted public key in hex (with --verify)")
    args = ap.parse_args()
    if args.verify:
        if not args.key:
            ap.error("--verify needs --key")
        verdict = verify_report(json.loads(args.verify.read_text()), args.key.read_text().strip())
        print(verdict.status, *verdict.reasons, json.dumps(verdict.answers))
        sys.exit(0 if verdict.status == ta.VALID else 1)
    if not args.out:
        ap.error("--out is required")
    signer = ta.Signer.from_seed(args.seed_file.read_bytes()) if args.seed_file else ta.Signer.generate()
    results = run_tests()
    envelope = sign_statement(build_statement(results), signer)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(envelope, indent=2) + "\n")
    Path(str(args.out) + ".pub").write_text(signer.public_key_hex + "\n")
    print(f"{len(results['passed'])} passed, {len(results['failed'])} failed, "
          f"{len(results['deselected'])} deselected; report written to {args.out}")


if __name__ == "__main__":
    main()
