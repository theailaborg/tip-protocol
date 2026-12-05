"""RFC 9162 receipt log and TIP Seals (TIP for AI Agents 1.11, Section 12.2)."""

import hashlib
import itertools
import random
import shutil
import subprocess
import pathlib

import pytest

import rfc9162 as r
import tip_agentic as ta

HERE = pathlib.Path(__file__).parent

# The eight leaves of the RFC 6962 / RFC 9162 reference test data
# (certificate-transparency test vectors), hashed with SHA-256.
CT_LEAVES = [bytes.fromhex(x) for x in
             ["", "00", "10", "2021", "3031", "40414243", "5051525354555657",
              "606162636465666768696a6b6c6d6e6f"]]
CT_ROOTS = {
    1: "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    2: "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    3: "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    4: "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    5: "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    6: "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    7: "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    8: "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
}


def ct_log():
    log = r.MerkleLog("sha256")
    for leaf in CT_LEAVES:
        log.append(leaf)
    return log


def test_roots_match_the_rfc_6962_reference_vectors():
    log = ct_log()
    for size, root in CT_ROOTS.items():
        assert log.root(size).hex() == root
    assert log.head().hex() == CT_ROOTS[8]
    assert r.MerkleLog("sha256").head().hex() == hashlib.sha256(b"").hexdigest()


def test_reference_inclusion_and_consistency_proofs():
    log = ct_log()
    # Known RFC 6962 test data: leaf 0 in a tree of 8, and consistency 1 -> 8.
    assert [p.hex() for p in log.inclusion_proof(0, 8)] == [
        "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
        "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
        "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4"]
    assert [p.hex() for p in log.consistency_proof(1, 8)] == [
        "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
        "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
        "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4"]


@pytest.mark.parametrize("hash_name", ["sha256", "shake256"])
def test_every_proof_verifies_and_every_wrong_one_fails(hash_name):
    rng = random.Random(7)
    log = r.MerkleLog(hash_name)
    leaves = [rng.randbytes(32) for _ in range(70)]
    for leaf in leaves:
        log.append(leaf)
    for size in range(1, 71):
        root = log.root(size)
        for i in range(size):
            proof = log.inclusion_proof(i, size)
            assert r.verify_inclusion(hash_name, leaves[i], i, size, proof, root)
            assert not r.verify_inclusion(hash_name, leaves[i] + b"x", i, size, proof, root)
            if proof:
                bad = list(proof)
                bad[0] = bytes(32)
                assert not r.verify_inclusion(hash_name, leaves[i], i, size, bad, root)
        for old in range(1, size + 1):
            proof = log.consistency_proof(old, size)
            assert r.verify_consistency(hash_name, old, size, log.root(old), root, proof)
            if old < size:
                assert not r.verify_consistency(hash_name, old, size, log.root(old), bytes(32), proof)
                assert not r.verify_consistency(hash_name, old, size, bytes(32), root, proof)


def test_appends_keep_only_the_right_edge():
    log = r.MerkleLog()
    for i in range(1000):
        log.append(i.to_bytes(4, "big"))
        assert len(log._edge) == bin(i + 1).count("1")
    assert log.head() == log.root()


def receipts_from_a_gateway(n):
    now = [1_800_000_000_000]
    d = ta.IdentityDirectory()
    owner = ta.Signer.generate()
    oid = ta.tip_id("IN", owner.public_key_hex)
    d.register(oid, owner.public_key_hex)
    site = ta.Signer.generate()
    sid = ta.tip_id("IN", site.public_key_hex)
    d.register(sid, site.public_key_hex)
    gw = ta.SiteGateway(site, sid, d, lambda: now[0])
    gw.store["https://x.example/doc"] = b"synthetic"
    agent = ta.Signer.generate()
    m = ta.issue_delegation(owner, oid, agent.public_key_hex, ta.make_scope(["read"], ["https://x.example/"]),
                            now[0] - 1000, now[0] + 3_600_000)
    for _ in range(n):
        now[0] += 1000
        req = ta.make_request(agent, [ta.record_id(m)], "read", "https://x.example/doc", now[0])
        gw.submit(req, [m])
    return site, gw.receipts, now


def test_seals_over_real_receipts_chain_and_extend():
    site, receipts, now = receipts_from_a_gateway(9)
    log = r.MerkleLog()
    seals, proofs, sizes = [], [[]], []
    prev = None
    for i, rec in enumerate(receipts, 1):
        log.append(bytes.fromhex(ta.record_id(rec)))       # leaf = digest of the signed receipt
        if i in (3, 4, 9):
            s = r.seal(site, "site-log-1", log, now[0] + i, prev)
            if prev is not None:
                proofs.append([p.hex() for p in log.consistency_proof(prev["body"]["size"], i)])
            seals.append(s)
            prev = s
    assert r.verify_seal_chain(seals, proofs) == (True, "")
    # Each receipt is provable against the last seal.
    last = seals[-1]["body"]
    for i, rec in enumerate(receipts):
        assert r.verify_inclusion("shake256", bytes.fromhex(ta.record_id(rec)), i, last["size"],
                                  log.inclusion_proof(i, last["size"]), bytes.fromhex(last["root"]))

    # A seal whose log was rewritten (a receipt swapped) cannot extend the chain.
    forked = r.MerkleLog()
    for rec in receipts[:2] + [receipts[5]] + receipts[3:]:
        forked.append(bytes.fromhex(ta.record_id(rec)))
    bad = r.seal(site, "site-log-1", forked, now[0] + 99, seals[1])
    ok, why = r.verify_seal_chain(seals[:2] + [bad], proofs[:2] + [[p.hex() for p in forked.consistency_proof(4, 9)]])
    assert not ok and "consistency proof fails" in why
    # A seal that skips the previous one, or a broken signature, is refused.
    skip = r.seal(site, "site-log-1", log, now[0] + 100, seals[0])
    assert not r.verify_seal_chain([seals[0], seals[1], skip], proofs[:2] + [[]])[0]
    tampered = {"body": {**seals[1]["body"], "size": 5}, "sig": seals[1]["sig"]}
    assert not r.verify_seal_chain([seals[0], tampered], proofs[:2])[0]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_node_verifies_the_same_proofs():
    log = r.MerkleLog()
    leaves = [ta.shake256(f"receipt {i}").encode() for i in range(13)]
    for leaf in leaves:
        log.append(bytes.fromhex(leaf.decode()))
    cases = {
        "inclusion": [{"leaf": l.decode(), "index": i, "size": 13,
                       "proof": [p.hex() for p in log.inclusion_proof(i, 13)], "root": log.root(13).hex()}
                      for i, l in enumerate(leaves)],
        "consistency": [{"old": m, "new": 13, "old_root": log.root(m).hex(), "new_root": log.root(13).hex(),
                         "proof": [p.hex() for p in log.consistency_proof(m, 13)]} for m in range(1, 14)],
    }
    import json
    run = subprocess.run(["node", str(HERE / "rfc9162.js")], input=json.dumps(cases), capture_output=True,
                         text=True, timeout=60)
    assert run.returncode == 0, run.stdout + run.stderr
    assert run.stdout.strip() == "26 of 26 proofs verify"


def test_two_seals_of_one_size_with_different_roots_prove_a_fork():
    site = ta.Signer.generate()
    honest, forked = r.MerkleLog(), r.MerkleLog()
    for i in range(6):
        honest.append(bytes([i]) * 32)
        forked.append(bytes([i if i != 2 else 99]) * 32)
    a = r.seal(site, "log-1", honest, 1, None)
    b = r.seal(site, "log-1", forked, 2, None)
    assert r.fork_proven(a, b)
    assert not r.fork_proven(a, r.seal(site, "log-1", honest, 3, None))           # same view
    honest.append(b"\x07" * 32)
    later = r.seal(site, "log-1", honest, 4, a)
    good = [p.hex() for p in honest.consistency_proof(6, 7)]
    assert not r.fork_proven(a, later, good)                                        # an honest extension
    assert r.fork_proven(b, later, good)                                            # the forked view cannot be joined
    assert not r.fork_proven(a, r.seal(ta.Signer.generate(), "log-1", forked, 5, None))  # another key
