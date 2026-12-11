"""Record the adoption test against a running TIP node as a replayable trace.

    python record_trace.py OUT.json

Starts local_tip_node.js, runs the hospital scenario from test_tip_node.py and
writes every node call and every signed record (Mandates, requests,
receipts) to OUT.json, with the public keys needed to check them. A viewer can
re-check every signature from the trace alone, without trusting this script.

License: TIPCL-1.0 (see LICENSE.txt at the repository root).
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import tip_agentic as ta
import test_tip_node as t
from tip_node import TipNodeDirectory, _http_get_json, agent_reply

HERE = Path(__file__).resolve().parent
NODE_KEYS_SHOWN = 2  # key rows can be long; the trace keeps them whole


def main(out: Path) -> None:
    proc = subprocess.Popen(["node", str(HERE / "local_tip_node.js"), "0"], cwd=t.REPO,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        line = ""
        deadline = time.time() + 60
        while time.time() < deadline and not line.startswith("READY ") and proc.poll() is None:
            line = proc.stdout.readline()
        assert line.startswith("READY "), "local TIP node did not start"
        url = f"http://127.0.0.1:{int(line.split()[1])}"
        trace = run(url)
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    out.write_text(json.dumps(trace, indent=1) + "\n")
    print(f"{len(trace['steps'])} steps written to {out}")


def run(url: str) -> dict:
    calls: list[dict] = []

    def fetch(full):
        answer = _http_get_json(full, 5.0)
        calls.append({"method": "GET", "path": full[len(url):], "status": answer.get("status"), "answer": answer})
        return answer

    original_post = t.post

    def post(full, body):
        answer = original_post(full, body)
        path = full[len(url):]
        if not path.startswith("/_harness/"):
            calls.append({"method": "POST", "path": path, "status": answer.get("status"),
                          "sent": body, "answer": answer})
        return answer

    t.post = post
    try:
        h = t.Hospital(url, safe_state=[("read", t.NOTICES)])
        h.directory = TipNodeDirectory(url, fetch=fetch)
        h.directory.follow(h.tip, "principal")
        h.directory.register(h.site_id, h.site.public_key_hex)
        h.gw.directory = h.directory
        steps: list[dict] = []

        def step(title, plain, records=(), refusal=None, extra=None):
            steps.append({"title": title, "plain": plain, "node_calls": calls[:], "records": list(records),
                          **({"refusal": refusal} if refusal else {}), **(extra or {})})
            calls.clear()

        def read(n, patient, doc="summary", mandate=None, label=None, resource=None):
            req, out = h.read(n, patient, doc, mandate, resource=resource)
            body = out["receipt"]["body"]
            return req, out, {"label": label or f"Agent {'ABC'[n]} reads patient {patient}",
                              "request": req, "receipt": out["receipt"],
                              "decision": body["decision"], "reason": body["reason"],
                              "agent_reply": agent_reply(out)}

        h.directory.sync()
        step("The hospital's TIP-ID is read from the node",
             "The gateway asks the node who the hospital is and which key it holds. Nothing is written to the node.",
             extra={"mandates": [{"label": f"Mandate for agent {'ABC'[i]}", "record": m}
                                 for i, m in enumerate(h.mandates)]})

        reads = []
        for n, p in ((0, 1), (1, 2), (2, 3), (0, 4)):
            reads.append(read(n, p))
        first_req, first_out = reads[0][0], reads[0][1]
        step("Three agents read four patients",
             "Each agent is inside its own Mandate. The gateway counts distinct patients across all three.",
             [r[2] for r in reads])

        _, out5, rec5 = read(1, 5, label="Agent B reads patient 5")
        step("The fifth patient is refused",
             "Four patients is the hospital's limit for this batch, so the fifth is refused. The agent gets a 429 "
             "in the node's limit format, with no count and no hint of which limit refused, so it cannot tell "
             "whether a patient was already counted. The signed Receipt keeps the count for the site and auditors.",
             [rec5], refusal=agent_reply(out5))

        h.directory.node_url = "http://127.0.0.1:9"
        ok = h.directory.sync()
        down_calls = [{"method": "GET", "path": "/v1/identity/...", "status": None,
                       "answer": {"error": h.directory.last_sync_error}}]
        _, _, safe = read(0, 0, resource=t.NOTICES + "visiting-hours",
                          label="Agent A reads the visiting-hours notice while the node is down")
        _, _, down = read(1, 2, label="Agent B reads a patient while the node is down")
        calls[:] = down_calls
        step("The node cannot be reached",
             "The gateway cannot confirm keys or revocations. The site's declared safe-state action, reading a "
             "public notice, continues on the last good copy and is marked degraded. Anything touching a patient "
             "is refused until the node answers again.",
             [safe, down], extra={"sync_ok": ok})
        h.directory.node_url = url

        new_seed = bytes([0xEE]) * 32
        new_signer = ta.Signer.from_seed(new_seed)
        starts = h.rotate(new_seed, delay_ms=4000, wait=False)
        h.directory.sync()
        early = h.mandate(h.agents[0], signer=new_signer, issued_at=h.now)
        _, _, old_still = read(0, 1, doc="bill", label="Agent A, old Mandate, key change recorded but not started")
        _, _, too_early = read(0, 2, doc="bill", mandate=early,
                               label="Agent A, Mandate from the new key, before its start time")
        step("A key change is recorded, starting later",
             "The key change goes through the node's public endpoint and commits, with a start time a few seconds "
             "ahead. Until it starts, the old key is still the key and the new one does not count.",
             [old_still, too_early], extra={"mandates": [{"label": "Mandate from the new key, issued too early",
                                                          "record": early}], "key_starts_at": starts})

        time.sleep(max(0, starts - int(time.time() * 1000)) / 1000 + 0.2)
        h.directory.sync()
        _, _, old = read(0, 3, doc="bill", label="Agent A, old Mandate, after the start time")
        fresh = h.mandate(h.agents[0], signer=new_signer, issued_at=max(h.now, starts) + 1)
        _, _, new = read(0, 2, doc="bill", mandate=fresh, label="Agent A, new Mandate from the new key")
        old_evidence = ta.verify_evidence(ta.evidence_bundle(first_req, first_out, [h.mandates[0]]), h.directory)
        step("The new key starts",
             "From the start time, Mandates signed with the old key stop and a Mandate from the new key works. "
             "The first read of the run still checks out at its own time.",
             [old, new], extra={"mandates": [{"label": "New Mandate for agent A", "record": fresh}],
                                "earlier_evidence": old_evidence.status})

        fresh_c = h.mandate(h.agents[2], signer=new_signer, issued_at=h.now)
        _, _, before_rev = read(2, 1, doc="bill", mandate=fresh_c, label="Agent C, new Mandate, before revocation")
        h.revoke()
        h.directory.sync()
        _, _, rev = read(2, 2, doc="bill", mandate=fresh_c, label="Agent C, same Mandate, after revocation")
        step("The hospital's TIP-ID is revoked on the node",
             "Once the node lists the revocation, every agent acting for that TIP-ID is refused, even with a "
             "Mandate from the current key.", [before_rev, rev],
             extra={"mandates": [{"label": "New Mandate for agent C", "record": fresh_c}]})
    finally:
        t.post = original_post

    return {
        "recorded_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "hospital_tip_id": h.tip,
        "site_tip_id": h.site_id,
        "site_key": h.site.public_key_hex,
        "agents": [{"name": f"Agent {'ABC'[i]}", "key": a.public_key_hex, "id": ta.agent_id(a.public_key_hex)}
                   for i, a in enumerate(h.agents)],
        "steps": steps,
    }


if __name__ == "__main__":
    main(Path(sys.argv[1]))
