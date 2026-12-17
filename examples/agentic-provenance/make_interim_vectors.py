"""Write golden vectors for the TIP for AI Agents 1.11 interim-profile records
(vectors/interim-v1.json): tip-stop/1, tip-stop-ack/1, tip-seal/1,
tip-live/1, tip-interim-agent/1, tip-interim-key/1, tip-challenge/1,
tip-run-request/1, tip-run-admission/1, tip-run-event/1, tip-run-stop/1,
tip-run-stop-ack/1, plus RFC 9162 inclusion and consistency proofs.

verify_interim_vectors.js checks every one with TIP's own shared/crypto.js and
@noble libraries, independently of this Python code.

    python make_interim_vectors.py vectors/interim-v1.json

Keys come from fixed seeds and times are fixed, so only the random nonces and
ML-DSA's hedged signatures differ between runs; the checks do not depend on
them. Synthetic data only.

License: TIPCL-1.0 (see ../../LICENSE.txt).
"""

from __future__ import annotations

import json
import pathlib
import sys

import interim_records as ir
import live_status as ls
import rfc9162
import run_profile as rp
import stop_notice as sn
import tip_agentic as ta
import interim_devices as idev
import tip_approval as tap

T0 = 1_800_000_000_000
HOUR = 3_600_000
SEEDS = {k: bytes([i + 1]) * 32 for i, k in enumerate(
    ["principal", "agent", "site", "responder", "launcher", "controller"])}


def build() -> dict:
    s = {k: ta.Signer.from_seed(v) for k, v in SEEDS.items()}
    pid = ta.tip_id("IN", s["principal"].public_key_hex)
    sid = ta.tip_id("IN", s["site"].public_key_hex)
    d = ta.IdentityDirectory()
    for name, ident in (("principal", pid), ("site", sid)):
        d.register(ident, s[name].public_key_hex)
    now = [T0]
    gw = ta.SiteGateway(s["site"], sid, d, lambda: now[0], profile="interim")
    gw.store["https://site.example/doc"] = b"synthetic"
    desk = sn.StopDesk(gw, "https://site.example")
    responder = ls.Responder(s["responder"], "operator-1", "https://live.example/p", lambda: now[0],
                             {"https://site.example": s["site"].public_key_hex})
    fields = {"profile": "interim", "issuer_epoch": 0, "max_status_age": 120, "on_status_unavailable": "refuse",
              "live": ls.live_field(responder), "launchers": [ta.tip_id("IN", s["launcher"].public_key_hex)],
              "triggers": ["manual"]}
    m = ta.issue_delegation(s["principal"], pid, s["agent"].public_key_hex,
                            ta.make_scope(["edit"], ["https://site.example/"]), T0, T0 + HOUR, issued_at=T0,
                            profile_fields=fields)
    responder.register(m)
    records = []

    def add(name, obj, kind, **extra):
        records.append({"name": name, "kind": kind, "object": obj, **extra})

    notice = sn.issue_stop(s["principal"], pid, ["https://site.example"], {"mandate_id": ta.record_id(m)}, T0)
    add("tip-stop/1", notice, "signed_by_key", public_key=s["principal"].public_key_hex,
        audience_origin="https://site.example")
    add("tip-stop-ack/1", desk.receive(notice), "signed_by_field", key_field="receipt_key", notice=ta.record_id(notice))
    log = rfc9162.MerkleLog()
    leaves = [ta.shake256(f"receipt {i}") for i in range(7)]
    for leaf in leaves:
        log.append(bytes.fromhex(leaf))
    first4 = rfc9162.MerkleLog()
    for leaf in leaves[:4]:
        first4.append(bytes.fromhex(leaf))
    seal1 = rfc9162.seal(s["site"], "log-1", first4, T0, None)
    seal2 = rfc9162.seal(s["site"], "log-1", log, T0 + 1, seal1)
    add("tip-seal/1 first", seal1, "signed_by_field", key_field="receipt_key")
    add("tip-seal/1 second", seal2, "signed_by_field", key_field="receipt_key", prev=ta.record_id(seal1),
        consistency=[p.hex() for p in log.consistency_proof(4, 7)])
    statement = responder.answer(ls.make_request(s["site"], "https://site.example", ta.record_id(m), "ab" * 16))
    add("tip-live/1", statement, "signed_with_context", public_key=s["responder"].public_key_hex,
        context=ls.CONTEXT.decode())
    ctrl_id = ta.tip_id("IN", s["controller"].public_key_hex)
    agent_rec = ir.agent_record(s["controller"], ctrl_id, s["agent"], display_name="vector agent",
                                stop_uri="https://ops.example/stop", log_key_hex=s["site"].public_key_hex,
                                not_before=T0, expires=T0 + 24 * HOUR)
    add("tip-interim-agent/1", agent_rec, "two_signatures", first=("controller_signature",
        s["controller"].public_key_hex), second=("agent_key_signature", s["agent"].public_key_hex),
        digest=ir.digest(agent_rec))
    key_rec = ir.key_record(s["site"], sid, s["site"], use="receipt", origins=["https://site.example"],
                            log_id="log-1", not_before=T0, expires=T0 + 24 * HOUR)
    add("tip-interim-key/1", key_rec, "two_signatures", first=("owner_signature", s["site"].public_key_hex),
        second=("key_signature", s["site"].public_key_hex), digest=ir.digest(key_rec))
    req = ta.make_request(s["agent"], [ta.record_id(m)], "edit", "https://site.example/doc", T0,
                          content=b"x", base=b"synthetic")
    desk_a = tap.ApprovalDesk(s["site"], lambda: now[0], {}, lambda a, c: (False, "", None))
    add("tip-challenge/1", desk_a.challenge(req), "signed_by_field", key_field="receipt_key")
    # Item 18 (1.12): a first device endorsed by the Verification Provider, and
    # a later device endorsed by the first device's WebAuthn assertion.
    vp = ta.Signer.from_seed(bytes([9]) * 32)
    phone = tap.Authenticator(private_value=0x1001)
    key = tap.Authenticator(private_value=0x2002)
    first_body = idev.device_body(pid, phone, "separate_device", label="phone", endorsed_by="verified",
                                  not_before=T0, expires=T0 + 365 * 24 * HOUR,
                                  vp={"vp_id": "tip://vp/v_vectors", "key_thumbprint": idev.vp_thumbprint(vp.public_key_hex)},
                                  verified_at=T0)
    first = idev.first_device(vp, first_body)
    add("tip-interim-device/1 first device", first, "device_first", public_key=vp.public_key_hex,
        context=idev.CONTEXT.decode(), digest=idev.digest(first_body))
    later_body = idev.device_body(pid, key, "roaming", label="security key",
                                  endorsed_by={"ctid": "tip://c/AG-device-1", "digest": idev.digest(first_body)},
                                  not_before=T0 + 25 * HOUR, expires=T0 + 60 * 24 * HOUR)
    add("tip-interim-device/1 later device", idev.later_device(phone, later_body), "device_later",
        endorser=first_body, digest=idev.digest(later_body), origins=list(tap.ORIGINS))
    launcher = rp.Launcher(s["launcher"], ta.tip_id("IN", s["launcher"].public_key_hex), "https://runs.example",
                           lambda: now[0])
    rreq = rp.run_request(s["principal"], pid, trigger={"kind": "manual", "source": pid}, launcher=launcher.owner,
                          agent_key=s["agent"].public_key_hex, root=m, mandate=m, issued_at=T0, expires=T0 + HOUR)
    add("tip-run-request/1", rreq, "signed_by_field", key_field="signer_key")
    adm = launcher.admit(rreq, [m], d)
    add("tip-run-admission/1", adm, "signed_by_field", key_field="launcher_key", request=ta.record_id(rreq))
    add("tip-run-event/1", launcher.event(adm["body"]["run_id"], "resumed"), "signed_by_field", key_field="launcher_key")
    add("tip-run-stop/1", rp.run_stop(s["principal"], pid, adm["body"]["run_id"], m, ["https://site.example"], T0),
        "signed_by_key", public_key=s["principal"].public_key_hex, audience_origin="https://site.example")
    run_desk = rp.RunDesk(gw, "https://site.example", {rp.thumbprint(s["launcher"].public_key_hex): launcher.owner})
    run_desk.preflight(admissions=[adm])
    rstop = rp.run_stop(s["principal"], pid, adm["body"]["run_id"], m, ["https://site.example"], T0)
    add("tip-run-stop-ack/1", run_desk.receive_stop(rstop), "signed_by_field", key_field="receipt_key")
    proofs = {"leaves": leaves, "size": 7, "root": log.head().hex(),
              "inclusion": [[p.hex() for p in log.inclusion_proof(i, 7)] for i in range(7)],
              "consistency": {str(o): [p.hex() for p in log.consistency_proof(o, 7)] for o in range(1, 8)},
              "roots": {str(n): log.root(n).hex() for n in range(1, 8)}}
    negative = [
        {"name": "tip-stop/1 with a changed target", "object": {**notice, "body": {**notice["body"], "target": {"all": True}}},
         "public_key": s["principal"].public_key_hex},
        {"name": "tip-live/1 signed without the context", "object": s["responder"].sign_body(statement["body"]),
         "public_key": s["responder"].public_key_hex, "context": ls.CONTEXT.decode()},
        {"name": "tip-interim-agent/1 with the signatures swapped",
         "object": {**agent_rec, "agent_key_signature": agent_rec["controller_signature"]},
         "public_key": s["agent"].public_key_hex, "field": "agent_key_signature"},
        {"name": "tip-interim-device/1 signed by the provider without the context",
         "object": {"body": first_body, "endorsement": {"vp_signature": vp._sk.sign(idev.body_bytes(first_body)).hex()}},
         "public_key": vp.public_key_hex, "device_context": idev.CONTEXT.decode()},
    ]
    return {"version": 1, "standard": "TIP for AI Agents 1.11 and 1.12, Section 23.2", "records": records,
            "rfc9162": proofs, "negative": negative}


def main() -> None:
    out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "vectors/interim-v1.json")
    out.write_text(json.dumps(build(), indent=1, sort_keys=True) + "\n")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
