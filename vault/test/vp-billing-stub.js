// A stand-in for VP's billing side (tip-vp-with-mobile-web-app server/vault_billing.py), built
// from its AUDIT_SERVICE_CONTRACT: it takes usage batches the way VP's ingest() does and signs
// standing statements and deletion orders with a billing key the way VP's signed() does
// (base64 with padding over canon(body)). Used by the tests; also a reference client for VP.
import http from "node:http";
import { createHash } from "node:crypto";
import { sig, CTX } from "../lib/pq.js";
import { te, canon } from "../lib/util.js";

const sha256hex = (s) => createHash("sha256").update(s).digest("hex");
const std = (bytes) => Buffer.from(bytes).toString("base64");
export const DAY = 86400e3;

export function vpSigner(key = sig.keygen()) {
  const signed = (body, ctx) => ({ body, sig: std(sig.sign(te.encode(canon(body)), key.secretKey, ctx)) });
  return {
    key, pub: key.publicKey,
    // VP's standing_statement(a, now, cap_bytes, node_org)
    standing: ({ tip_id, state, since, hold_ends = null, cap_bytes = null, seq, node_org = null }) => signed({ t: "tip-vault-standing", tip_id, state, since, hold_ends, cap_bytes, seq, ...(node_org ? { node_org } : {}) }, CTX.billingStanding),
    // VP's deletion_order(a, now). dry_run is signed in the body: true (VP's default until the
    // founder switches deletion on), false for a live order, null to leave the field out (a dry run).
    order: ({ tip_id, reason = "unpaid", hold_start, hold_end, invoices = ["in_1"], at = Date.now(), order_id, dry_run = true }) => signed({ t: "tip-vault-billing-delete", order_id: order_id ?? `del-${tip_id.split("/").pop()}-${hold_start}`, tip_id, reason, hold_start, hold_end, invoices, at, ...(dry_run === null ? {} : { dry_run }) }, CTX.billingDelete),
  };
}

// POST /api/vault/billing/usage, with VP's checks: token, signature (tip-vault-usage-v1),
// entries digest, duplicate batch, issued_at within 10 minutes, seqs continuous from the cursor.
export async function startUsageIntake({ auditPubs, token, source = "audit", now = () => Date.now() }) {
  const ledger = new Map(), batches = new Set(), months = [];
  let cursor = 0; const state = { fail503: 0, requests: 0 };
  const verify = (stmt, ctx) => { try { const s = Buffer.from(stmt.sig, "base64"); if (std(s) !== stmt.sig) return false; return auditPubs().some((p) => sig.verify(new Uint8Array(s), te.encode(canon(stmt.body)), p, ctx)); } catch { return false; } };
  const server = http.createServer((req, res) => {
    const send = (s, o) => { res.writeHead(s, { "content-type": "application/json" }); res.end(JSON.stringify(o)); };
    const ch = []; req.on("data", (c) => ch.push(c)); req.on("end", () => {
      state.requests++;
      if (req.url !== "/api/vault/billing/usage" || req.method !== "POST") return send(404, { error: "not found" });
      if (state.fail503 > 0) { state.fail503--; return send(503, { error: "busy" }); }
      if (!token || sha256hex(String(req.headers["x-tip-vault-usage-token"] ?? "")) !== sha256hex(token)) return send(401, { error: "bad token" });
      let p; try { p = JSON.parse(Buffer.concat(ch).toString()); } catch { return send(400, { error: "bad json" }); }
      const st = p.statement, entries = p.entries, b = st?.body;
      if (!b || b.t !== "tip-vault-usage" || b.source !== source || !Array.isArray(entries)) return send(400, { error: "not a usage batch" });
      if (!(b.to_seq - b.from_seq + 1 === b.count && b.count === entries.length)) return send(400, { error: "counts" });
      if (!verify(st, CTX.usage)) return send(401, { error: "bad signature" });
      if (sha256hex(canon(entries)) !== b.entries_sha256) return send(400, { error: "entries_sha256" });
      const id = sha256hex(st.sig); if (batches.has(id)) return send(200, { result: "duplicate", cursor });
      if (Math.abs(now() - b.issued_at) > 600e3) return send(409, { error: "issued too far from now", cursor });
      for (let i = 0; i < entries.length; i++) if (entries[i].seq !== b.from_seq + i) return send(400, { error: "seq" });
      if (b.from_seq > cursor + 1) return send(409, { error: "gap in seq, send from the cursor", cursor });
      for (const e of entries) { const had = ledger.get(e.seq); if (had && canon(had) !== canon(e)) return send(409, { error: "differs", cursor }); ledger.set(e.seq, e); }
      for (const m of p.months ?? []) { if (!verify(m, CTX.usageMonth) || m.body.t !== "tip-vault-usage-month") return send(401, { error: "bad month statement signature" }); months.push(m.body); }
      batches.add(id); cursor = Math.max(cursor, b.to_seq);
      send(200, { result: "applied", cursor });
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return { url: `http://127.0.0.1:${server.address().port}/api/vault/billing/usage`, ledger, months, state, get cursor() { return cursor; }, set cursor(v) { cursor = v; }, close: () => new Promise((r) => server.close(r)) };
}
