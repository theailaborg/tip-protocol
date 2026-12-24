// The audit service's half of Vault billing (VP: server/vault_billing.py, AUDIT_SERVICE_CONTRACT;
// SPEC section 16). VP owns the money; this side keeps the usage ledger, sends VP signed usage
// batches and month statements, takes VP's signed standing for each account (which sets the
// account's allowance) and VP's deletion orders after the 90-day hold.
//
// Signatures exchanged with VP are ML-DSA-65 over canon(body) with a FIPS 204 context, base64
// with padding (VP decodes them strictly); base64url is also taken from VP.
import { readFile, writeFile, rename, appendFile } from "node:fs/promises";
import { join } from "node:path";
import { CTX } from "../lib/pq.js";
import { canon } from "../lib/util.js";
import { sha256hex, signStd, verifyStd } from "../lib/vpsig.js";
import { padme, TAG } from "../lib/format.js";

export const DAY = 86400e3;
export const HOLD_DAYS = 90;
export const MAX_BATCH = 5000;
export const STATES = ["none", "included", "active", "grace", "hold_unpaid", "cancel_pending", "hold_cancelled", "deleting", "deleted"];
export const FULL_ACCESS = new Set(["included", "active", "grace", "cancel_pending"]);
export const READ_ONLY = new Set(["hold_unpaid", "hold_cancelled", "deleting", "deleted"]);
export const TIP_ID_RE = /^tip:\/\/id\/[A-Z]{2}-[0-9a-f]{16}$/;
const MONTH_RE = /^\d{4}-(0[1-9]|1[0-2])$/;
const HTTPError = (status, message, extra = {}) => Object.assign(new Error(message), { status, ...extra });

export { sha256hex, signStd, verifyStd };

// VP's intake rules for one ledger entry (VP server/vault_billing.py _check_entry), so no entry
// this service writes can ever be refused there and stall the usage push. Returns the name of
// the first field VP would refuse, or null. ENTRY_SOURCES is the sources this service writes, a
// subset of those VP accepts (VP's list may hold more, unused here).
export const OBJ_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
export const ENTRY_SOURCES = new Set(["register", "census", "history-delete", "tombstone", "billing-delete", "trash", "payer-delete"]);
const intOk = (x, lo = 0, hi = 2 ** 53 - 1) => Number.isSafeInteger(x) && x >= lo && x <= hi;
export function vpEntryProblem(e, nowMs, replayWindowMs = 10 * 60e3) {
  if (!e || typeof e !== "object") return "entry is not an object";
  if (!intOk(e.seq, 1)) return "seq";
  if (!intOk(e.at_ms, 1_700_000_000_000, nowMs + replayWindowMs)) return "at_ms";
  if (!TIP_ID_RE.test(String(e.tip_id ?? ""))) return "tip_id";
  if (!OBJ_ID_RE.test(String(e.object_id ?? ""))) return "object_id";
  if (e.kind !== "add" && e.kind !== "remove") return "kind";
  if (!intOk(e.bytes)) return "bytes";
  if (e.source != null && !ENTRY_SOURCES.has(e.source)) return "source";
  return null;
}

// The size a file is billed at: the plaintext size the creator's receipt declares (`plain_len`)
// when it fits the padded size, else the smallest plaintext size that pads to it (Padme).
export function billedBytes(rb) {
  const bodyLen = rb.stored_len - TAG * rb.n;
  if (Number.isSafeInteger(rb.plain_len) && rb.plain_len >= 0 && padme(rb.plain_len + 8) === bodyLen) return { bytes: rb.plain_len, declared: true };
  let lo = 8, hi = Math.max(8, bodyLen);
  while (lo < hi) { const mid = Math.floor((lo + hi) / 2); if (padme(mid) >= bodyLen) hi = mid; else lo = mid + 1; }
  return { bytes: Math.max(0, lo - 8), declared: false };
}

// The most stored at any moment of [start, end), as VP computes it (vault_billing.py peak()).
export function peak(events, start, end) {
  const adds = new Map(), removes = new Map();
  for (const e of events) {
    const d = e.kind === "add" ? adds : e.kind === "remove" ? removes : null; if (!d) continue;
    const cur = d.get(e.object_id);
    if (!cur || e.at_ms < cur.at_ms || (e.at_ms === cur.at_ms && e.seq < cur.seq)) d.set(e.object_id, e);
  }
  const deltas = [];
  for (const [id, a] of adds) {
    deltas.push([a.at_ms, 1, a.seq, Math.max(0, a.bytes)]);
    const r = removes.get(id); if (r) deltas.push([Math.max(r.at_ms, a.at_ms), 0, r.seq, -Math.max(0, a.bytes)]);
  }
  deltas.sort((x, y) => x[0] - y[0] || x[1] - y[1] || x[2] - y[2]);
  let running = 0, i = 0;
  while (i < deltas.length && deltas[i][0] < start) running += deltas[i++][3];
  const startBytes = running; let best = running, bestAt = start;
  while (i < deltas.length && deltas[i][0] < end) { running += deltas[i++][3]; if (running > best) { best = running; bestAt = deltas[i - 1][0]; } }
  return { start_bytes: startBytes, peak_bytes: best, peak_at: bestAt, end_bytes: running };
}
export const monthOf = (ms) => new Date(ms).toISOString().slice(0, 7);
export function monthBounds(month) { const [y, m] = month.split("-").map(Number); return [Date.UTC(y, m - 1, 1), Date.UTC(y, m, 1)]; }
export const prevMonth = (month) => { const [y, m] = month.split("-").map(Number); return m === 1 ? `${y - 1}-12` : `${y}-${String(m - 1).padStart(2, "0")}`; };

async function readJson(f, dflt) { try { return JSON.parse(await readFile(f, "utf8")); } catch { return dflt; } }
async function writeJson(f, v) { await writeFile(f + ".tmp", JSON.stringify(v)); await rename(f + ".tmp", f); }

export async function createBilling({ dir, now = () => Date.now(), signer, log = () => {}, cfg = {} }) {
  // ---------- usage ledger: append-only, one global series of seqs with no gaps, one add and
  // one remove per object at most, billed to the creator's TIP-ID.
  const ledgerFile = join(dir, "usage.jsonl");
  const entries = [];
  { let text = ""; try { text = await readFile(ledgerFile, "utf8"); } catch {}
    const lines = text.split("\n");
    for (let i = 0; i < lines.length; i++) { if (!lines[i]) continue; try { const e = JSON.parse(lines[i]); if (e.seq === entries.length + 1) entries.push(e); } catch { if (i < lines.length - 2) throw new Error("usage ledger is damaged at line " + (i + 1)); } }
    // A torn last line (a crash while writing) is dropped and rewritten cleanly.
    if (text && !text.endsWith("\n")) await writeFile(ledgerFile, entries.map((e) => JSON.stringify(e) + "\n").join("")); }
  const keyOf = (id, kind) => id + "|" + kind;
  const index = new Map(entries.map((e) => [keyOf(e.object_id, e.kind), e]));
  let chain = Promise.resolve();
  function record({ at_ms, tip_id, object_id, kind, bytes, source, plain_len_declared = false }) {
    const run = async () => {
      if (index.has(keyOf(object_id, kind))) return null;
      const add = index.get(keyOf(object_id, "add"));
      if (kind === "remove" && !add) return null;
      // A date in a month already sent to VP moves out of it (never past now: only months already
      // over are sent, but a forced send may name this one), so a month VP holds a statement for
      // never changes. An add moves to the start of the month after the last one sent. A remove
      // moves to the last millisecond of that sent month: it changes no peak of that month (the
      // file was counted to its end), and it is before the next month starts, so the next month
      // never bills a file that was gone (VP's peak() counts a remove at exactly the month's
      // start inside that month). Due removals are made before a month is sent (beforeSend),
      // so this is a last resort.
      const sentEnd = Math.min(Object.keys(push.months_sent).sort().map((m) => monthBounds(m)[1]).pop() ?? 0, now());
      const real = kind === "remove" ? Math.max(at_ms, add.at_ms) : at_ms;
      const at = real >= sentEnd ? real : kind === "remove" ? Math.max(sentEnd - 1, add.at_ms) : sentEnd;
      const row = { seq: entries.length + 1, at_ms: at, tip_id: kind === "remove" ? add.tip_id : tip_id, object_id, kind, bytes: kind === "remove" ? add.bytes : bytes, source, plain_len_declared: kind === "remove" ? add.plain_len_declared : !!plain_len_declared };
      const why = vpEntryProblem(row, now());
      if (why) { log("usage entry refused before writing", why, object_id); throw HTTPError(500, `A usage entry would be refused by VP (${why}).`); }
      await appendFile(ledgerFile, JSON.stringify(row) + "\n");
      entries.push(row); index.set(keyOf(object_id, kind), row);
      return row;
    };
    const p = chain.then(run, run); chain = p.catch(() => {}); return p;
  }
  const hasAdd = (id) => index.has(keyOf(id, "add"));

  function monthStatement(tip, month) {
    const [start, end] = monthBounds(month);
    const ev = entries.filter((e) => e.tip_id === tip && e.at_ms < end);
    const p = peak(ev, start, end);
    return { t: "tip-vault-usage-month", tip_id: tip, month, start_bytes: p.start_bytes, peak_bytes: p.peak_bytes, peak_at: p.peak_at, end_bytes: p.end_bytes, to_seq: entries.length };
  }
  function storedNow(tip) { return peak(entries.filter((e) => e.tip_id === tip), now() + 1, now() + 2).end_bytes; }
  // Whether a billing id has an add and no remove yet.
  const addOf = (id) => index.get(keyOf(id, "add")) ?? null;
  const live = (id) => index.has(keyOf(id, "add")) && !index.has(keyOf(id, "remove"));
  // The adds billed to an account that have no remove yet: the files it pays for now.
  function liveAdds(tip) { return entries.filter((e) => e.tip_id === tip && e.kind === "add" && !index.has(keyOf(e.object_id, "remove"))); }

  // ---------- pushing to VP
  const pushFile = join(dir, "usage-push.json");
  const push = { cursor: 0, months_sent: {}, ...(await readJson(pushFile, {})) };
  const usage = cfg.usage ?? null; // { url, token, source, retries, retryMs }
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  function dueMonths() {
    const d = new Date(now());
    if (d.getUTCDate() !== 1 || d.getUTCHours() * 60 + d.getUTCMinutes() >= 5 * 60 + 50) return [];
    const m = prevMonth(monthOf(now()));
    return push.months_sent[m] ? [] : [m];
  }
  let pushing = null;
  function pushUsage(opts = {}) { if (!pushing) pushing = pushOnce(opts).finally(() => { pushing = null; }); return pushing; }
  async function pushOnce({ months: forced = null, fetchImpl = cfg.fetch ?? fetch } = {}) {
    if (!usage?.url || !usage?.token) return { ok: false, skipped: "usage push is not configured" };
    const retries = usage.retries ?? 3, retryMs = usage.retryMs ?? 2000;
    let months = forced ?? dueMonths(), sent = 0, attempts = 0;
    // Removals that fell due before the end of a month about to be sent are made first, so they
    // are dated in their real month (Trash expiry, for one).
    if (months.length && cfg.beforeSend) { try { await cfg.beforeSend(Math.max(...months.map((m) => monthBounds(m)[1]))); } catch (e) { log("before month send", e?.message); } }
    for (let loop = 0; loop < 1000; loop++) {
      const batch = entries.slice(push.cursor, push.cursor + MAX_BATCH);
      if (!batch.length && (!months.length || push.cursor < 1)) return { ok: true, cursor: push.cursor, sent };
      const from = push.cursor + 1, to = push.cursor + batch.length;
      const body = { t: "tip-vault-usage", source: usage.source ?? "audit", from_seq: from, to_seq: batch.length ? to : push.cursor, count: batch.length, entries_sha256: sha256hex(canon(batch)), issued_at: now() };
      const tips = [...new Set(entries.map((e) => e.tip_id))];
      const ms = months.flatMap((m) => tips.map((tip) => signStd(monthStatement(tip, m), signer().sk, CTX.usageMonth)));
      let r, out;
      try {
        r = await fetchImpl(usage.url, { method: "POST", headers: { "content-type": "application/json", "x-tip-vault-usage-token": usage.token }, body: JSON.stringify({ statement: signStd(body, signer().sk, CTX.usage), entries: batch, ...(ms.length ? { months: ms } : {}) }), signal: AbortSignal.timeout(30000) });
        out = await r.json().catch(() => ({}));
      } catch (e) { r = { status: 503 }; out = { error: e.message }; }
      if (r.status === 200) {
        push.cursor = Math.min(Number.isSafeInteger(out.cursor) ? Math.max(out.cursor, to) : to, entries.length);
        for (const m of months) push.months_sent[m] = now();
        months = []; sent += batch.length; attempts = 0; await writeJson(pushFile, push); continue;
      }
      if (r.status === 409 && Number.isSafeInteger(out.cursor) && out.cursor >= 0 && attempts++ < retries) {
        // VP holds entries this ledger does not: these records are older than what was sent (a
        // restore without VP's list, RUNBOOK). Skipping ahead would lose entries, so nothing is sent.
        if (out.cursor > entries.length) { log("usage push stopped: VP holds entries this ledger does not", out.cursor, entries.length); return { ok: false, status: 409, error: "ledger behind VP", cursor: push.cursor, sent }; }
        // VP's cursor: resend from there (a gap) or sign again (issued too long ago).
        push.cursor = Math.min(out.cursor, entries.length); await writeJson(pushFile, push); continue;
      }
      if ((r.status === 503 || r.status === 502 || r.status === 504) && attempts++ < retries) { await sleep(retryMs * attempts); continue; }
      log("usage push refused", r.status, out.error ?? "");
      return { ok: false, status: r.status, error: out.error ?? null, cursor: push.cursor, sent };
    }
    return { ok: false, error: "too many batches", cursor: push.cursor, sent };
  }

  // ---------- standing from VP: the latest seq per TIP-ID, with a history kept to check a hold.
  const standingFile = join(dir, "standing.json");
  const standing = await readJson(standingFile, {});
  const billingPubs = () => (cfg.billingPubs ?? []).filter(Boolean);
  async function acceptStanding(stmt) {
    if (!billingPubs().length) throw HTTPError(503, "Billing is not configured on this audit service.");
    const b = stmt?.body;
    if (!b || b.t !== "tip-vault-standing" || !TIP_ID_RE.test(b.tip_id ?? "") || !STATES.includes(b.state) || !Number.isSafeInteger(b.seq) || b.seq < 0 || !Number.isSafeInteger(b.since)
      || (b.hold_ends != null && !Number.isSafeInteger(b.hold_ends)) || (b.cap_bytes != null && (!Number.isSafeInteger(b.cap_bytes) || b.cap_bytes < 0))
      || (b.node_org != null && !TIP_ID_RE.test(b.node_org))) throw HTTPError(400, "That is not a standing statement.");
    if (!verifyStd(stmt, billingPubs(), CTX.billingStanding)) throw HTTPError(401, "The standing statement is not signed by VP's billing key.");
    if (b.since > now() + 5 * 60e3) throw HTTPError(400, "The standing statement is dated in the future.");
    if (READ_ONLY.has(b.state) && b.state.startsWith("hold") && b.hold_ends == null) throw HTTPError(400, "A hold needs its end date.");
    const rec = standing[b.tip_id];
    if (rec) {
      const p = rec.latest.body;
      if (b.seq < p.seq) throw HTTPError(409, "An older standing statement; this service holds a newer one.", { extra: { seq: p.seq } });
      if (b.seq === p.seq) { if (canon(b) === canon(p)) return { result: "duplicate", seq: p.seq, changed: false }; throw HTTPError(409, "A different standing statement with the same seq.", { extra: { seq: p.seq } }); }
    }
    const r = standing[b.tip_id] = { latest: stmt, received_at: now(), history: [...(rec?.history ?? []), { state: b.state, since: b.since, hold_ends: b.hold_ends ?? null, seq: b.seq, received_at: now() }].slice(-200) };
    await writeJson(standingFile, standing);
    return { result: "applied", seq: b.seq, changed: !rec || rec.latest.body.state !== b.state || canon(rec.latest.body) !== canon(b), record: r };
  }
  const standingOf = (tip) => standing[tip]?.latest?.body ?? null;
  const isHeld = (tip) => { const s = standingOf(tip); return !!s && READ_ONLY.has(s.state); };
  // The organization whose managed node includes this account's storage, as VP signed it, or null.
  const nodeOrgOf = (tip) => standingOf(tip)?.node_org ?? null;
  const nodeAccounts = (org) => Object.keys(standing).filter((t) => standing[t].latest.body.node_org === org);
  const heldAccounts = () => Object.keys(standing).filter(isHeld);

  // ---------- allowance (SPEC section 16): what a place lets an account store.
  const closedTestBytes = cfg.closedTestBytes ?? 10 * 2 ** 30;
  const paidCapBytes = cfg.paidSafetyCapBytes ?? 2 ** 40;
  // A cap VP signed may go above the safety cap (a managed node includes up to 4 TB), never above this.
  const signedCapMax = Math.max(paidCapBytes, cfg.signedCapMaxBytes ?? 16 * 2 ** 40);
  const allowanceTtl = cfg.allowanceTtlMs ?? 7 * DAY;
  function allowanceOf(tip) {
    const s = standingOf(tip);
    if (s && READ_ONLY.has(s.state)) return { plan: "hold", read_only: true, max_bytes: paidCapBytes, standing_seq: s.seq, hold_ends: s.hold_ends ?? null };
    if (s && FULL_ACCESS.has(s.state)) return { plan: "paid", read_only: false, max_bytes: Math.min(s.cap_bytes ?? paidCapBytes, signedCapMax), standing_seq: s.seq, hold_ends: null };
    return { plan: "closed-test", read_only: false, max_bytes: closedTestBytes, standing_seq: s?.seq ?? null, hold_ends: null };
  }
  // place: the storage place it goes to. A place hears which organization's node an account stores
  // on only when that node is its own. Without a place it is the account's own copy.
  function allowanceStatement(tip, place = null) {
    const a = allowanceOf(tip), t = now(), mine = nodeOrgOf(tip), org = !place || place.node_org === mine ? mine : null;
    return { t: "tip-vault-allowance", v: 1, tip_id: tip, ...a, ...(org ? { node_org: org } : {}), issued_at: t, expires_at: t + allowanceTtl };
  }

  // ---------- deletion orders from VP
  const ordersFile = join(dir, "billing-orders.json");
  const orders = await readJson(ordersFile, {});
  async function saveOrders() { await writeJson(ordersFile, orders); }
  // The order must be VP's, for an account whose hold this service saw from its start, unbroken,
  // for at least 90 days, ending no later than now.
  function checkOrder(order) {
    if (!billingPubs().length) throw HTTPError(503, "Billing is not configured on this audit service.");
    const b = order?.body;
    if (!b || b.t !== "tip-vault-billing-delete" || !TIP_ID_RE.test(b.tip_id ?? "") || typeof b.order_id !== "string" || !/^[A-Za-z0-9_.:-]{1,128}$/.test(b.order_id)
      || !["unpaid", "cancelled"].includes(b.reason) || !Number.isSafeInteger(b.hold_start) || !Number.isSafeInteger(b.hold_end) || !Number.isSafeInteger(b.at) || !Array.isArray(b.invoices) || b.invoices.length > 100 || (b.dry_run !== undefined && typeof b.dry_run !== "boolean")) throw HTTPError(400, "That is not a deletion order.");
    if (!verifyStd(order, billingPubs(), CTX.billingDelete)) throw HTTPError(401, "The deletion order is not signed by VP's billing key.");
    if (b.hold_end - b.hold_start < HOLD_DAYS * DAY) throw HTTPError(403, "The hold in this order is shorter than 90 days.");
    if (b.hold_end > now() || b.at > now() + 5 * 60e3 || b.at < b.hold_end) throw HTTPError(403, "This order is early: the hold has not ended.");
    const rec = standing[b.tip_id]; const h = rec?.history ?? [];
    if (!h.length || !READ_ONLY.has(h[h.length - 1].state)) throw HTTPError(409, "This service does not hold the account in a hold.");
    if (h[h.length - 1].hold_ends !== b.hold_end) throw HTTPError(409, "The hold end in the order is not the one VP's standing gave.");
    let i = h.length - 1; while (i > 0 && READ_ONLY.has(h[i - 1].state)) i--;
    if (h[i].received_at > b.hold_start + 2 * DAY) throw HTTPError(409, "This service did not see the hold from its start, so it cannot confirm 90 days.");
    return b;
  }

  return {
    record, hasAdd, addOf, live, liveAdds, entries: () => entries, get cursor() { return push.cursor; }, monthStatement, storedNow, pushUsage, dueMonths,
    acceptStanding, standingOf, nodeOrgOf, nodeAccounts, isHeld, heldAccounts, standingRecord: (tip) => standing[tip] ?? null, allowanceOf, allowanceStatement,
    checkOrder, orders, saveOrders,
  };
}
