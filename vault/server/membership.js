// Organization Team rosters, read from a TIP read replica (GET /v1/identity/<org>/members
// ?include=removed). Used for two things: an editor of an organization's team may manage a vault
// file that organization owns, and a place approved for an organization keeps files for its
// members. Every answer is for a given time, from the roster's own accepted and removed times, so
// a change made while someone was an editor still checks out after they leave.
const TIP_ID_RE = /^tip:\/\/id\/[A-Z]{2}-[0-9a-f]{16}$/;

// The node sends these times as ISO text ("2026-10-09T15:43:28.952Z"); tests and older rosters use
// epoch milliseconds. Both are read; anything else counts as no time, so the row is not active.
export function timeOf(v) {
  if (typeof v === "number") return Number.isFinite(v) ? v : NaN;
  if (typeof v === "string" && v.trim() !== "") { const n = /^\d+$/.test(v.trim()) ? Number(v) : Date.parse(v); return Number.isFinite(n) ? n : NaN; }
  return NaN;
}
export function rowActiveAt(r, at) {
  const from = timeOf(r?.accepted_at), to = r?.removed_at == null ? null : timeOf(r.removed_at);
  if (to != null && !Number.isFinite(to)) return false;
  return Number.isFinite(from) && from <= at && (to == null || at < to);
}

export function createMembershipResolver({ baseUrl, fetchImpl = globalThis.fetch, ttlMs = 60_000, failTtlMs = 10_000, maxEntries = 5000, rows: staticRows = null } = {}) {
  const cache = new Map();
  async function rowsOf(org) {
    if (!TIP_ID_RE.test(org ?? "")) throw Object.assign(new Error("bad organization"), { status: 400 });
    if (staticRows) return staticRows[org] ?? [];
    const hit = cache.get(org); const now = Date.now();
    if (hit && now < hit.until) { if (hit.err) throw hit.err; return hit.rows; }
    try {
      const r = await fetchImpl(`${baseUrl.replace(/\/$/, "")}/v1/identity/${encodeURIComponent(org)}/members?include=removed`, { signal: AbortSignal.timeout(8000) });
      if (r.status === 404) { cache.set(org, { rows: [], until: now + ttlMs }); return []; }
      if (!r.ok) throw new Error("roster lookup failed");
      const j = await r.json(); const d = j?.data ?? j;
      const rows = [...(Array.isArray(d?.members) ? d.members : []), ...(Array.isArray(d?.removed) ? d.removed : [])].filter((x) => x && TIP_ID_RE.test(x.member_tip_id ?? ""));
      cache.set(org, { rows, until: now + ttlMs }); if (cache.size > maxEntries) cache.delete(cache.keys().next().value);
      return rows;
    } catch (e) {
      const err = Object.assign(new Error("The organization's team could not be checked right now."), { status: 503 });
      cache.set(org, { err, until: now + failTtlMs }); throw err;
    }
  }
  const rolesOf = (r) => (Array.isArray(r.roles) ? r.roles : [r.role]).filter((x) => typeof x === "string");
  return {
    // An editor of this organization's team at time `at`.
    async isEditor(org, member, at = Date.now()) { return (await rowsOf(org)).some((r) => r.member_tip_id === member && rowActiveAt(r, at) && rolesOf(r).includes("editor")); },
    // Any active member of this organization's team at time `at`.
    async isMember(org, member, at = Date.now()) { return (await rowsOf(org)).some((r) => r.member_tip_id === member && rowActiveAt(r, at)); },
    async editors(org, at = Date.now()) { return [...new Set((await rowsOf(org)).filter((r) => rowActiveAt(r, at) && rolesOf(r).includes("editor")).map((r) => r.member_tip_id))]; },
  };
}
