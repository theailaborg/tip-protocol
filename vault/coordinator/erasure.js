// Deleting a whole vault at its owner's request, with a signed certificate at the end (SPEC
// section 24). The owner's device signs the request under an erase certificate (a fresh
// fingerprint or face check). The files go through Trash like any other, moved there by the
// owner's own device, so nothing here can delete a file its owner did not sign for. For 30 days
// the owner can take the request back. After that this service
//   1. waits until every file the account pays for is deleted,
//   2. asks each place, file by file, until each says it no longer has the file,
//   3. waits for the places' storage to drop its own recovery copies,
//   4. has each place delete the account record, on the owner's signed request,
//   5. removes its own records about the vault and signs the certificate.
// Anything not confirmed keeps the request open and is named in its status, so the certificate
// never says more than the places answered.
import { vaultErase as VERASE, accountErase as ACCERASE, erasureCertificate as ECERT } from "../lib/signed.js";
import { ERASE_WAIT_MS, ERASE_ID_RE, STORAGE_BACKUP_DAYS } from "../lib/erase.js";
import { sha256hex } from "../lib/vpsig.js";
import { canon, b64, randomBytes } from "../lib/util.js";

const DAY = 86400e3;
const HTTPError = (status, message) => Object.assign(new Error(message), { status });

export function createErasure({ repo, places, now, signer, svc, inPool, lockFile, allPlacesAccept, hasErase, tell, skewMs, log = () => {} }) {
  const doc = (tip) => repo.docs.get("erase", tip, null);
  const save = (d) => repo.docs.put("erase", d.tip_id, d);
  const waiting = (tip) => doc(tip)?.state === "waiting";
  // The account a file is billed to is the one it belongs to here: files this person added to
  // someone else's shared folder stay with that folder.
  const payerOf = (o) => o.payer ?? o.payer_pending ?? o.owner;
  const filesOf = (tip) => repo.objects.ofAccount(tip).filter((o) => payerOf(o) === tip && !o.erased_at);

  function view(tip) {
    const d = doc(tip); if (!d) return { state: "none", certificates: [] };
    return { state: d.state, request_id: d.id, at: d.at, until: d.until, ...(d.kept_at ? { kept_at: d.kept_at } : {}), ...(d.waiting_on ? { waiting_on: d.waiting_on } : {}), certificates: d.certificates ?? [] };
  }

  async function request(tipId, devicePub, cert, s) {
    const b = s?.body;
    if (!b || b.t !== "tip-vault-erase" || b.v !== 1 || b.by !== tipId || !VERASE.verify(s, devicePub)) throw HTTPError(403, "This must be signed by the vault's owner.");
    if (!Number.isSafeInteger(b.at) || Math.abs(now() - b.at) > skewMs) throw HTTPError(400, "A request must be dated now.");
    if (!ERASE_ID_RE.test(b.request_id ?? "")) throw HTTPError(400, "Bad request id.");
    const release = await lockFile("erase:" + tipId);
    try {
      const cur = doc(tipId);
      if (b.op === "keep") {
        if (cur?.id !== b.request_id || cur.state === "done") throw HTTPError(404, "No such request.");
        if (cur.state === "kept") return view(tipId);
        // From the last day on, files are already being deleted: keeping the rest would mislead.
        if (now() >= cur.until) throw HTTPError(409, "The 30 days are over. This vault is being deleted.");
        cur.state = "kept"; cur.kept_at = b.at; cur.keep = s; delete cur.waiting_on;
        queue(cur, { kind: "vault_erase_kept" }); save(cur); await flush(cur);
        return view(tipId);
      }
      if (b.op !== "erase") throw HTTPError(400, "Bad request.");
      if (!hasErase(cert)) throw HTTPError(403, "Deleting a vault needs a fresh fingerprint or face check.");
      if (cur?.state === "waiting") return view(tipId);
      const t = now();
      const d = { tip_id: tipId, id: b.request_id, at: b.at, until: b.at + ERASE_WAIT_MS, state: "waiting", statement: s, cert, certificates: cur?.certificates ?? [], tell: cur?.tell ?? [] };
      // Nobody outside opens or adds anything from now on. Links stay off if the owner changes their mind.
      repo.tx(() => { repo.links.revokeAll(tipId, t); repo.drops.revokeAll(tipId, t); save(d); });
      queue(d, { kind: "vault_erase_started", until: d.until }); save(d); await flush(d);
      return view(tipId);
    } finally { release(); }
  }

  // What VP is told (it emails the owner, and removes its own copy of a recovery code once the
  // vault is gone). Kept until VP answers, and tried again on every pass.
  function queue(d, n) { d.tell = [...(d.tell ?? []), n].slice(-10); }
  async function flush(d) {
    while (d.tell?.length) { if (!(await tell(d.tip_id, d.tell[0]))) return; d.tell.shift(); save(d); }
  }

  // A place no longer has a file only when it says so itself in its own words.
  const goneAnswer = (e) => e.status === 404 && /^No such file\.?$/.test(e.message);
  async function confirmFile(o) {
    let held = false, open = false;
    for (const id of new Set(o.copies.map((c) => c.place_id))) {
      if (o.purged?.[id]) continue;
      const pl = places.get(id); if (!pl) { open = true; continue; }
      try { const mt = await svc().meta(pl, o.object_id); if (mt.legal_hold) held = true; else open = true; }
      catch (e) { if (goneAnswer(e)) o.purged = { ...(o.purged ?? {}), [id]: now() }; else open = true; }
    }
    repo.objects.put(o);
    return held ? "held" : open ? "open" : "gone";
  }
  // The longest any place's storage keeps recovery copies of what it deleted.
  const backupMs = (ids) => Math.max(STORAGE_BACKUP_DAYS, ...ids.map((id) => Number(places.get(id)?.backup?.lock_days) || 0)) * DAY;

  async function finish(tip) {
    const release = await lockFile("erase:" + tip);
    try {
      const d = doc(tip); if (!d) return;
      await flush(d);
      if (d.state !== "waiting" || now() < d.until) return;
      const files = filesOf(tip), stop = (w) => { d.waiting_on = w; d.checked_at = now(); save(d); };
      const live = files.filter((o) => !o.tombstoned);
      if (live.length) return stop({ in_trash: live.filter((o) => o.state?.trash).length, not_in_trash: live.filter((o) => !o.state?.trash).length });
      let open = 0, held = 0;
      await inPool(files, 4, async (o) => { const r = await confirmFile(o); if (r === "open") open++; if (r === "held") held++; });
      if (open || held) return stop({ ...(open ? { places_deleting: open } : {}), ...(held ? { legal_hold: held } : {}) });
      const perPlace = {}; let last = 0;
      for (const o of files) for (const [id, at] of Object.entries(o.purged ?? {})) { perPlace[id] = (perPlace[id] ?? 0) + 1; last = Math.max(last, at); }
      const clear = last ? last + backupMs(Object.keys(perPlace)) : 0;
      if (now() < clear) return stop({ storage_backups_until: clear });
      // The account record (the vault's keys, locked) at every place.
      if (!(await allPlacesAccept("account-erase"))) return stop({ places_not_ready: true });
      const order = ACCERASE.sign({ t: "tip-vault-account-erase", v: 1, tip_id: tip, request_id: d.id, request_sha256: sha256hex(canon(d.statement.body)), at: now() }, signer().sk);
      const failed = [];
      for (const pl of places.values()) { try { await svc().call(pl, "DELETE", "/v1/vault/account", { request: d.statement, cert: d.cert, order }); } catch (e) { failed.push(pl.id); log("account erase", pl.id, e?.message); } }
      if (failed.length) return stop({ account_records: failed });
      const ids = files.map((o) => o.object_id).sort(), t = now();
      const certificate = ECERT.sign({
        t: "tip-vault-erasure-certificate", v: 1, certificate_id: b64(randomBytes(16)), request_id: d.id, tip_id: tip,
        requested_at: d.at, issued_at: t, files: ids.length, files_sha256: sha256hex(canon(ids)),
        places: Object.entries(perPlace).sort(([a], [b]) => (a < b ? -1 : 1)).map(([place_id, n]) => ({ place_id, files: n })),
        last_confirmed_at: last || null, storage_backups_ended_at: clear || null, account_records: [...places.keys()].sort(),
        removed: ["files", "account-records", "service-records"], kept: ["deletion-markers", "key-log-entries", "usage-ledger", "erasure-record"],
      }, signer().sk);
      // The removal and the certificate are one write: never one without the other.
      const done = { tip_id: tip, id: d.id, at: d.at, until: d.until, state: "done", certificates: [...(d.certificates ?? []), certificate].slice(-20), tell: d.tell ?? [] };
      queue(done, { kind: "vault_erased", certificate });
      repo.tx(() => { repo.eraseAccount(tip, ids, t); save(done); });
      repo.compact();
      await flush(done);
    } finally { release(); }
  }
  async function run() { for (const tip of repo.docs.keys("erase")) await finish(tip).catch((e) => log("vault erasure", e?.message)); }

  // For operations: every request not finished yet, and what it waits for.
  const open = () => repo.docs.keys("erase").map((tip) => ({ tip_id: tip, ...view(tip) })).filter((x) => x.state === "waiting").map(({ certificates: _c, ...x }) => x);
  return { request, view, waiting, run, open };
}
