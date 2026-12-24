// Deleting a whole vault at its owner's request, with a signed certificate at the end (SPEC
// section 24). The owner's device signs the request under an erase certificate (a fresh
// fingerprint or face check). The files go through Trash like any other, moved there by the
// owner's own device, so nothing here can delete a file its owner did not sign for. The owner
// can take the request back until a day before the 30 days end. After them this service
//   1. waits until every file the account pays for is deleted,
//   2. asks each place, file by file, until each says it no longer has the file,
//   3. waits for the places' storage to drop its own recovery copies,
//   4. has each place delete the account record, on the owner's signed request,
//   5. removes its own records about the vault and signs the certificate.
// Anything not confirmed keeps the request open and is named in its status, so the certificate
// never says more than the places answered.
import { vaultErase as VERASE, accountErase as ACCERASE, erasureCertificate as ECERT } from "../lib/signed.js";
import { ERASE_WAIT_MS, KEEP_CUTOFF_MS, ERASE_ID_RE, STORAGE_BACKUP_DAYS, ERASURE_KEPT } from "../lib/erase.js";
import { RESTORE_CUTOFF_MS } from "../lib/state.js";
import { sha256hex } from "../lib/vpsig.js";
import { canon, b64, randomBytes } from "../lib/util.js";

const DAY = 86400e3;
const HTTPError = (status, message) => Object.assign(new Error(message), { status });

export function createErasure({ repo, places, now, signer, svc, inPool, lockFile, allPlacesAccept, hasErase, tell, forget = () => {}, skewMs, log = () => {} }) {
  const doc = (tip) => repo.docs.get("erase", tip, null);
  const save = (d) => repo.docs.put("erase", d.tip_id, d);
  const waiting = (tip) => doc(tip)?.state === "waiting";
  // A file belongs to the account it is billed to: files this person added to someone else's
  // shared folder stay with that folder (repo.objects.billed).

  // Files the owner's device still has to move to Trash: also those this page may not list, like
  // one an editor just added to their shared folder.
  const LIST_MAX = 2000;
  const toTrash = (tip) => repo.objects.billedOpen(tip, LIST_MAX).map((o) => ({ id: o.object_id, by_me: o.owner === tip }));
  // Once the vault is kept: what the deletion moved to Trash, so the page brings back that and no
  // more, on this open or a later one. Files too close to their Trash date cannot come back.
  function toRestore(d) {
    const r = repo.objects.erasedTrash(d.tip_id, now() + RESTORE_CUTOFF_MS, LIST_MAX);
    return { to_restore: r.files.map((o) => ({ id: o.object_id, by_me: o.owner === d.tip_id })), to_restore_total: r.total };
  }
  const keepUntil = (d) => d.until - KEEP_CUTOFF_MS;
  const waitingId = (tip) => { const d = doc(tip); return d?.state === "waiting" ? d.id : null; };

  function view(tip, { list = false, restore = false } = {}) {
    const d = doc(tip); if (!d) return { state: "none", certificates: [] };
    return { state: d.state, request_id: d.id, at: d.at, until: d.until, keep_until: keepUntil(d), ...(d.kept_at ? { kept_at: d.kept_at } : {}), ...(d.waiting_on ? { waiting_on: d.waiting_on } : {}), ...(list && d.state === "waiting" ? { to_trash: toTrash(tip) } : {}), ...(restore && d.state === "kept" ? toRestore(d) : {}), certificates: d.certificates ?? [] };
  }

  // A place that has this TIP-ID's account record says which vault it is.
  async function namesAnother(tip, acctPub) {
    const r = await Promise.all([...places.values()].map((pl) => svc().call(pl, "GET", `/v1/vault/account/${encodeURIComponent(tip)}`).catch(() => null)));
    return r.some((x) => { const rec = x?.record ?? x; return typeof rec?.acct_pub === "string" && rec.acct_pub !== acctPub; });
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
        if (cur.state === "kept") return view(tipId, { restore: true });
        // Later than this there may be no time to bring every file back: keeping would mislead.
        if (now() >= keepUntil(cur)) throw HTTPError(409, "It is too late to keep this vault. It is being deleted.");
        cur.state = "kept"; cur.kept_at = b.at; cur.keep = s; delete cur.waiting_on;
        // The request can no longer be used for anything.
        delete cur.statement; delete cur.cert;
        queue(cur, { kind: "vault_erase_kept", until: cur.until - RESTORE_CUTOFF_MS }); save(cur); await flush(cur);
        return view(tipId, { restore: true });
      }
      if (b.op !== "erase") throw HTTPError(400, "Bad request.");
      if (typeof b.acct_pub !== "string" || !b.acct_pub || b.acct_pub.length > 4096) throw HTTPError(400, "The request must name the vault it is for.");
      if (!hasErase(cert)) throw HTTPError(403, "Deleting a vault needs a fresh fingerprint or face check.");
      if (cur?.state === "waiting") return view(tipId);
      if (await namesAnother(tipId, b.acct_pub)) throw HTTPError(409, "This request names another vault. Reload and try again.");
      const t = now();
      const d = { tip_id: tipId, id: b.request_id, at: b.at, until: b.at + ERASE_WAIT_MS, state: "waiting", statement: s, cert, certificates: cur?.certificates ?? [], tell: cur?.tell ?? [] };
      // Nobody outside opens or adds anything from now on. Links stay off if the owner changes their mind.
      repo.tx(() => { repo.links.revokeAll(tipId, t); repo.drops.revokeAll(tipId, t); save(d); });
      queue(d, { kind: "vault_erase_started", until: d.until, keep_until: keepUntil(d) }); save(d); await flush(d);
      return view(tipId);
    } finally { release(); }
  }

  // What VP is told (it emails the owner, and removes its own copy of a recovery code once the
  // vault is gone). Kept until VP answers, and tried again on every pass.
  function queue(d, n) { d.tell = [...(d.tell ?? []), { ...n, request_id: d.id }].slice(-10); }
  async function flush(d) {
    // One message VP refuses never holds back the others.
    for (const n of [...(d.tell ?? [])]) if (await tell(d.tip_id, n)) { d.tell = d.tell.filter((x) => x !== n); save(d); }
  }

  // A place no longer has a file only when it says so itself in its own words. Every configured
  // place is asked, not only those listed for the file, so a copy left behind by a move is found.
  // A place that fails three times in a row is left alone until the next pass, and counts as still
  // having the rest, so one that hangs does not hold up everybody's deletion.
  const goneAnswer = (e) => e.status === 404 && /^No such file\.?$/.test(e.message);
  const DOWN_AFTER = 3;
  async function confirmFile(o, fails) {
    let hold = false, open = false; const purged = { ...(o.purged ?? {}) }, had = new Set(o.had ?? []);
    for (const id of new Set([...places.keys(), ...o.copies.map((c) => c.place_id)])) {
      if (purged[id]) continue;
      const pl = places.get(id); if (!pl || (fails.get(id) ?? 0) >= DOWN_AFTER) { open = true; continue; }
      try { const mt = await svc().meta(pl, o.object_id); fails.set(id, 0); had.add(id); if (mt.legal_hold) hold = true; else open = true; }
      catch (e) {
        if (goneAnswer(e)) { purged[id] = now(); fails.set(id, 0); continue; }
        open = true; if (!(e.status >= 400 && e.status < 500 && e.status !== 429)) fails.set(id, (fails.get(id) ?? 0) + 1);
      }
    }
    // Only these two fields, on the record as it is now: it may have changed while places answered.
    if (Object.keys(purged).length !== Object.keys(o.purged ?? {}).length || had.size !== (o.had ?? []).length) { const cur = repo.objects.get(o.object_id); if (cur) repo.objects.put({ ...cur, purged, had: [...had] }); }
    return { id: o.object_id, purged, kept_at: new Set([...o.copies.map((c) => c.place_id), ...had]), state: hold ? "held" : open ? "open" : "gone" };
  }
  // The longest any place's storage keeps recovery copies of what it deleted.
  const backupMs = (ids) => Math.max(STORAGE_BACKUP_DAYS, ...ids.map((id) => Number(places.get(id)?.backup?.lock_days) || 0)) * DAY;

  async function finish(tip, fails) {
    const release = await lockFile("erase:" + tip);
    try {
      const d = doc(tip); if (!d) return;
      await flush(d);
      if (d.state !== "waiting" || now() < d.until) return;
      const stop = (w) => { d.waiting_on = w; d.checked_at = now(); save(d); };
      const n = repo.objects.billedCount(tip);
      if (n.live) return stop({ in_trash: n.trash, not_in_trash: n.live - n.trash });
      // Only what the certificate needs stays in memory; a file nobody could check counts as open.
      const files = []; let asked = 0, open = 0, held = 0;
      for (const page of repo.objects.billed(tip, true)) {
        asked += page.length;
        await inPool(page, 4, async (o) => { const f = await confirmFile(o, fails); files.push(f); if (f.state === "open") open++; if (f.state === "held") held++; });
        await new Promise((r) => setImmediate(r));
      }
      open += asked - files.length;
      if (open || held) return stop({ ...(open ? { places_deleting: open } : {}), ...(held ? { legal_hold: held } : {}) });
      const perPlace = {}, keptAt = new Set(); let last = 0;
      for (const f of files) { for (const id of f.kept_at) { perPlace[id] = (perPlace[id] ?? 0) + 1; keptAt.add(id); } for (const at of Object.values(f.purged)) last = Math.max(last, at); }
      const clear = last ? last + backupMs([...keptAt]) : 0;
      if (now() < clear) return stop({ storage_backups_until: clear });
      // The account record (the vault's keys, locked) at every place.
      if (!(await allPlacesAccept("account-erase"))) return stop({ places_not_ready: true });
      const order = ACCERASE.sign({ t: "tip-vault-account-erase", v: 1, tip_id: tip, request_id: d.id, request_sha256: sha256hex(canon(d.statement.body)), at: now() }, signer().sk);
      const failed = [], unlisted = [];
      for (const pl of places.values()) { try { await svc().call(pl, "DELETE", "/v1/vault/account", { request: d.statement, cert: d.cert, order }); } catch (e) { (e.status === 409 && /still keeps files/.test(e.message) ? unlisted : failed).push(pl.id); log("account erase", pl.id, e?.message); } }
      // unlisted_files: a place keeps a file this service has no record of. Its operator must look.
      if (failed.length || unlisted.length) return stop({ ...(failed.length ? { account_records: failed } : {}), ...(unlisted.length ? { unlisted_files: unlisted } : {}) });
      const ids = files.map((f) => f.id).sort(), t = now();
      // A file that arrived while places answered is not on the list: start over on the next pass.
      if (repo.objects.billedCount(tip).live) return stop({ in_trash: 0, not_in_trash: repo.objects.billedCount(tip).live });
      repo.eraseLegacy(tip, ids);
      const certificate = ECERT.sign({
        t: "tip-vault-erasure-certificate", v: 1, certificate_id: b64(randomBytes(16)), request_id: d.id, tip_id: tip,
        requested_at: d.at, issued_at: t, files: ids.length, files_sha256: sha256hex(canon(ids)),
        places: Object.entries(perPlace).sort(([a], [b]) => (a < b ? -1 : 1)).map(([place_id, k]) => ({ place_id, files: k })),
        places_asked: ids.length ? [...places.keys()].sort() : [],
        last_confirmed_at: last || null, storage_backups_ended_at: clear || null, account_records: [...places.keys()].sort(),
        // The account records were deleted just now, so the storage may still hold recovery copies of them.
        account_backups_until: t + backupMs([...places.keys()]),
        removed: ["files", "account-records", "service-records"], kept: Object.keys(ERASURE_KEPT),
      }, signer().sk);
      // The removal and the certificate are one write: never one without the other.
      const done = { tip_id: tip, id: d.id, at: d.at, until: d.until, state: "done", certificates: [...(d.certificates ?? []), certificate].slice(-20), tell: d.tell ?? [] };
      queue(done, { kind: "vault_erased", certificate });
      repo.tx(() => { repo.eraseAccount(tip, ids, t); forget(tip); save(done); });
      repo.compact();
      await flush(done);
    } finally { release(); }
  }
  let running = null;
  async function pass() { const fails = new Map(); for (const tip of repo.docs.keys("erase")) await finish(tip, fails).catch((e) => log("vault erasure", e?.message)); }
  // One pass at a time: a long one is joined, never doubled.
  const run = () => (running ??= pass().finally(() => { running = null; }));

  // For operations: every request not finished yet, and what it waits for.
  const open = () => repo.docs.keys("erase").map((tip) => ({ tip_id: tip, ...view(tip) })).filter((x) => x.state === "waiting").map(({ certificates: _c, ...x }) => x);
  return { request, view, waiting, waitingId, run, open };
}
