"use strict";

// Off-DAG index of committed site snapshots. For each SITE_SNAPSHOT this node
// fetches the fingerprint pack named by pack_hash, checks it against the signed
// record (hash, header, Merkle root, page count), and indexes its pages so
// similar search and page reads can name "page P of site D, snapshot S".
// Node-local, advisory and rebuildable: nothing here touches consensus state.

const path = require("path");
const { Worker } = require("worker_threads");
const { performance } = require("perf_hooks");
const { PROFILE: IMAGE_PROFILE } = require("tip-content-fingerprint/src/image");
const { shake256, shake256Incremental } = require("../../../shared/crypto");
const { nowMs } = require("../../../shared/time");
const { SITE_INGEST, SITE_SNAPSHOT, ORIGIN_LABELS } = require("../../../shared/constants");
const { CONTENT_GRACE } = require("../../../shared/protocol-constants");
const { siteKey, liveBindingFor } = require("../validators/business-rules");
const { buildIngestRows } = require("./ingest");
const { checkPack, packError: _fail, pagePictures, siteLabelOf } = require("./site-pack");
const { writesBehind } = require("./index-lane");

const { PENDING, INDEXING, DONE, FAILED, MISMATCH, PRIVATE, PRUNED } = SITE_INGEST.STATES;
const { PARTS, PART_SEPARATOR } = SITE_INGEST;
const WORKER_FILE = path.join(__dirname, "site-pack-worker.js");
const NO_SOURCE = "no archive source configured";

function pageKeyFor(snapshotTx, url) {
  return `${SITE_INGEST.PAGE_KEY_PREFIX}${snapshotTx}:${shake256(url).slice(0, 16)}`;
}

function partKeyFor(pageKey, kind, n = 0) {
  if (kind === PARTS.TEXT) return pageKey;
  return `${pageKey}${PART_SEPARATOR}${kind === PARTS.IMAGE ? `${SITE_INGEST.IMAGE_PART}${n}` : SITE_INGEST.EXTRAS_PART}`;
}

// The page version a part's index rows are stored under.
function pageKeyOfPart(key) {
  const at = key.indexOf(PART_SEPARATOR);
  return at === -1 ? key : key.slice(0, at);
}

function isExtrasPart(key) {
  return key.endsWith(`${PART_SEPARATOR}${SITE_INGEST.EXTRAS_PART}`);
}

function isSitePageKey(key) {
  return typeof key === "string" && key.startsWith(SITE_INGEST.PAGE_KEY_PREFIX);
}

function snapshotTxOf(key) {
  const pageKey = pageKeyOfPart(key);
  return pageKey.slice(SITE_INGEST.PAGE_KEY_PREFIX.length, pageKey.lastIndexOf(":"));
}

// Owner and profile are in it, so a new site owner or fingerprint profile indexes the part again.
function partHash(kind, profile, id, owner) {
  return shake256(`${kind}\n${profile}\n${id}\n${owner}`);
}

// The owner a snapshot's pages are indexed under: the site's owner when it was taken, else its signer.
function snapshotOwner(dag, record) {
  const binding = liveBindingFor(dag, record.domain, Number(record.registered_at));
  return binding ? binding.tip_id : record.signer_tip_id;
}

// A page whose final URL left the site (login provider, shop platform) is kept
// for the root and proofs but never indexed or served.
function onSite(url, domain) {
  let host;
  try { host = new URL(url).hostname; } catch { return false; }
  return siteKey(host) === domain;
}

const _yield = () => new Promise((resolve) => setImmediate(resolve));

// Checks the pack on a worker thread and yields its leaf pages a batch at a
// time; the bytes move to the worker without a copy.
async function* _packBatches(record, bytes, onWorker, info = {}) {
  const worker = new Worker(WORKER_FILE, {
    workerData: {
      record: {
        domain: record.domain, seq: Number(record.seq), page_count: Number(record.page_count), root: record.root,
        profile: record.profile, origin_code: record.origin_code ?? null,
      },
      bytes,
      batchPages: SITE_INGEST.PACK_BATCH_PAGES,
    },
    transferList: [bytes.buffer],
    resourceLimits: { maxOldGenerationSizeMb: SITE_INGEST.WORKER_HEAP_MB },
  });
  onWorker(worker);
  const inbox = [];
  let waiter = null;
  const deliver = (item) => {
    if (waiter) { const w = waiter; waiter = null; w(item); } else inbox.push(item);
  };
  worker.on("message", (m) => deliver({ m }));
  worker.on("error", (err) => deliver({ err }));
  worker.on("exit", (code) => deliver({ exit: code }));
  const timer = setTimeout(() => {
    deliver({ err: Object.assign(new Error("pack check timed out"), { code: "pack_check_timeout" }) });
    worker.terminate();
  }, SITE_INGEST.CHECK_TIMEOUT_MS);
  const next = () => (inbox.length ? Promise.resolve(inbox.shift()) : new Promise((resolve) => { waiter = resolve; }));
  try {
    while (true) {
      const { m, err, exit } = await next();
      if (err) {
        const code = err.code === "ERR_WORKER_OUT_OF_MEMORY" ? "pack_too_large" : (err.code === "pack_check_timeout" ? err.code : "pack_check_failed");
        throw _fail(`pack check failed: ${err.message}`, code);
      }
      if (!m) throw _fail(`pack worker stopped (exit ${exit})`, "pack_check_failed");
      if (m.type === "error") throw _fail(m.message, m.code, m.permanent);
      // The timeout bounds the check; indexing then paces itself on the write queue.
      if (m.type === "ready") { clearTimeout(timer); info.labeled = !!m.labeled; }
      if (m.type === "done") return;
      if (m.type === "batch") yield m.pages;
      worker.postMessage("next");
    }
  } finally {
    clearTimeout(timer);
    onWorker(null);
    await worker.terminate();
  }
}

function keysOf(row) {
  return row && row.paragraph_keys ? row.paragraph_keys.split(" ").filter(Boolean) : [];
}

// A page against the same URL in the previous snapshot. Shared by ingest and the
// page read so both give the same answer: `changed` is null for a page new in this
// snapshot, `kept` the share of the previous version's paragraph keys still present.
function pageChange(prev, pageHash, keys) {
  if (!prev) return { changed: null, kept: null };
  const prevKeys = keysOf(prev);
  const have = new Set(keys);
  return {
    changed: prev.page_hash !== pageHash,
    kept: prevKeys.length ? prevKeys.filter((k) => have.has(k)).length / prevKeys.length : null,
  };
}

// Sites are not AI-scanned, so a page label gets the content rule's unflagged window.
const labelChangeWindowMs = () => CONTENT_GRACE.UNFLAGGED_MS;

// A page's label in this snapshot from its row in the base version (null: a new page) and the
// label the pack states (undefined: no statement, the state carries over). A change follows
// UPDATE_ORIGIN for content: once, within the window from the first label; never removed.
function nextLabel(prior, stated, atMs, url = "") {
  const was = prior && prior.origin_code != null ? prior.origin_code : null;
  if (stated === undefined || stated === was) {
    return was === null
      ? { origin_code: null, origin_at: null, origin_changes: 0 }
      : { origin_code: was, origin_at: Number(prior.origin_at), origin_changes: Number(prior.origin_changes) || 0 };
  }
  if (was === null) return { origin_code: stated, origin_at: atMs, origin_changes: 0 };
  if (stated === null) throw _fail(`${url}: label ${was} cannot be removed`, "label_removed", true);
  if (Number(prior.origin_changes) || atMs - Number(prior.origin_at) > labelChangeWindowMs()) {
    throw _fail(`${url}: label ${was} is locked`, "label_locked", true);
  }
  return { origin_code: stated, origin_at: Number(prior.origin_at), origin_changes: 1 };
}

// A page row's label as the API shows it. A labeled page is locked once changed or past the
// window; an unlabeled one can still get its first label.
function pageLabelView(row, atMs) {
  const code = row && row.origin_code != null ? row.origin_code : null;
  return {
    origin_code: code,
    origin_label: code ? ORIGIN_LABELS[code] : null,
    origin_at: code && row.origin_at != null ? Number(row.origin_at) : null,
    origin_locked: !!code && (Number(row.origin_changes) > 0 || atMs - Number(row.origin_at) > labelChangeWindowMs()),
  };
}

function createSiteIngest({ dag, sources = [], fetchImpl = globalThis.fetch, log = console, now = nowMs, keepSnapshots = SITE_INGEST.KEEP_SNAPSHOTS } = {}) {
  const urls = sources.map((s) => String(s).replace(/\/+$/, "")).filter(Boolean);
  // A snapshot parked for want of a source is due as soon as one is configured.
  const waiting = (st) => Number(st.next_attempt_at) > now() && !(urls.length && st.last_error === NO_SOURCE);
  const queue = [];
  const queued = new Set();
  const known = new Set();   // snapshot tx ids already done or queued, so reconcile skips them
  let draining = null;
  let stopped = false;
  let timers = [];
  let warnedNoSource = false;
  let worker = null;
  let current = null;        // the snapshot being processed: never queued twice

  function enqueue(snapshotTx) {
    if (stopped || queued.has(snapshotTx) || snapshotTx === current) return;
    queued.add(snapshotTx);
    known.add(snapshotTx);
    queue.push(snapshotTx);
    if (!draining) draining = new Promise((resolve) => setImmediate(() => _drain().finally(resolve)));
  }

  async function _drain() {
    try {
      while (queue.length && !stopped) {
        const tx = queue.shift();
        queued.delete(tx);
        current = tx;
        try {
          await processSnapshot(tx);
        } catch (err) {
          log.warn?.(`site ingest: ${tx.slice(0, 16)} crashed: ${err.message}`);
        } finally {
          current = null;
        }
      }
    } finally {
      draining = null;
    }
  }

  // Resolves once the queue is empty (tests and orderly shutdown).
  async function idle() {
    while (draining) await draining;
  }

  // Hashed as it arrives, so the pack is never hashed in one pass.
  async function _download(res) {
    const declared = Number(res.headers.get("content-length"));
    if (Number.isFinite(declared) && declared > SITE_INGEST.MAX_PACK_BYTES) throw _fail(`pack is ${declared} bytes`, "pack_too_large");
    const hash = shake256Incremental();
    const chunks = [];
    let size = 0;
    for await (const chunk of res.body) {
      size += chunk.length;
      if (size > SITE_INGEST.MAX_PACK_BYTES) throw _fail("pack exceeds the size cap", "pack_too_large");
      hash.update(chunk);
      chunks.push(chunk);
    }
    // A buffer of its own (never a pooled slice), so it can be transferred to the worker.
    const bytes = new Uint8Array(size);
    let at = 0;
    for (const c of chunks) { bytes.set(c, at); at += c.length; }
    return { bytes, hash: hash.digest("hex") };
  }

  // Any byte-identical copy will do: each source is tried until one serves
  // bytes with the right hash.
  async function fetchPack(record) {
    const errors = [];
    for (const base of urls) {
      const ac = new AbortController();
      const timer = setTimeout(() => ac.abort(), SITE_INGEST.FETCH_TIMEOUT_MS);
      try {
        const res = await fetchImpl(`${base}/api/archive/pack/${record.pack_hash}`, {
          headers: { "Accept": "application/gzip", "User-Agent": "TIP-Node/1.0" },
          signal: ac.signal,
          redirect: "follow",
        });
        if (!res.ok) throw _fail(`HTTP ${res.status}`, "pack_http_error");
        const { bytes, hash } = await _download(res);
        if (hash !== record.pack_hash) throw _fail("served bytes do not match pack_hash", "pack_hash_mismatch");
        return { bytes, source: base };
      } catch (err) {
        errors.push(`${base}: ${err.message}`);
      } finally {
        clearTimeout(timer);
      }
    }
    throw _fail(`no source served the pack (${errors.join("; ") || "none tried"})`, "pack_unavailable");
  }

  // Room in the write queue first; then the queued writes must land, and the job rests
  // as long as they took (the same pacing as indexing).
  async function _paced(write) {
    while (!stopped && _writesBehind()) await new Promise((resolve) => setTimeout(resolve, SITE_INGEST.WRITE_WAIT_MS));
    if (stopped) throw _fail("ingest stopped", "ingest_stopped");
    const started = performance.now();
    write();
    await dag.flush();
    const took = performance.now() - started;
    if (took >= 1) await new Promise((resolve) => setTimeout(resolve, took));
  }

  async function _pacedChunks(list, write) {
    for (let i = 0; i < list.length; i += SITE_INGEST.PRUNE_BATCH) {
      const batch = list.slice(i, i + SITE_INGEST.PRUNE_BATCH);
      await _paced(() => write(batch));
    }
  }

  // Index rows go first: an interrupted delete leaves part rows naming them, found again next time.
  async function _drop({ stores, parts, pages }) {
    await _pacedChunks(stores, (b) => dag.deleteSiteIndexRows(b));
    await _pacedChunks(parts, (b) => dag.deleteSitePageParts(b));
    await _pacedChunks(pages, (b) => dag.deleteSitePages(b));
  }

  // Drops what an earlier part-way run left for this snapshot (its pages, their parts and
  // the index rows stored under them), so a retry rebuilds every row with this run's reuse choices.
  async function _clearPartial(snapshotTx) {
    const rows = await dag.listSitePages(snapshotTx);
    const parts = await dag.listSitePageParts(snapshotTx);
    const own = new Set(rows.map((r) => r.page_key));
    const stores = new Set(parts.filter((x) => own.has(pageKeyOfPart(x.store_key))).map((x) => x.store_key));
    for (const r of rows) stores.add(r.page_key);
    await _drop({ stores: [...stores], parts, pages: [...own] });
  }

  // Keeps the index of a site's newest keepSnapshots indexed snapshots. An older one loses
  // its pages, their parts and the index rows stored under them, except rows a kept page
  // still uses: a page row stays while it stores such a part. A pruned snapshot still
  // holding some is revisited on later passes.
  async function pruneDomain(domain) {
    const kept = [];
    const older = [];
    let before = null;
    while (true) {
      const snaps = dag.listSiteSnapshots(domain, { before, limit: SITE_SNAPSHOT.LIST_MAX });
      if (!snaps.length) break;
      for (const snap of snaps) {
        const st = await dag.getSiteIngest(snap.tx_id);
        if (!st) continue;
        if (st.state === DONE && kept.length < keepSnapshots) kept.push(snap);
        else if (st.state === DONE || (st.state === PRUNED && Number(st.pages) > 0)) older.push({ snap, st });
      }
      before = Number(snaps[snaps.length - 1].seq);
      if (before <= 1) break;
    }
    if (!older.length) return 0;
    const inUse = new Set();
    for (const snap of kept) for (const x of await dag.listSitePageParts(snap.tx_id)) inUse.add(x.store_key);
    let dropped = 0;
    for (const { snap, st } of older) {
      const rows = await dag.listSitePages(snap.tx_id);
      const parts = await dag.listSitePageParts(snap.tx_id);
      const own = new Set(rows.map((r) => r.page_key));
      const stored = parts.filter((x) => own.has(pageKeyOfPart(x.store_key)));
      const keep = new Set(stored.filter((x) => inUse.has(x.store_key)).map((x) => x.store_key));
      const keepPages = new Set([...keep].map(pageKeyOfPart));
      const drop = rows.filter((r) => !keepPages.has(r.page_key));
      await _drop({
        stores: stored.filter((x) => !keep.has(x.store_key)).map((x) => x.store_key),
        parts: parts.filter((x) => !keep.has(x.store_key)),
        pages: drop.map((r) => r.page_key),
      });
      dropped += drop.length;
      dag.saveSiteIngest({ ...st, state: PRUNED, pages: rows.length - drop.length, next_attempt_at: Number.MAX_SAFE_INTEGER, updated_at: now() });
    }
    await dag.flush();
    log.info?.(`site ingest: ${domain}: pruned ${older.length} snapshot(s) beyond the newest ${keepSnapshots}, ${dropped} page rows removed`);
    return older.length;
  }

  // The version a snapshot's page labels are checked against: the newest earlier public one
  // this node indexed. Mismatched ones never count. A newer one still unresolved is waited for,
  // so nodes decide from the same history, until LABEL_BASE_WAIT_MS after this commit.
  async function _labelBase(record) {
    const patient = now() - Number(record.registered_at) < SITE_INGEST.LABEL_BASE_WAIT_MS;
    let before = Number(record.seq);
    let skipped = null;
    while (before > 1) {
      const snaps = dag.listSiteSnapshots(record.domain, { before, limit: SITE_SNAPSHOT.LIST_MAX });
      if (!snaps.length) break;
      for (const snap of snaps) {
        if (snap.visibility === SITE_SNAPSHOT.VISIBILITY.PRIVATE) continue;
        const st = await dag.getSiteIngest(snap.tx_id);
        if (st && st.state === MISMATCH) continue;
        if (st && st.state === DONE) return { base: snap, waitFor: null, skipped };
        // Its rows are gone; only an old snapshot indexed late meets one.
        if (st && st.state === PRUNED) return { base: null, waitFor: null, skipped };
        if (patient) return { base: null, waitFor: snap, skipped };
        skipped = skipped || snap;
      }
      before = Number(snaps[snaps.length - 1].seq);
    }
    return { base: null, waitFor: null, skipped };
  }

  // Index rows are reused from the newest earlier snapshot this node fully indexed:
  // the previous one, unless it was private, failed or mismatched.
  async function _reuseSourceTx(record) {
    if (!record.prev_snapshot_tx) return null;
    const prevState = await dag.getSiteIngest(record.prev_snapshot_tx);
    if (prevState && prevState.state === DONE) return record.prev_snapshot_tx;
    const earlier = dag.listSiteSnapshots(record.domain, { before: Number(record.seq), limit: SITE_INGEST.REUSE_LOOKBACK });
    for (const snap of earlier) {
      const st = await dag.getSiteIngest(snap.tx_id);
      if (st && st.state === DONE) return snap.tx_id;
    }
    return null;
  }

  // url -> (part hash -> the key its index rows are stored under), from the reuse source.
  async function _reusableParts(record) {
    const out = new Map();
    const sourceTx = await _reuseSourceTx(record);
    if (!sourceTx) return out;
    const urlOf = new Map();
    for (const r of await dag.listSitePages(sourceTx)) urlOf.set(r.page_key, r.url);
    for (const x of await dag.listSitePageParts(sourceTx)) {
      const url = urlOf.get(x.page_key);
      if (!x.part_hash || !url) continue;
      if (!out.has(url)) out.set(url, new Map());
      out.get(url).set(x.part_hash, x.store_key);
    }
    return out;
  }

  const _writesBehind = () => writesBehind(dag);

  // Pages arrive in batches from the pack worker. Index rows are written once per
  // slice (SLICE_MS of work or MAX_SLICE_ROWS rows), one call per table; the ingest
  // then waits for those writes to land and rests as long as they took, so commits
  // never queue behind more than one small slice and a pack never piles up rows.
  // `labelBase`: the version page labels are checked against (null: every page is new).
  // `info.labeled` is set by the pack worker before the first batch.
  async function indexSnapshot(record, batches, onProgress = () => {}, labelBase = null, info = {}) {
    const createdAt = now();
    const owner = snapshotOwner(dag, record);
    const prevByUrl = new Map();
    if (record.prev_snapshot_tx) {
      for (const r of await dag.listSitePages(record.prev_snapshot_tx)) prevByUrl.set(r.url, r);
    }
    let priorByUrl = new Map();
    if (labelBase && labelBase.tx_id === record.prev_snapshot_tx) {
      priorByUrl = prevByUrl;
    } else if (labelBase) {
      for (const r of await dag.listSitePages(labelBase.tx_id)) priorByUrl.set(r.url, r);
    }
    const committedAt = Number(record.registered_at);
    const recordLabel = record.origin_code ?? null;
    const labels = [];
    const reuseByUrl = await _reusableParts(record);
    const pending = { pages: [], parts: [], fingerprints: [], bands: [], codes: [], passages: [] };
    const pendingRows = () => Object.values(pending).reduce((n, list) => n + list.length, 0);
    // Pages and parts land before the index rows they name, so a part-way run is cleared from them.
    const writeSlice = async () => {
      if (!pendingRows()) return;
      const started = performance.now();
      if (pending.pages.length) dag.saveSitePages(pending.pages);
      if (pending.parts.length) dag.saveSitePageParts(pending.parts);
      if (pending.fingerprints.length) dag.savePerceptualFingerprints(pending.fingerprints);
      if (pending.bands.length) dag.saveMinhashBands(pending.bands);
      if (pending.codes.length) dag.savePhashCodes(pending.codes);
      if (pending.passages.length) dag.saveDocumentPassages(pending.passages);
      for (const k of Object.keys(pending)) pending[k] = [];
      await dag.flush();
      onProgress(pages);
      const took = performance.now() - started;
      if (took >= 1) await new Promise((resolve) => setTimeout(resolve, took));
    };
    const addFingerprint = (fp, key, componentIdx) => {
      const r = buildIngestRows(fp, { ctid: key, componentIdx, createdAt });
      if (!r) return;
      pending.fingerprints.push(r.fingerprint);
      for (const b of r.bands) pending.bands.push(b);
      for (const c of r.codes) pending.codes.push(c);
    };
    const addPassages = (keys, key) => {
      for (const k of keys) pending.passages.push({ profile: SITE_INGEST.PASSAGE_PROFILE, passage_key: k, owner, ctid: key, component_idx: 0, unit: null });
    };
    // A part whose content and owner equal this URL's part in the reuse source points at those
    // rows; any other is written under its own key in this snapshot.
    const placePart = (pageKey, earlier, kind, profile, id, storeKey, write) => {
      const hash = typeof id === "string" ? partHash(kind, profile, id, owner) : null;
      const reused = hash && earlier ? earlier.get(hash) : undefined;
      if (!reused) write(storeKey);
      pending.parts.push({ page_key: pageKey, store_key: reused || storeKey, part_hash: hash, kind, seq: record.seq, snapshot_tx: record.tx_id });
    };
    let pages = 0;
    let offsite = 0;
    let sliceStart = performance.now();
    for await (const batch of batches) {
      for (const p of batch) {
        while (!stopped && _writesBehind()) {
          await new Promise((resolve) => setTimeout(resolve, SITE_INGEST.WRITE_WAIT_MS));
          sliceStart = performance.now();
        }
        if (stopped) throw _fail("ingest stopped", "ingest_stopped");
        const key = pageKeyFor(record.tx_id, p.url);
        const keys = Array.isArray(p.paragraph_keys) ? [...new Set(p.paragraph_keys.filter((k) => typeof k === "string" && k.length <= 16))] : [];
        // Extras (text loaded after the server HTML) are searched as this page's, but stay out of
        // its key total, so a score and `kept` describe the signed text.
        const extras = p.extras && typeof p.extras === "object" ? p.extras : null;
        const own = new Set(keys);
        const extraKeys = extras && Array.isArray(extras.paragraph_keys)
          ? [...new Set(extras.paragraph_keys.filter((k) => typeof k === "string" && k.length <= 16 && !own.has(k)))] : [];
        const away = !onSite(p.url, record.domain);
        const prev = prevByUrl.get(p.url);
        // A legacy pack's record labels every page; an empty one states nothing.
        const stated = info.labeled ? (p.origin_code ?? null) : (recordLabel === null ? undefined : recordLabel);
        const label = nextLabel(priorByUrl.get(p.url) || null, stated, committedAt, p.url);
        labels.push(label.origin_code);
        pending.pages.push({
          page_key: key, snapshot_tx: record.tx_id, domain: record.domain, seq: record.seq, url: p.url,
          text_hash: p.text_hash, page_hash: p.page_hash, offsite: away,
          ...pageChange(prev, p.page_hash, keys),
          paragraph_keys: keys.join(" "), proof: typeof p.proof === "string" ? p.proof : null, created_at: createdAt,
          ...label,
        });
        pages++;
        if (away) {
          offsite++;
        } else {
          const earlier = reuseByUrl.get(p.url);
          const ids = p.part_ids;
          placePart(key, earlier, PARTS.TEXT, record.profile, ids.text, key, (k) => {
            if (p.text && p.text.kind === "text") addFingerprint(p.text, k, 0);
            addPassages(keys, k);
          });
          pagePictures(p).forEach(({ id, img }, i) => {
            placePart(key, earlier, PARTS.IMAGE, IMAGE_PROFILE, id, partKeyFor(key, PARTS.IMAGE, i + 1), (k) => {
              addFingerprint({ kind: "image", profile: IMAGE_PROFILE, pdq: img.pdq, quality: img.quality ?? null, media_id: img.media_id ?? null }, k, 0);
            });
          });
          if (ids.extras) {
            placePart(key, earlier, PARTS.EXTRAS, record.profile, ids.extras, partKeyFor(key, PARTS.EXTRAS), (k) => {
              if (extras.text && extras.text.kind === "text" && extras.text.tier === "char") addFingerprint(extras.text, k, 0);
              addPassages(extraKeys, k);
            });
          }
        }
        if (pendingRows() >= SITE_INGEST.MAX_SLICE_ROWS) {
          await writeSlice();
          sliceStart = performance.now();
        } else if (performance.now() - sliceStart >= SITE_INGEST.SLICE_MS) {
          await _yield();
          sliceStart = performance.now();
        }
      }
    }
    await writeSlice();
    await dag.flush();
    if (offsite) log.warn?.(`site ingest: ${record.domain} seq ${record.seq}: ${offsite} off-site page(s) kept out of the index`);
    const site = siteLabelOf(labels);
    return { pages, offsite, labels: site.counts, site_label: site.label };
  }

  async function processSnapshot(snapshotTx) {
    const record = dag.getSiteSnapshot(snapshotTx);
    if (!record) return null;
    const prior = await dag.getSiteIngest(snapshotTx);
    if (prior && (prior.state === DONE || prior.state === MISMATCH || prior.state === PRIVATE || prior.state === PRUNED)) return prior;
    if (prior && waiting(prior)) return prior;
    const base = {
      snapshot_tx: snapshotTx, domain: record.domain, seq: record.seq,
      attempts: (prior ? Number(prior.attempts) : 0) + 1, updated_at: now(),
    };
    if (record.visibility === SITE_SNAPSHOT.VISIBILITY.PRIVATE) {
      const row = { ...base, attempts: 0, state: PRIVATE, next_attempt_at: Number.MAX_SAFE_INTEGER, last_error: null };
      dag.saveSiteIngest(row);
      return row;
    }
    if (!urls.length) {
      if (!warnedNoSource) log.warn?.("site ingest: TIP_SITE_ARCHIVE_URLS is empty, snapshots are recorded but not indexed");
      warnedNoSource = true;
      const row = { ...base, attempts: base.attempts - 1, state: PENDING, next_attempt_at: now() + SITE_INGEST.RETRY_MAX_MS, last_error: NO_SOURCE };
      dag.saveSiteIngest(row);
      return row;
    }
    const { base: labelBase, waitFor, skipped } = await _labelBase(record);
    if (waitFor) {
      const row = { ...base, attempts: base.attempts - 1, state: PENDING, next_attempt_at: now() + SITE_INGEST.RETRY_BASE_MS, last_error: `waiting for version ${waitFor.seq}` };
      dag.saveSiteIngest(row);
      return row;
    }
    if (skipped) log.warn?.(`site ingest: ${record.domain} seq ${record.seq}: label_base_skipped, version ${skipped.seq} is not indexed; labels are checked against ${labelBase ? `version ${labelBase.seq}` : "no earlier version"}`);
    let began = false;
    try {
      const { bytes, source } = await fetchPack(record);
      if (prior && (prior.state === INDEXING || prior.state === FAILED)) await _clearPartial(snapshotTx);
      const indexing = (pages) => dag.saveSiteIngest({ ...base, state: INDEXING, pages, next_attempt_at: 0, last_error: null, source });
      indexing(0);
      began = true;
      let saved = now();
      const progress = (pages) => {
        if (now() - saved < SITE_INGEST.PROGRESS_MS) return;
        saved = now();
        indexing(pages);
      };
      const info = { labeled: false };
      const out = await indexSnapshot(record, _packBatches(record, bytes, (w) => { worker = w; }, info), progress, labelBase, info);
      const row = {
        ...base, state: DONE, next_attempt_at: 0, last_error: null, pages: out.pages, offsite: out.offsite, source,
        labels: JSON.stringify(out.labels), site_label: out.site_label,
      };
      dag.saveSiteIngest(row);
      log.info?.(`site ingest: ${record.domain} seq ${record.seq} indexed, ${out.pages} pages (${out.offsite} off-site) from ${source}`);
      try {
        // Writes are queued and reads go to the store: the "done" row must land
        // first, or this pass would not count the snapshot just indexed.
        await dag.flush();
        await pruneDomain(record.domain);
      } catch (err) {
        if (err.code !== "ingest_stopped") log.warn?.(`site ingest: pruning ${record.domain} failed: ${err.message}`);
      }
      return row;
    } catch (err) {
      if (err.code === "ingest_stopped" || stopped) return null;
      // A label refusal surfaces mid-index: a mismatch is never retried, so its rows go now.
      if (err.permanent && began) {
        await _clearPartial(snapshotTx).catch((e) => log.warn?.(`site ingest: clearing ${snapshotTx.slice(0, 16)} failed: ${e.message}`));
      }
      const delay = Math.min(SITE_INGEST.RETRY_BASE_MS * 2 ** (base.attempts - 1), SITE_INGEST.RETRY_MAX_MS);
      const row = {
        ...base, state: err.permanent ? MISMATCH : FAILED, last_error: `${err.code || "error"}: ${err.message}`.slice(0, 2000),
        next_attempt_at: err.permanent ? Number.MAX_SAFE_INTEGER : now() + delay,
      };
      dag.saveSiteIngest(row);
      log.warn?.(err.permanent
        ? `site ingest: ${record.domain} seq ${record.seq} does not match its record (${row.last_error}), not retried`
        : `site ingest: ${record.domain} seq ${record.seq} try ${base.attempts} did not index (${row.last_error}), retry in ${Math.round(delay / 1000)} s`);
      return row;
    }
  }

  // Every committed snapshot not yet indexed, including those that arrived by
  // state sync rather than through this node's commit path. Queued per domain in
  // seq order, not tx id order, so each finds its predecessor indexed (page
  // changes and index reuse read it).
  async function reconcile() {
    let after = "";
    const due = [];
    while (!stopped) {
      const batch = dag.listSiteSnapshotsAfter(after, 500);
      if (!batch.length) break;
      for (const r of batch) {
        if (known.has(r.tx_id)) continue;
        const st = await dag.getSiteIngest(r.tx_id);
        if (st && (st.state === DONE || st.state === MISMATCH || st.state === PRIVATE || st.state === PRUNED)) { known.add(r.tx_id); continue; }
        if (!st || !waiting(st)) due.push({ tx_id: r.tx_id, domain: r.domain, seq: Number(r.seq) });
      }
      after = batch[batch.length - 1].tx_id;
      await _yield();
    }
    due.sort((a, b) => (a.domain === b.domain ? a.seq - b.seq : (a.domain < b.domain ? -1 : 1)));
    for (const r of due) enqueue(r.tx_id);
  }

  async function retryDue() {
    for (const r of await dag.listSiteIngestsDue(now())) enqueue(r.snapshot_tx);
  }

  function start() {
    reconcile().catch((err) => log.warn?.(`site ingest: reconcile failed: ${err.message}`));
    const every = (fn, ms) => {
      const t = setInterval(() => { fn().catch((err) => log.warn?.(`site ingest: ${err.message}`)); }, ms);
      t.unref?.();
      timers.push(t);
    };
    every(retryDue, SITE_INGEST.RETRY_BASE_MS);
    every(reconcile, SITE_INGEST.RECONCILE_MS);
  }

  function stop() {
    stopped = true;
    for (const t of timers) clearInterval(t);
    timers = [];
    if (worker) worker.terminate();
  }

  return { enqueue, idle, processSnapshot, pruneDomain, reconcile, retryDue, start, stop };
}

module.exports = { createSiteIngest, checkPack, pageKeyFor, partKeyFor, pageKeyOfPart, isExtrasPart, isSitePageKey, snapshotTxOf, snapshotOwner, onSite, keysOf, pageChange, nextLabel, pageLabelView };
