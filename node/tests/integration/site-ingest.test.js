/**
 * @file tests/integration/site-ingest.test.js
 * @description Off-DAG ingest of committed site snapshots, with the pack that
 * tip-site-archiver builds from Website Archive Test 1 and library 2.8.0:
 * the pack is checked against the signed record (hash, header, root, page
 * count), indexed, served page by page with a Merkle proof, compared with the
 * previous snapshot (changed / kept), and found by similar search.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const GATE = 1790000000000; // 2026-09-21: before every real now in these tests
const _envBefore = {
  TIP_WEBSITE_PROTECTION_ACTIVATION_MS: process.env.TIP_WEBSITE_PROTECTION_ACTIVATION_MS,
  TIP_SITE_SNAPSHOT_ACTIVATION_MS: process.env.TIP_SITE_SNAPSHOT_ACTIVATION_MS,
};
process.env.TIP_WEBSITE_PROTECTION_ACTIVATION_MS = "1";
process.env.TIP_SITE_SNAPSHOT_ACTIVATION_MS = String(GATE);

const fs = require("fs");
const path = require("path");
const zlib = require("zlib");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const web = require("tip-content-fingerprint/src/web");
const { initCrypto, generateMLDSAKeypair, shake256, tipNormalize, canonicalJson } = require(path.join(SHARED, "crypto"));
const { nowMs } = require(path.join(SHARED, "time"));
const { TIP_ID_TYPES, DOMAIN_HEALTHY_EXPIRY_MS, TX_TYPES, SITE_INGEST } = require(path.join(SHARED, "constants"));
const { seedAnchorTx } = require(path.join(__dirname, "..", "helpers", "seed-anchor-tx"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createCommitHandler } = require(path.join(SRC, "consensus", "commit-handler"));
const { withTxId } = require(path.join(SRC, "services", "helpers"));
const { createSiteService } = require(path.join(SRC, "services", "site-service"));
const { createContentService } = require(path.join(SRC, "services", "content-service"));
const { createPrescanJobs } = require(path.join(SRC, "services", "prescan-jobs"));
const { createSiteIngest, pageKeyFor, partKeyFor, pageKeyOfPart, checkPack, nextLabel } = require(path.join(SRC, "perceptual", "site-ingest"));
const { pageProofs, decodeProof, pagePartIds, siteLabelOf } = require(path.join(SRC, "perceptual", "site-pack"));
const { matchSitePassages, findSimilar } = require(path.join(SRC, "perceptual", "similar"));
const { matchText } = require(path.join(SRC, "perceptual", "matcher"));
const snapshotSchema = require(path.join(SRC, "schemas", "site-snapshot"));
const contentSchema = require(path.join(SRC, "schemas", "content-register"));

const PACK = new Uint8Array(fs.readFileSync(path.join(__dirname, "..", "fixtures", "site", "theailab-test-1.pack.json.gz")));
const TEST1 = {
  root: "15bb6f0d2d36256e0250b92e318c00f6098538002974be2ee62abafe68d01f8c",
  template_hash: "b833d6114baaedd115ae77ea80b81032a3d67e2d34ece8549a720aa174ade8d4",
  pack_hash: "a7bef976a68370a697800bf94da3ab8ba0669edc28b235201f4e101c5b0a3a79",
  page_count: 30,
};
const SOURCE = "https://archive.test";
const VP_ID = "tip://vp/US-0e7db4040667073a";
const NODE_ID = "tip://node/n1";
const OWNER = "tip://id/US-aaaaaaaaaaaaaaaa";
const POSTER = "tip://id/US-eeeeeeeeeeeeeeee";
// theailab.org is a shared host (SHARED_HOST_DOMAINS) and cannot be bound, so the
// commit-path tests carry the same 30 pages under a protectable test domain.
const SITE = "ailab-archive.example";
const MIN = 60 * 1000;
const hex = (c) => c.repeat(64);

beforeAll(async () => { await initCrypto(); });
afterAll(() => {
  for (const [k, v] of Object.entries(_envBefore)) {
    if (v === undefined) delete process.env[k]; else process.env[k] = v;
  }
});

const { pages: PACK_LINES } = web.readPack(PACK);

function _rename(lines) {
  for (const l of lines) l.url = l.url.replace(/^https?:\/\/(www\.)?theailab\.org/, (m, www) => `https://${www || ""}${SITE}`);
  return lines;
}

// The Test 1 lines under SITE after `mutate`, packed, with the root and page
// count the archiver would sign for them.
function repack({ seq = 1, domain = SITE, mutate = (lines) => lines } = {}) {
  const lines = mutate(_rename(PACK_LINES.map((l) => JSON.parse(JSON.stringify(l)))));
  const { bytes, hash } = web.buildPack({ domain, seq, pages: lines });
  let root = null;   // null when the library refuses the pages (a URL twice)
  try { root = web.packRoot(lines); } catch { /* the test signs a root of its own */ }
  return { bytes, hash, root, page_count: lines.filter((l) => !l.skipped).length, lines, profile: web.readPack(bytes).header.web_profile };
}

// Serves `routes` (pack hash -> bytes, or a status number) for each source in order.
function fakeFetch(routes) {
  const calls = [];
  async function fetchImpl(url) {
    calls.push(url);
    const r = routes[url];
    if (r === undefined) return new Response("not found", { status: 404 });
    if (r instanceof Error) throw r;
    if (typeof r === "number") return new Response("err", { status: r });
    return new Response(r, { status: 200, headers: { "content-length": String(r.length) } });
  }
  fetchImpl.calls = calls;
  return fetchImpl;
}

function setup({ routes = {}, sources = [SOURCE], clock = null, keep = undefined } = {}) {
  const dag = initDAG({ dbPath: ":memory:" });
  const keys = { owner: generateMLDSAKeypair(), poster: generateMLDSAKeypair(), node: generateMLDSAKeypair() };
  dag.saveNode({ node_id: NODE_ID, name: "n1", public_key: keys.node.publicKey, status: "active", registered_at: 1767225600000 });
  dag.saveVP({ vp_id: VP_ID, name: "VP", jurisdiction: "US", jurisdiction_tier: "green", public_key: "00", status: "active", registered_at: 1767225600000 });
  for (const [tipId, kp] of [[OWNER, keys.owner], [POSTER, keys.poster]]) {
    dag.saveIdentity({
      tip_id: tipId, region: "US", public_key: kp.publicKey, root_public_key: kp.publicKey,
      vp_id: VP_ID, verification_tier: "T1", tip_id_type: TIP_ID_TYPES.PERSONAL, founding: false, status: "active",
      registered_at: 1767225600000, tx_id: seedAnchorTx(dag, "REGISTER_IDENTITY", { tip_id: tipId }),
    });
    dag.setScore(tipId, 750, 0, 1767225600000);
  }
  const t = nowMs();
  dag.saveDomainBinding({
    domain: SITE, tip_id: OWNER, binding_state: "verified", method: "dns", claimed_at: t - 1000, verified_at: t,
    expires_at: t + DOMAIN_HEALTHY_EXPIRY_MS, consecutive_failures: 0, node_id: NODE_ID,
    claim_signature: "00", binding_signature: "00", tx_id: `tx-${SITE}`,
  });
  const fetchImpl = fakeFetch(routes);
  const log = { info() {}, warn: jest.fn(), error() {} };
  const siteIngest = createSiteIngest({ dag, sources, fetchImpl, log, ...(clock ? { now: () => clock.t } : {}), ...(keep ? { keepSnapshots: keep } : {}) });
  const handler = createCommitHandler({ dag, nodeId: NODE_ID, siteIngest });
  const siteService = createSiteService({ dag, submitTx: () => {}, websitePages: null });
  return { dag, keys, fetchImpl, log, siteIngest, handler, siteService };
}

let round = 10;
// Commits a snapshot of `pack` (bytes + root + page_count) and waits for its ingest.
async function commitSnapshot(fx, pack, { seq = 1, prev = null, ts = nowMs(), cert = ts, capturedAt = ts - MIN, root = pack.root, visibility = null, wait = true, signer = OWNER, profile = pack.profile, origin = null } = {}) {
  const p = snapshotSchema.buildSigningPayload({
    domain: SITE, seq, prev_snapshot_tx: prev, root, page_count: pack.page_count,
    template_hash: TEST1.template_hash, profile, wacz_hash: hex("c"),
    pack_hash: shake256(pack.bytes), ai_signals_hash: hex("e"), captured_at: capturedAt, signer_tip_id: signer, visibility, origin_code: origin,
  });
  const kp = signer === POSTER ? fx.keys.poster : fx.keys.owner;
  const tx = withTxId({ tx_type: TX_TYPES.SITE_SNAPSHOT, timestamp: ts, data: snapshotSchema.buildTxData(p, null), signature: snapshotSchema.sign(p, kp.privateKey) }, fx.dag);
  const res = fx.handler.commitOrderedTxs([tx], round++, { certTimestamp: cert });
  if (res.committed !== 1) throw new Error(`snapshot not committed: ${JSON.stringify(fx.dag.getTxRejection(tx.tx_id))}`);
  if (wait) await fx.siteIngest.idle();
  return tx;
}

const base = repack();
const real = { bytes: base.bytes, root: base.root, page_count: base.page_count, profile: base.profile };
const LINES = base.lines;
const firstUrl = LINES[0].url;
const route = (pack) => `${SOURCE}/api/archive/pack/${shake256(pack.bytes)}`;
// Where a page version's part of this kind has its index rows.
const storeOf = async (dag, pageKey, kind = "text") => ((await dag.getSitePageParts(pageKey)).find((x) => x.kind === kind) || {}).store_key;

// ════════════════════════════════════════════════════════════════════════════

describe("pack checks and indexing", () => {
  test("the archiver's Test 1 pack matches its theailab.org record: hash, header, 30 pages, golden root", () => {
    expect(shake256(PACK)).toBe(TEST1.pack_hash);
    const record = { domain: "theailab.org", seq: 1, pack_hash: TEST1.pack_hash, root: TEST1.root, page_count: 30, profile: "cf-web-1" };
    expect(checkPack(record, PACK)).toHaveLength(30);
    const code = (r) => { try { checkPack(r, PACK); return null; } catch (e) { return [e.code, e.permanent]; } };
    expect(code({ ...record, pack_hash: hex("0") })).toEqual(["pack_hash_mismatch", false]);
    expect(code({ ...record, seq: 2 })).toEqual(["pack_header_mismatch", true]);
    expect(code({ ...record, domain: SITE })).toEqual(["pack_header_mismatch", true]);
    expect(code({ ...record, profile: "cf-web-2" })).toEqual(["pack_header_mismatch", true]);
    expect(code({ ...record, page_count: 29 })).toEqual(["pack_root_mismatch", true]);
    expect(code({ ...record, root: hex("a") })).toEqual(["pack_root_mismatch", true]);
  });

  test("a committed snapshot is fetched, indexed, and served page by page with a proof the node checks", async () => {
    const fx = setup({ routes: { [route(real)]: real.bytes } });
    const tx = await commitSnapshot(fx, real);

    const st = await fx.dag.getSiteIngest(tx.tx_id);
    expect(st).toEqual(expect.objectContaining({ state: "done", pages: 30, offsite: 0, source: SOURCE, attempts: 1, last_error: null }));
    expect(await fx.dag.listSitePages(tx.tx_id)).toHaveLength(30);
    expect((await fx.siteService.getSnapshot(tx.tx_id)).ingest).toEqual({
      state: "done", pages: 30, offsite: 0, attempts: 1, last_error: null,
      labels: { OH: 0, AA: 0, AG: 0, MX: 0, none: 30 }, site_label: null,
    });

    const page = await fx.siteService.getPage(SITE, { url: firstUrl });
    expect(page).toEqual(expect.objectContaining({ domain: SITE, url: firstUrl, seq: 1, tx_id: tx.tx_id, root: real.root, changed: null, kept: null }));
    expect(web.verifyPage(firstUrl, page.text_hash, page.proof, real.root)).toBe(true);
    expect(web.verifyPage(LINES[1].url, page.text_hash, page.proof, real.root)).toBe(false);
    await expect(fx.siteService.getPage(SITE, { url: "https://other.example/" })).rejects.toEqual(expect.objectContaining({ status: 404, code: "site_page_not_found" }));

    const key = pageKeyFor(tx.tx_id, firstUrl);
    expect(JSON.parse((await fx.dag.getPerceptualFingerprint(key, 0)).fingerprint).profile).toBe("cf-text-3");
  });

  test("a cf-web-1 pack still ingests after the upgrade; a pack under the other profile than the record signs is refused for good", async () => {
    const { buildPack: buildPackAs } = require("tip-content-fingerprint/src/web/pack");
    const lines = _rename(PACK_LINES.map((l) => JSON.parse(JSON.stringify(l))));
    const v1 = { ...real, bytes: buildPackAs({ domain: SITE, seq: 1, webProfile: "cf-web-1", pages: lines }).bytes, profile: "cf-web-1" };
    expect(real.profile).toBe("cf-web-2");
    const old = setup({ routes: { [route(v1)]: v1.bytes } });
    const t1 = await commitSnapshot(old, v1);
    expect(await old.dag.getSiteIngest(t1.tx_id)).toEqual(expect.objectContaining({ state: "done", pages: 30 }));

    const fx = setup({ routes: { [route(real)]: real.bytes } });
    const t2 = await commitSnapshot(fx, real, { profile: "cf-web-1" });
    expect(await fx.dag.getSiteIngest(t2.tx_id)).toEqual(expect.objectContaining({ state: "mismatch", last_error: expect.stringContaining("pack_header_mismatch") }));
    expect(await fx.dag.listSitePages(t2.tx_id)).toHaveLength(0);
  });

  test("a source that is down or serves other bytes is skipped for the next one", async () => {
    const path_ = `/api/archive/pack/${shake256(real.bytes)}`;
    const fx = setup({
      sources: ["https://a.test", "https://b.test", "https://c.test"],
      routes: { [`https://a.test${path_}`]: 503, [`https://b.test${path_}`]: new Uint8Array([1, 2, 3]), [`https://c.test${path_}`]: real.bytes },
    });
    const tx = await commitSnapshot(fx, real);
    expect((await fx.dag.getSiteIngest(tx.tx_id))).toEqual(expect.objectContaining({ state: "done", source: "https://c.test" }));
    expect(fx.fetchImpl.calls).toHaveLength(3);
  });

  test("a pack that does not give the signed root, or names another snapshot, is refused for good", async () => {
    const wrongRoot = setup({ routes: { [route(real)]: real.bytes } });
    const tx = await commitSnapshot(wrongRoot, real, { root: hex("a") });
    const st = await wrongRoot.dag.getSiteIngest(tx.tx_id);
    expect(st).toEqual(expect.objectContaining({ state: "mismatch", next_attempt_at: Number.MAX_SAFE_INTEGER }));
    expect(st.last_error).toMatch(/^pack_root_mismatch/);
    expect(await wrongRoot.dag.listSitePages(tx.tx_id)).toHaveLength(0);
    expect((await wrongRoot.siteService.getSnapshot(tx.tx_id)).ingest.state).toBe("mismatch");
    await expect(wrongRoot.siteService.getPage(SITE, { url: firstUrl })).rejects.toEqual(expect.objectContaining({ status: 422, code: "site_snapshot_pack_mismatch" }));
    await wrongRoot.siteIngest.retryDue();
    await wrongRoot.siteIngest.idle();
    expect((await wrongRoot.dag.getSiteIngest(tx.tx_id)).attempts).toBe(1);

    const otherSeq = repack({ seq: 2 });
    const fx = setup({ routes: { [route(otherSeq)]: otherSeq.bytes } });
    const tx2 = await commitSnapshot(fx, otherSeq);
    expect(await fx.dag.getSiteIngest(tx2.tx_id)).toEqual(expect.objectContaining({ state: "mismatch", last_error: expect.stringMatching(/^pack_header_mismatch/) }));

    // A URL twice in one pack: the owner could prove either text, so packRoot refuses it.
    const twice = repack({ mutate: (lines) => { lines[5].url = lines[4].url; return lines; } });
    const dup = setup({ routes: { [route(twice)]: twice.bytes } });
    const txd = await commitSnapshot(dup, { ...twice, root: real.root, page_count: 30 });
    expect(await dup.dag.getSiteIngest(txd.tx_id)).toEqual(expect.objectContaining({ state: "mismatch", last_error: expect.stringMatching(/^pack_root_mismatch/) }));
  });

  test("when no source has the pack, ingest retries with backoff", async () => {
    const clock = { t: nowMs() };
    const routes = { [route(real)]: new Error("connect ECONNREFUSED") };
    const fx = setup({ routes, clock });
    const tx = await commitSnapshot(fx, real);
    const st = await fx.dag.getSiteIngest(tx.tx_id);
    expect(st).toEqual(expect.objectContaining({ state: "failed", attempts: 1, next_attempt_at: clock.t + SITE_INGEST.RETRY_BASE_MS }));
    expect(st.last_error).toMatch(/^pack_unavailable/);
    expect((await fx.siteService.getSnapshot(tx.tx_id)).ingest).toEqual(expect.objectContaining({
      state: "pending", attempts: 1, last_error: expect.stringMatching(/^pack_unavailable/),
    }));

    await fx.siteIngest.retryDue();
    await fx.siteIngest.idle();
    expect((await fx.dag.getSiteIngest(tx.tx_id)).attempts).toBe(1);   // not due yet

    routes[route(real)] = real.bytes;
    clock.t += SITE_INGEST.RETRY_BASE_MS;
    await fx.siteIngest.retryDue();
    await fx.siteIngest.idle();
    expect(await fx.dag.getSiteIngest(tx.tx_id)).toEqual(expect.objectContaining({ state: "done", attempts: 2, pages: 30 }));
  });

  test("a snapshot recorded while no archive source was configured is fetched as soon as a restart brings one", async () => {
    const fx = setup({ routes: { [route(real)]: real.bytes }, sources: [] });
    const tx = await commitSnapshot(fx, real);
    expect(await fx.dag.getSiteIngest(tx.tx_id)).toEqual(expect.objectContaining({ state: "pending", last_error: "no archive source configured" }));
    const restarted = createSiteIngest({ dag: fx.dag, sources: [SOURCE], fetchImpl: fx.fetchImpl, log: fx.log });
    await restarted.reconcile();
    await restarted.idle();
    expect(await fx.dag.getSiteIngest(tx.tx_id)).toEqual(expect.objectContaining({ state: "done", pages: 30 }));
  });

  test("a snapshot installed without passing this node's commit path is found by reconcile", async () => {
    const fx = setup({ routes: { [route(real)]: real.bytes } });
    const t = nowMs();
    fx.dag.saveSiteSnapshot({
      tx_id: hex("4"), domain: SITE, seq: 1, prev_snapshot_tx: null, root: real.root, page_count: 30,
      template_hash: TEST1.template_hash, profile: real.profile, wacz_hash: hex("c"), pack_hash: shake256(real.bytes),
      ai_signals_hash: hex("e"), captured_at: t - MIN, signer_tip_id: OWNER, witness_vp_id: null, registered_at: t,
    });
    await fx.siteIngest.reconcile();
    await fx.siteIngest.idle();
    expect((await fx.dag.getSiteIngest(hex("4"))).state).toBe("done");
  });

  test("an off-site page stays in the root but is never indexed or served", async () => {
    const away = "https://accounts.example.com/login";
    const pack = repack({ mutate: (lines) => { lines[3].url = away; return lines; } });
    const fx = setup({ routes: { [route(pack)]: pack.bytes } });
    const tx = await commitSnapshot(fx, pack);
    expect(await fx.dag.getSiteIngest(tx.tx_id)).toEqual(expect.objectContaining({ state: "done", pages: 30, offsite: 1 }));
    expect(fx.log.warn).toHaveBeenCalledWith(expect.stringContaining("1 off-site page(s)"));
    expect(await fx.dag.getPerceptualFingerprint(pageKeyFor(tx.tx_id, away), 0)).toBeNull();
    await expect(fx.siteService.getPage(SITE, { url: away })).rejects.toEqual(expect.objectContaining({ status: 404, code: "site_page_not_found" }));
    const page = await fx.siteService.getPage(SITE, { url: firstUrl });
    expect(web.verifyPage(firstUrl, page.text_hash, page.proof, pack.root)).toBe(true);
  });
});

describe("versions", () => {
  test("the next snapshot reports, per page, whether it changed and the share of paragraph keys kept", async () => {
    const t0 = nowMs() - 40 * MIN;
    const changedUrl = LINES[2].url;
    const v2 = repack({
      seq: 2,
      mutate: (lines) => {
        const l = lines[2];
        l.paragraph_keys = l.paragraph_keys.slice(0, Math.floor(l.paragraph_keys.length / 2));
        l.page_hash = hex("1");
        l.text_hash = hex("2");
        return lines;
      },
    });
    const fx = setup({ routes: { [route(real)]: real.bytes, [route(v2)]: v2.bytes } });
    const tx1 = await commitSnapshot(fx, real, { ts: t0, capturedAt: t0 - MIN });
    await commitSnapshot(fx, v2, { seq: 2, prev: tx1.tx_id, ts: t0 + 20 * MIN, capturedAt: t0 + 15 * MIN });

    const before = LINES[2].paragraph_keys.length;
    const page = await fx.siteService.getPage(SITE, { url: changedUrl });
    expect(page).toEqual(expect.objectContaining({ seq: 2, changed: true }));
    expect(page.kept).toBeCloseTo(Math.floor(before / 2) / before, 6);
    expect(await fx.siteService.getPage(SITE, { url: firstUrl })).toEqual(expect.objectContaining({ seq: 2, changed: false, kept: 1 }));
    expect(web.verifyPage(changedUrl, page.text_hash, page.proof, v2.root)).toBe(true);

    const old = await fx.siteService.getPage(SITE, { url: changedUrl, at: String(t0) });
    expect(old).toEqual(expect.objectContaining({ seq: 1, text_hash: LINES[2].text_hash }));
    await expect(fx.siteService.getPage(SITE, { url: changedUrl, at: String(t0 - 10 * MIN) }))
      .rejects.toEqual(expect.objectContaining({ status: 404, code: "site_snapshot_not_found" }));
  });

  // Two snapshots that arrive by state sync, the later one with the lower tx id.
  function installedPair({ clock = null } = {}) {
    const v2 = repack({
      seq: 2,
      mutate: (lines) => {
        const l = lines[2];
        l.paragraph_keys = l.paragraph_keys.slice(0, Math.floor(l.paragraph_keys.length / 2));
        l.page_hash = hex("1");
        l.text_hash = hex("2");
        return lines;
      },
    });
    const fx = setup({ routes: { [route(real)]: real.bytes, [route(v2)]: v2.bytes }, clock });
    const t = clock ? clock.t : nowMs();
    const save = (txId, seq, prev, pack, at) => fx.dag.saveSiteSnapshot({
      tx_id: txId, domain: SITE, seq, prev_snapshot_tx: prev, root: pack.root, page_count: pack.page_count,
      template_hash: TEST1.template_hash, profile: pack.profile, wacz_hash: hex("c"), pack_hash: shake256(pack.bytes),
      ai_signals_hash: hex("e"), captured_at: at - MIN, signer_tip_id: OWNER, witness_vp_id: null, registered_at: at,
    });
    const tx1 = hex("9"), tx2 = hex("1");
    save(tx1, 1, null, real, t - 30 * MIN);
    save(tx2, 2, tx1, v2, t - 10 * MIN);
    return { fx, tx1, tx2 };
  }

  test("snapshots found by reconcile are indexed in seq order, not tx id order, so each finds its predecessor", async () => {
    const { fx, tx1, tx2 } = installedPair();
    await fx.siteIngest.reconcile();
    await fx.siteIngest.idle();
    const rows = new Map((await fx.dag.listSitePages(tx2)).map((r) => [r.url, r]));
    expect(Number(rows.get(LINES[2].url).changed)).toBe(1);
    expect(rows.get(firstUrl)).toEqual(expect.objectContaining({ kept: 1 }));
    expect(Number(rows.get(firstUrl).changed)).toBe(0);
    expect(await storeOf(fx.dag, pageKeyFor(tx2, firstUrl))).toBe(pageKeyFor(tx1, firstUrl));
  });

  test("a snapshot waits for its unindexed predecessor; past the wait it indexes alone, and the page read derives the change as ingest does", async () => {
    const clock = { t: nowMs() };
    const { fx, tx1, tx2 } = installedPair({ clock });
    expect(await fx.siteIngest.processSnapshot(tx2)).toEqual(expect.objectContaining({ state: "pending", last_error: "waiting for version 1" }));
    expect(await fx.dag.listSitePages(tx2)).toHaveLength(0);
    clock.t += SITE_INGEST.LABEL_BASE_WAIT_MS;
    expect(await fx.siteIngest.processSnapshot(tx2)).toEqual(expect.objectContaining({ state: "done" }));
    expect(fx.log.warn.mock.calls.flat().join("\n")).toMatch(/label_base_skipped, version 1/);
    await fx.siteIngest.processSnapshot(tx1);
    expect((await fx.dag.getSitePage(pageKeyFor(tx2, LINES[2].url))).changed).toBeNull();
    const before = LINES[2].paragraph_keys.length;
    const page = await fx.siteService.getPage(SITE, { url: LINES[2].url });
    expect(page).toEqual(expect.objectContaining({ seq: 2, changed: true }));
    expect(page.kept).toBeCloseTo(Math.floor(before / 2) / before, 6);
    expect(await fx.siteService.getPage(SITE, { url: firstUrl })).toEqual(expect.objectContaining({ seq: 2, changed: false, kept: 1 }));
  });
});

describe("similar", () => {
  test("paragraph keys find the page, and keys other sites also hold count for less", async () => {
    const fx = setup({ routes: { [route(real)]: real.bytes } });
    const tx = await commitSnapshot(fx, real);
    const line = LINES.find((l) => l.paragraph_keys.length >= 20);
    const key = pageKeyFor(tx.tx_id, line.url);
    const copied = line.paragraph_keys.slice(0, 10);

    const alone = (await matchSitePassages(fx.dag, copied, POSTER)).find((h) => h.ctid === key);
    expect(alone).toEqual(expect.objectContaining({ modality: "site_text", shared_keys: 10, weighted: 10, page_keys: line.paragraph_keys.length }));

    fx.dag.saveDocumentPassages(copied.slice(0, 4).map((k) => ({
      profile: SITE_INGEST.PASSAGE_PROFILE, passage_key: k, owner: "tip://id/US-ffffffffffffffff", ctid: `site:${hex("9")}:0000000000000000`, component_idx: 0, unit: null,
    })));
    const shared = (await matchSitePassages(fx.dag, copied, POSTER)).find((h) => h.ctid === key);
    expect(shared.weighted).toBe(8);   // 6 keys only this site holds + 4 keys two sites hold at 1/2
    expect(shared.score).toBeLessThan(alone.score);
  });

  test("text loaded after the server HTML (extras) is searched as the page's, but stays out of its key total", async () => {
    let target = null;
    let other = null;
    const pack = repack({ mutate: (lines) => {
      target = lines.find((l) => l.paragraph_keys && l.paragraph_keys.length >= 20);
      other = lines.find((l) => l !== target && l.paragraph_keys && l.paragraph_keys.length >= 10 && l.text && l.text.tier === "char");
      target.extras = { paragraph_keys: other.paragraph_keys.slice(0, 6), text: other.text };
      target.text_source = "raw-html";
      return lines;
    } });
    const fx = setup({ routes: { [route(pack)]: pack.bytes } });
    const tx = await commitSnapshot(fx, pack);
    const key = pageKeyFor(tx.tx_id, target.url);
    const own = [...new Set(target.paragraph_keys)];
    expect((await fx.dag.getSitePage(key)).paragraph_keys.split(" ")).toEqual(own);

    const extraOnly = other.paragraph_keys.slice(0, 6).filter((k) => !own.includes(k)).slice(0, 3);
    expect(extraOnly).toHaveLength(3);
    expect((await matchSitePassages(fx.dag, extraOnly, POSTER)).find((h) => h.ctid === key))
      .toEqual(expect.objectContaining({ modality: "site_text", shared_keys: 3, page_keys: own.length }));
    expect((await matchSitePassages(fx.dag, own.slice(0, 5), POSTER)).find((h) => h.ctid === key))
      .toEqual(expect.objectContaining({ shared_keys: 5, page_keys: own.length, score: 5 / own.length }));
    expect((await matchText(fx.dag, other.text, {})).map((h) => h.ctid)).toContain(partKeyFor(key, "extras"));
  });

  test("each part has its own content id: the exact text, each distinct picture with a PDQ, the extras with their text", () => {
    const pic = (c) => ({ media_id: hex(c), pdq: c.repeat(64), quality: 90 });
    const p = { text_hash: hex("a"), page_hash: hex("b"), paragraph_keys: ["0123456789ab"], text: { kind: "text", tier: "char" },
      images: [pic("1"), { media_id: hex("2"), pdq: null, quality: null }, pic("3"), pic("1")] };
    const ids = pagePartIds(p);
    expect(ids).toEqual({ text: hex("a"), images: [hex("1"), hex("3")], extras: null });
    // Template-dependent fields leave every id.
    expect(pagePartIds({ ...p, page_hash: hex("c"), paragraph_keys: [], text: null })).toEqual(ids);
    expect(pagePartIds({ ...p, text_hash: hex("d") }).images).toEqual(ids.images);

    const extras = { paragraph_keys: ["abcdef012345", "0123456789ab"], text: null };
    const withExtras = pagePartIds({ ...p, extras });
    expect(withExtras.extras).toBe(shake256(canonicalJson({ text_hash: hex("a"), extras: ["0123456789ab", "abcdef012345"] })));
    expect(pagePartIds({ ...p, extras: { ...extras, paragraph_keys: [...extras.paragraph_keys].reverse() } }).extras).toBe(withExtras.extras);
    expect(pagePartIds({ ...p, text_hash: hex("d"), extras }).extras).not.toBe(withExtras.extras);
    expect(pagePartIds({ ...p, extras: { paragraph_keys: [], text: null } }).extras).toBeNull();
  });

  test("one shared paragraph key is not a match, two are", async () => {
    const fx = setup({ routes: { [route(real)]: real.bytes } });
    const tx = await commitSnapshot(fx, real);
    const line = LINES.find((l) => l.paragraph_keys.length >= 20);
    const key = pageKeyFor(tx.tx_id, line.url);
    expect((await matchSitePassages(fx.dag, line.paragraph_keys.slice(0, 1), POSTER)).find((h) => h.ctid === key)).toBeUndefined();
    expect((await matchSitePassages(fx.dag, line.paragraph_keys.slice(0, 2), POSTER)).find((h) => h.ctid === key))
      .toEqual(expect.objectContaining({ modality: "site_text", shared_keys: 2, weighted: 2 }));
  });

  test("a key a page's pack lists twice is stored once, so it still counts as one shared key", async () => {
    let target = null;
    const dup = repack({ mutate: (lines) => {
      target = lines.find((l) => l.paragraph_keys && l.paragraph_keys.length >= 20);
      target.paragraph_keys = [target.paragraph_keys[0], ...target.paragraph_keys];
      return lines;
    } });
    const fx = setup({ routes: { [route(dup)]: dup.bytes } });
    const tx = await commitSnapshot(fx, dup);
    const key = pageKeyFor(tx.tx_id, target.url);
    expect(await fx.dag.getSitePage(key)).toEqual(expect.objectContaining({ paragraph_keys: target.paragraph_keys.slice(1).join(" ") }));
    expect((await matchSitePassages(fx.dag, [target.paragraph_keys[0]], POSTER)).find((h) => h.ctid === key)).toBeUndefined();
  });

  test("a post with a page's text is warned at registration with the archived page", async () => {
    const fx = setup({ routes: { [route(real)]: real.bytes } });
    const tx = await commitSnapshot(fx, real);
    const line = LINES.find((l) => l.text && l.text.tier === "char");
    const out = await registerPost(fx, line);
    expect(out.near_duplicates).toEqual([]);
    expect(out.near_duplicate_sites).toEqual([expect.objectContaining({
      domain: SITE, url: line.url, seq: 1, last_seen_seq: 1, snapshot_tx: tx.tx_id, signer_tip_id: OWNER,
      similarity: expect.objectContaining({ modality: "text", score: 1 }),
    })]);
  });
});

// A post by POSTER whose text fingerprint is `line`'s.
async function registerWith(fx, { items, urls, content, signer = POSTER, prescanJobs }) {
  const scoring = initScoring(fx.dag, {});
  const contentService = createContentService({
    dag: fx.dag, scoring,
    config: { nodeId: NODE_ID, nodeRegisteredId: NODE_ID, nodePrivateKey: fx.keys.node.privateKey, mediaLimits: { max_text_bytes: 1_000_000, max_image_bytes: 0, max_video_bytes: 0, max_audio_bytes: 0 } },
    submitTx: (t) => { (fx.submitted = fx.submitted || []).push(t); fx.dag.saveMempoolTx(t); },
    prescanJobs,
  });
  const fingerprints = { profile: "cf-fingerprints-1", count: items.length, encoding: "gzip+base64", data: zlib.gzipSync(Buffer.from(JSON.stringify(items))).toString("base64") };
  const fields = {
    origin_code: "OH", registered_urls: urls, extras: {},
    authors: [{ key_mode: "attribution", role: "byline", signed: false, tip_id: signer, tip_id_type: "personal" }],
    signer_tip_id: signer, attribution_mode: "self", fingerprint_commit: contentSchema.fingerprintsCommit(fingerprints),
  };
  const payload = contentSchema.buildSigningPayload(fields, shake256(tipNormalize(content)));
  const kp = signer === OWNER ? fx.keys.owner : fx.keys.poster;
  return contentService.register({
    ...fields, cna_version: contentSchema.CURRENT_CNA_VERSION, content, content_type: "text",
    signature: contentSchema.sign(payload, kp.privateKey), fingerprints,
  });
}

function registerPost(fx, line) {
  return registerWith(fx, { items: [{ kind: "text", role: "caption", perceptual: line.text }], urls: ["https://blog.example.net/copy/"], content: "A post that reposts a theailab.org page." });
}

// The web-page item a signed page carries: the fields of the page's line in a snapshot pack.
const webPageItem = (line, url = line.url) => ({
  kind: "web-page", role: "page",
  perceptual: { profile: "cf-web-2", kind: "web-page", url, text_hash: line.text_hash, page_hash: line.page_hash, text: line.text, paragraph_keys: [...new Set(line.paragraph_keys)], template_hash: null },
});

async function indexed(fx, ctid) {
  for (let i = 0; i < 100; i++) {
    if (await fx.dag.getPerceptualFingerprint(ctid, 0)) return;
    await new Promise((resolve) => setImmediate(resolve));
  }
  throw new Error(`fingerprints of ${ctid} never indexed`);
}

function commitRegistration(fx, out) {
  const tx = fx.submitted.find((t) => t.tx_id === out.tx_id);
  const res = fx.handler.commitOrderedTxs([tx], round++, { certTimestamp: tx.timestamp });
  if (res.committed !== 1) throw new Error(`registration not committed: ${JSON.stringify(fx.dag.getTxRejection(tx.tx_id))}`);
}

describe("signed pages (web-page items)", () => {
  const THIRD = "tip://id/US-dddddddddddddddd";
  const pick = () => LINES.find((l) => l.paragraph_keys.length >= 20 && l.text && l.text.tier === "char");

  test("a signed page's keys sit beside the snapshot pages' keys, and its text is found by text match", async () => {
    const fx = setup({ routes: { [route(real)]: real.bytes } });
    const tx = await commitSnapshot(fx, real);
    const line = pick();
    const out = await registerWith(fx, { items: [webPageItem(line)], urls: [line.url], content: "The signed page.", signer: OWNER });
    await indexed(fx, out.ctid);
    commitRegistration(fx, out);
    expect((await fx.dag.getPerceptualFingerprint(out.ctid, 0)).modality).toBe("web-page");

    const hits = await matchSitePassages(fx.dag, line.paragraph_keys.slice(0, 5), THIRD);
    expect(hits.find((h) => h.ctid === pageKeyFor(tx.tx_id, line.url))).toEqual(expect.objectContaining({ modality: "site_text", shared_keys: 5 }));
    expect(hits.find((h) => h.ctid === out.ctid)).toEqual(expect.objectContaining({ modality: "web_page", shared_keys: 5, page_keys: new Set(line.paragraph_keys).size }));
    expect((await matchSitePassages(fx.dag, line.paragraph_keys.slice(0, 1), THIRD)).find((h) => h.ctid === out.ctid)).toBeUndefined();
    expect((await matchText(fx.dag, line.text, {})).map((h) => h.ctid)).toContain(out.ctid);
  });

  test("a page signed on the signer's own protected site skips the AI classifier; other pages and plain posts do not", async () => {
    const fx = setup();
    const prescanJobs = createPrescanJobs({ dag: fx.dag });
    const payloadOf = (out) => prescanJobs.getByCtid(out.ctid).payload;
    const line = pick();
    const own = await registerWith(fx, { items: [webPageItem(line)], urls: [line.url], content: "The signed page.", signer: OWNER, prescanJobs });
    expect(payloadOf(own)).toMatchObject({ text: "", site_page: true });

    const url = "https://blog.example.net/page";
    const elsewhere = await registerWith(fx, { items: [webPageItem(line, url)], urls: [url], content: "A page elsewhere.", prescanJobs });
    expect(payloadOf(elsewhere).text).toBe("A page elsewhere.");
    expect(payloadOf(elsewhere).site_page).toBeUndefined();

    const post = await registerWith(fx, { items: [{ kind: "text", role: "caption", perceptual: line.text }], urls: [`https://${SITE}/news/a-plain-post`], content: "The owner's own post.", signer: OWNER, prescanJobs });
    expect(payloadOf(post).text).toBe("The owner's own post.");
    expect(payloadOf(post).site_page).toBeUndefined();
  });

  test("a web-page item must name a URL the record signs", async () => {
    const fx = setup();
    const line = pick();
    await expect(registerWith(fx, { items: [webPageItem(line, "https://blog.example.net/someone-elses-page")], urls: ["https://blog.example.net/my-page"], content: "Not that page." }))
      .rejects.toMatchObject({ status: 400, code: "fingerprint_web_page_url_not_registered" });
  });

  test.each([
    ["the old web profile", (p) => ({ ...p, profile: "cf-web-1" }), "fingerprint_web_page_profile_unsupported"],
    ["a URL not in canonical form", (p) => ({ ...p, url: p.url.replace("https://blog", "https://BLOG") }), "fingerprint_web_page_invalid"],
    ["a key twice", (p) => ({ ...p, paragraph_keys: [p.paragraph_keys[0], ...p.paragraph_keys] }), "fingerprint_web_page_invalid"],
    ["a key that is not 12 hex characters", (p) => ({ ...p, paragraph_keys: ["XYZ", ...p.paragraph_keys.slice(1)] }), "fingerprint_web_page_invalid"],
    ["a text that is not a cf-text fingerprint", (p) => ({ ...p, text: { kind: "text", profile: "cf-text-9" } }), "fingerprint_web_page_invalid"],
    ["a short page_hash", (p) => ({ ...p, page_hash: "ab" }), "fingerprint_web_page_invalid"],
  ])("refuses a web-page item with %s", async (_name, mutate, code) => {
    const fx = setup();
    const url = "https://blog.example.net/page";
    const item = webPageItem(pick(), url);
    await expect(registerWith(fx, { items: [{ ...item, perceptual: mutate(item.perceptual) }], urls: [url], content: "A page." }))
      .rejects.toMatchObject({ status: 400, code });
  });

  test("registering a copy with its web-page item lists the archived page it copies", async () => {
    const fx = setup({ routes: { [route(real)]: real.bytes } });
    const tx = await commitSnapshot(fx, real);
    const line = pick();
    const url = "https://blog.example.net/copy";
    const out = await registerWith(fx, { items: [webPageItem(line, url)], urls: [url], content: "A copied page." });
    expect(out.near_duplicate_sites).toEqual(expect.arrayContaining([expect.objectContaining({ domain: SITE, url: line.url, snapshot_tx: tx.tx_id })]));
  });

  test("a signed page's search skips the signer's own records and own site's snapshots before loading them; posts and other signers still see them", async () => {
    const fx = setup({ routes: { [route(real)]: real.bytes } });
    const tx = await commitSnapshot(fx, real);
    const line = pick();
    const snapshotPage = pageKeyFor(tx.tx_id, line.url);
    const logo = { kind: "image", role: "primary", perceptual: { profile: "cf-image-1", kind: "image", pdq: "ab".repeat(32), quality: 95 } };
    const first = await registerWith(fx, { items: [webPageItem(line), logo], urls: [line.url], content: "The signed page.", signer: OWNER });
    await indexed(fx, first.ctid);
    commitRegistration(fx, first);

    const loaded = jest.spyOn(fx.dag, "getTextFingerprintsByCtids");
    const url = `https://${SITE}/the-same-page-again`;
    const again = await registerWith(fx, { items: [webPageItem(line, url), logo], urls: [url], content: "The same page at another address.", signer: OWNER });
    expect(again.near_duplicates).toEqual([]);
    expect(again.near_duplicate_sites).toEqual([]);
    const asked = loaded.mock.calls.flatMap(([ctids]) => ctids);
    expect(asked).not.toContain(first.ctid);
    expect(asked).not.toContain(snapshotPage);
    loaded.mockRestore();
    await indexed(fx, again.ctid);
    commitRegistration(fx, again);

    const copyUrl = "https://blog.example.net/copy";
    const copy = await registerWith(fx, { items: [webPageItem(line, copyUrl), logo], urls: [copyUrl], content: "A copied page." });
    expect(copy.near_duplicates.map((d) => d.ctid)).toEqual(expect.arrayContaining([first.ctid, again.ctid]));
    expect(copy.near_duplicate_sites).toEqual(expect.arrayContaining([expect.objectContaining({ url: line.url, snapshot_tx: tx.tx_id })]));
    await indexed(fx, copy.ctid);
    commitRegistration(fx, copy);

    const shown = await findSimilar(fx.dag, first.ctid, { limit: 10 });
    expect(shown.content.map((h) => h.ctid)).toEqual([copy.ctid]);
    expect(shown.sites).toEqual([]);

    const post = await registerWith(fx, { items: [{ kind: "text", role: "caption", perceptual: line.text }], urls: ["https://social.example.net/owner/1"], content: "The owner's post of the page.", signer: OWNER });
    expect(post.near_duplicates.map((d) => d.ctid)).toEqual(expect.arrayContaining([first.ctid, again.ctid]));
    const picture = await registerWith(fx, { items: [logo], urls: ["https://social.example.net/owner/2"], content: "The owner's post of the logo.", signer: OWNER });
    expect(picture.near_duplicates.map((d) => d.ctid)).toEqual(expect.arrayContaining([first.ctid, again.ctid]));
    expect(post.near_duplicate_sites).toEqual(expect.arrayContaining([expect.objectContaining({ url: line.url, snapshot_tx: tx.tx_id })]));
  });

  test("pages at every text tier the library gives are accepted: char, micro (a short page) and reject (a page of numbers)", async () => {
    const fx = setup();
    const pages = {
      char: "A normal page paragraph with plenty of real words in it to give a proper fingerprint.\nA second paragraph with more distinct words, so the minhash has shingles to sample.",
      micro: "Hi",
      reject: "1234 5678 9012 3456 7890 1234 5678 9012 3456\n$19.99 $29.99 $39.99 $49.99 $59.99 $69.99",
    };
    for (const [tier, text] of Object.entries(pages)) {
      const url = web.canonicalUrl(`https://blog.example.net/${tier}`);
      const fp = web.pageFingerprint({ url, text });
      expect(fp.text.tier).toBe(tier);
      const out = await registerWith(fx, { items: [{ kind: "web-page", role: "page", perceptual: fp }], urls: [url], content: text });
      await indexed(fx, out.ctid);
      expect((await fx.dag.getPerceptualFingerprint(out.ctid, 0)).modality).toBe("web-page");
      const docText = (await fx.dag.getDocumentTextsByCtids([out.ctid])).length;
      expect(docText).toBe(tier === "char" ? 1 : 0);
      if (fp.paragraph_keys.length) {
        expect((await fx.dag.findDocumentPassageCandidates(SITE_INGEST.PASSAGE_PROFILE, fp.paragraph_keys)).map((r) => r.ctid)).toContain(out.ctid);
      }
    }
  });

  test("the library's own pageFingerprint output validates and is indexed", async () => {
    const fx = setup();
    const url = web.canonicalUrl("https://blog.example.net/essay");
    const text = Array.from({ length: 6 }, (_, i) => `Paragraph ${i + 1} of the essay talks about archive number ${i * 37 + 11}, with enough distinct words in it to sample its passages well.`).join("\n");
    const fp = web.pageFingerprint({ url, text });
    expect(fp.paragraph_keys.length).toBeGreaterThanOrEqual(2);
    const out = await registerWith(fx, { items: [{ kind: "web-page", role: "page", perceptual: fp }], urls: [url], content: text });
    await indexed(fx, out.ctid);
    commitRegistration(fx, out);
    const hits = await matchSitePassages(fx.dag, fp.paragraph_keys, THIRD);
    expect(hits).toEqual([expect.objectContaining({ ctid: out.ctid, modality: "web_page", shared_keys: fp.paragraph_keys.length })]);
  });
});

describe("unchanged pages across snapshots", () => {
  test("an unchanged page reuses the earlier version's index rows; a changed page is indexed again", async () => {
    const t0 = nowMs() - 40 * MIN;
    const changedUrl = LINES[2].url;
    const v2 = repack({ seq: 2, mutate: (lines) => { lines[2].paragraph_keys = lines[2].paragraph_keys.slice(0, 5); lines[2].text_hash = hex("2"); return lines; } });
    const fx = setup({ routes: { [route(real)]: real.bytes, [route(v2)]: v2.bytes } });
    const tx1 = await commitSnapshot(fx, real, { ts: t0, capturedAt: t0 - MIN });
    const tx2 = await commitSnapshot(fx, v2, { seq: 2, prev: tx1.tx_id, ts: t0 + 20 * MIN, capturedAt: t0 + 15 * MIN });

    const stored = (await fx.dag.listSitePageParts(tx2.tx_id)).filter((x) => x.store_key.startsWith(`site:${tx2.tx_id}:`));
    expect(stored.map((x) => [x.kind, x.store_key])).toEqual([["text", pageKeyFor(tx2.tx_id, changedUrl)]]);
    const first1 = pageKeyFor(tx1.tx_id, firstUrl);
    expect(await storeOf(fx.dag, pageKeyFor(tx2.tx_id, firstUrl))).toBe(first1);
    expect(await storeOf(fx.dag, pageKeyFor(tx2.tx_id, firstUrl), "image")).toBe(partKeyFor(first1, "image", 1));
    expect(await fx.dag.getPerceptualFingerprint(pageKeyFor(tx2.tx_id, firstUrl), 0)).toBeNull();
    expect(await fx.dag.getPerceptualFingerprint(pageKeyFor(tx2.tx_id, changedUrl), 0)).not.toBeNull();
    expect(await fx.dag.getSitePartLastSeq(first1)).toBe(2);
    expect(await fx.dag.getSitePartLastSeq(pageKeyFor(tx1.tx_id, changedUrl))).toBe(1);

    const page = await fx.siteService.getPage(SITE, { url: firstUrl });
    expect(page.seq).toBe(2);
    expect(web.verifyPage(firstUrl, page.text_hash, page.proof, v2.root)).toBe(true);
  });

  test("the same exact text and pictures under another template reuse the rows: a pages snapshot and a capture store a page once", async () => {
    const t0 = nowMs() - 40 * MIN;
    const sameUrl = LINES[3].url;
    // A different page set gives a different template, so the page's main-text fields differ while its exact text does not.
    const v2 = repack({ seq: 2, mutate: (lines) => { lines[3].paragraph_keys = lines[3].paragraph_keys.slice(1); lines[3].page_hash = hex("7"); lines[3].text = null; return lines; } });
    const fx = setup({ routes: { [route(real)]: real.bytes, [route(v2)]: v2.bytes } });
    const tx1 = await commitSnapshot(fx, real, { ts: t0, capturedAt: t0 - MIN });
    const pagesBefore = (await fx.dag.listSitePages(tx1.tx_id)).length;
    const tx2 = await commitSnapshot(fx, v2, { seq: 2, prev: tx1.tx_id, ts: t0 + 20 * MIN, capturedAt: t0 + 15 * MIN });

    expect(await storeOf(fx.dag, pageKeyFor(tx2.tx_id, sameUrl))).toBe(pageKeyFor(tx1.tx_id, sameUrl));
    expect((await fx.dag.listSitePageParts(tx2.tx_id)).filter((x) => x.store_key.startsWith(`site:${tx2.tx_id}:`))).toEqual([]);
    expect(await fx.dag.getPerceptualFingerprint(pageKeyFor(tx2.tx_id, sameUrl), 0)).toBeNull();
    expect((await fx.dag.listSitePages(tx2.tx_id)).length).toBe(pagesBefore);
  });

  test("a changed picture is indexed alone: the page's text keeps the earlier version's rows", async () => {
    const t0 = nowMs() - 40 * MIN;
    const v2 = repack({ seq: 2, mutate: (lines) => { Object.assign(lines[0].images.find((i) => i.pdq), { media_id: hex("5"), pdq: "f0".repeat(32) }); return lines; } });
    const fx = setup({ routes: { [route(real)]: real.bytes, [route(v2)]: v2.bytes } });
    const tx1 = await commitSnapshot(fx, real, { ts: t0, capturedAt: t0 - MIN });
    const tx2 = await commitSnapshot(fx, v2, { seq: 2, prev: tx1.tx_id, ts: t0 + 20 * MIN, capturedAt: t0 + 15 * MIN });

    const key2 = pageKeyFor(tx2.tx_id, firstUrl);
    const stored = (await fx.dag.listSitePageParts(tx2.tx_id)).filter((x) => x.store_key.startsWith(`site:${tx2.tx_id}:`));
    expect(stored.map((x) => [x.kind, x.store_key])).toEqual([["image", partKeyFor(key2, "image", 1)]]);
    expect(await storeOf(fx.dag, key2)).toBe(pageKeyFor(tx1.tx_id, firstUrl));
    expect(await fx.dag.getPerceptualFingerprint(key2, 0)).toBeNull();
    expect(await fx.dag.getPerceptualFingerprint(partKeyFor(key2, "image", 1), 0)).toEqual(expect.objectContaining({ modality: "image" }));
  });

  test("changed extras are indexed alone, and their keys still count toward the page's score with its text", async () => {
    let target = null;
    let other = null;
    const withExtras = (seq, n, text) => repack({ seq, mutate: (lines) => {
      target = lines.find((l) => l.paragraph_keys && l.paragraph_keys.length >= 20);
      other = lines.find((l) => l !== target && l.paragraph_keys && l.paragraph_keys.length >= 12 && l.text && l.text.tier === "char");
      target.extras = { paragraph_keys: other.paragraph_keys.slice(0, n), text: text ? other.text : null };
      target.text_source = "raw-html";
      return lines;
    } });
    const v1 = withExtras(1, 3, false);
    const v2 = withExtras(2, 12, true);
    const t0 = nowMs() - 40 * MIN;
    const fx = setup({ routes: { [route(v1)]: v1.bytes, [route(v2)]: v2.bytes } });
    const tx1 = await commitSnapshot(fx, v1, { ts: t0, capturedAt: t0 - MIN });
    const tx2 = await commitSnapshot(fx, v2, { seq: 2, prev: tx1.tx_id, ts: t0 + 20 * MIN, capturedAt: t0 + 15 * MIN });

    const key1 = pageKeyFor(tx1.tx_id, target.url);
    const key2 = pageKeyFor(tx2.tx_id, target.url);
    expect(await storeOf(fx.dag, key2)).toBe(key1);
    expect(await storeOf(fx.dag, key2, "extras")).toBe(partKeyFor(key2, "extras"));
    expect(await fx.dag.getPerceptualFingerprint(key2, 0)).toBeNull();
    expect((await matchText(fx.dag, other.text, {})).map((h) => h.ctid)).toContain(partKeyFor(key2, "extras"));

    const own = [...new Set(target.paragraph_keys)];
    const added = other.paragraph_keys.slice(3, 12).filter((k) => !own.includes(k)).slice(0, 2);
    expect(added).toHaveLength(2);
    const hit = (await matchSitePassages(fx.dag, [...own.slice(0, 3), ...added], POSTER)).find((h) => h.ctid === key1);
    expect(hit).toEqual(expect.objectContaining({ modality: "site_text", shared_keys: 5, page_keys: own.length }));
  });

  test("a picture a page lists twice is indexed once", async () => {
    const twice = repack({ mutate: (lines) => { lines[0].images = [...lines[0].images, { ...lines[0].images.find((i) => i.pdq) }]; return lines; } });
    const fx = setup({ routes: { [route(twice)]: twice.bytes } });
    const tx = await commitSnapshot(fx, twice);
    const pics = (await fx.dag.getSitePageParts(pageKeyFor(tx.tx_id, firstUrl))).filter((x) => x.kind === "image");
    expect(pics).toHaveLength(new Set(LINES[0].images.filter((i) => i.pdq).map((i) => i.media_id)).size);
    expect(new Set(pics.map((x) => x.part_hash)).size).toBe(pics.length);
  });

  test("after a change of site owner every page is indexed again", async () => {
    const t0 = nowMs() - 40 * MIN;
    const v2 = repack({ seq: 2 });
    const fx = setup({ routes: { [route(real)]: real.bytes, [route(v2)]: v2.bytes } });
    const tx1 = await commitSnapshot(fx, real, { ts: t0, capturedAt: t0 - MIN });
    fx.dag.saveDomainBinding({ ...fx.dag.getDomainBinding(SITE), tip_id: POSTER, tx_id: `tx-${SITE}-2` });
    const tx2 = await commitSnapshot(fx, v2, { seq: 2, prev: tx1.tx_id, ts: t0 + 20 * MIN, capturedAt: t0 + 15 * MIN, signer: POSTER });
    expect(await fx.dag.listSitePages(tx2.tx_id)).toHaveLength(30);
    const parts = await fx.dag.listSitePageParts(tx2.tx_id);
    expect(parts.filter((x) => x.kind === "text")).toHaveLength(30);
    expect(parts.every((x) => pageKeyOfPart(x.store_key) === x.page_key)).toBe(true);
  });

  test("a private snapshot in between does not force a full re-index: rows come from the last indexed one", async () => {
    const t0 = nowMs() - 70 * MIN;
    const v3 = repack({ seq: 3 });
    const fx = setup({ routes: { [route(real)]: real.bytes, [route(v3)]: v3.bytes } });
    const tx1 = await commitSnapshot(fx, real, { ts: t0, capturedAt: t0 - MIN });
    const tx2 = await commitSnapshot(fx, real, { seq: 2, prev: tx1.tx_id, ts: t0 + 20 * MIN, capturedAt: t0 + 15 * MIN, visibility: "private" });
    const tx3 = await commitSnapshot(fx, v3, { seq: 3, prev: tx2.tx_id, ts: t0 + 40 * MIN, capturedAt: t0 + 35 * MIN });
    const rows = await fx.dag.listSitePages(tx3.tx_id);
    expect(rows).toHaveLength(30);
    const parts = await fx.dag.listSitePageParts(tx3.tx_id);
    expect(parts.length).toBeGreaterThan(30);
    expect(parts.every((x) => x.store_key.startsWith(`site:${tx1.tx_id}:`))).toBe(true);
    expect(rows.every((r) => r.changed === null && r.kept === null)).toBe(true);
  });

  test("a post matching an unchanged page names the snapshot that first archived it and the last one holding it", async () => {
    const t0 = nowMs() - 40 * MIN;
    const v2 = repack({ seq: 2 });
    const fx = setup({ routes: { [route(real)]: real.bytes, [route(v2)]: v2.bytes } });
    const tx1 = await commitSnapshot(fx, real, { ts: t0, capturedAt: t0 - MIN });
    await commitSnapshot(fx, v2, { seq: 2, prev: tx1.tx_id, ts: t0 + 20 * MIN, capturedAt: t0 + 15 * MIN });
    const line = LINES.find((l) => l.text && l.text.tier === "char");
    const out = await registerPost(fx, line);
    expect(out.near_duplicate_sites).toEqual([expect.objectContaining({ url: line.url, seq: 1, last_seen_seq: 2, snapshot_tx: tx1.tx_id })]);
  });
});

describe("off the consensus thread", () => {
  afterEach(() => jest.restoreAllMocks());

  test("the pack is unzipped, parsed and checked on the worker, never on the main thread", async () => {
    const fx = setup({ routes: { [route(real)]: real.bytes } });
    const readPack = jest.spyOn(web, "readPack");
    const packRoot = jest.spyOn(web, "packRoot");
    const tx = await commitSnapshot(fx, real);
    expect(await fx.dag.getSiteIngest(tx.tx_id)).toEqual(expect.objectContaining({ state: "done", pages: 30 }));
    expect(readPack).not.toHaveBeenCalled();
    expect(packRoot).not.toHaveBeenCalled();
  });

  test("indexing writes nothing while the node's write queue is long or stale, and finishes once it drains", async () => {
    const fx = setup({ routes: { [route(real)]: real.bytes } });
    let stats = { queue_depth: SITE_INGEST.MAX_QUEUED_WRITES + 1, oldest_pending_ms: 0, last_settled_age_ms: 0 };
    fx.dag.persistenceStats = () => stats;
    const fingerprints = jest.spyOn(fx.dag, "savePerceptualFingerprints");
    const pages = jest.spyOn(fx.dag, "saveSitePages");
    const tx = await commitSnapshot(fx, real, { wait: false });
    await new Promise((r) => setTimeout(r, 1000));
    stats = { queue_depth: 1, oldest_pending_ms: SITE_INGEST.MAX_OLDEST_WRITE_MS + 1, last_settled_age_ms: 0 };
    await new Promise((r) => setTimeout(r, 300));
    expect(fingerprints).not.toHaveBeenCalled();
    expect(pages).not.toHaveBeenCalled();
    expect(await fx.dag.getSiteIngest(tx.tx_id)).toEqual(expect.objectContaining({ state: "indexing", pages: 0 }));

    stats = { queue_depth: 0, oldest_pending_ms: 0, last_settled_age_ms: 0 };
    await fx.siteIngest.idle();
    expect(await fx.dag.getSiteIngest(tx.tx_id)).toEqual(expect.objectContaining({ state: "done", pages: 30 }));
  });

  test("each page keeps the same proof the library builds, so a read never rebuilds the tree", async () => {
    const fx = setup({ routes: { [route(real)]: real.bytes } });
    const tx = await commitSnapshot(fx, real);
    const rows = await fx.dag.listSitePages(tx.tx_id);
    const leaves = LINES.map((l) => ({ url: l.url, leaf: web.leafHash(l.url, l.text_hash) }));
    for (const r of rows) expect(decodeProof(r.proof)).toEqual(web.merkleProof(leaves, r.url));
  });

  test("proofs match the library for odd and single-page trees, and a page that does not verify gets none", () => {
    for (const n of [1, 2, 7, 29]) {
      const lines = LINES.slice(0, n);
      const record = { root: web.packRoot(lines) };
      const leaves = lines.map((l) => ({ url: l.url, leaf: web.leafHash(l.url, l.text_hash) }));
      pageProofs(record, lines).forEach((p, i) => expect(decodeProof(p)).toEqual(web.merkleProof(leaves, lines[i].url)));
    }
    expect(pageProofs({ root: hex("a") }, LINES.slice(0, 3))).toEqual([null, null, null]);
    expect(decodeProof(null)).toBeNull();
    expect(decodeProof("x".repeat(65))).toBeNull();
    expect(decodeProof("l" + hex("a") + "r")).toBeNull();
  });
});

describe("indexing progress", () => {
  test("a node reports indexing with its page count, then done", async () => {
    const fx = setup({ routes: { [route(real)]: real.bytes } });
    const saved = jest.spyOn(fx.dag, "saveSiteIngest");
    await commitSnapshot(fx, real);
    const states = saved.mock.calls.map(([r]) => [r.state, r.pages]);
    expect(states[0]).toEqual(["indexing", 0]);
    expect(states.at(-1)).toEqual(["done", 30]);
  });

  test("an indexing snapshot shows pages and total, and a restart resumes it", async () => {
    const fx = setup({ routes: { [route(real)]: real.bytes } });
    const tx = await commitSnapshot(fx, real);
    // The row a node leaves when it stops part-way through.
    fx.dag.saveSiteIngest({ ...(await fx.dag.getSiteIngest(tx.tx_id)), state: "indexing", pages: 12, next_attempt_at: 0 });
    expect((await fx.siteService.getSnapshot(tx.tx_id)).ingest).toEqual(expect.objectContaining({ state: "indexing", pages: 12, total: 30 }));
    await expect(fx.siteService.getPage(SITE, { url: firstUrl }))
      .rejects.toEqual(expect.objectContaining({ status: 409, code: "site_page_not_ready", details: expect.objectContaining({ ingest: expect.objectContaining({ state: "indexing", total: 30 }) }) }));

    const restarted = createSiteIngest({ dag: fx.dag, sources: [SOURCE], fetchImpl: fx.fetchImpl, log: fx.log });
    await restarted.reconcile();
    await restarted.idle();
    expect(await fx.dag.getSiteIngest(tx.tx_id)).toEqual(expect.objectContaining({ state: "done", pages: 30 }));
    expect((await fx.siteService.getSnapshot(tx.tx_id)).ingest).not.toHaveProperty("total");
  });
});

describe("pruning old snapshots", () => {
  test("beyond the newest kept snapshots, pages and index rows go, except rows a kept page still uses", async () => {
    const t0 = nowMs() - 90 * MIN;
    const url = (i) => LINES[i].url;
    const v2 = repack({ seq: 2, mutate: (l) => { l[2].paragraph_keys = l[2].paragraph_keys.slice(0, 5); l[2].text_hash = hex("2"); return l; } });
    const v3 = repack({ seq: 3, mutate: (l) => {
      l[2].paragraph_keys = l[2].paragraph_keys.slice(0, 6); l[2].text_hash = hex("3");
      l[3].paragraph_keys = l[3].paragraph_keys.slice(0, 4); l[3].text_hash = hex("4");
      return l;
    } });
    const v4 = repack({ seq: 4, mutate: (l) => l.map((x, i) => ({ ...x, paragraph_keys: x.paragraph_keys.slice(0, 7), text_hash: shake256(`v4-${i}`) })) });
    const fx = setup({ keep: 2, routes: { [route(real)]: real.bytes, [route(v2)]: v2.bytes, [route(v3)]: v3.bytes, [route(v4)]: v4.bytes } });
    const tx1 = await commitSnapshot(fx, real, { ts: t0, capturedAt: t0 - MIN });
    const tx2 = await commitSnapshot(fx, v2, { seq: 2, prev: tx1.tx_id, ts: t0 + 20 * MIN, capturedAt: t0 + 15 * MIN });
    const tx3 = await commitSnapshot(fx, v3, { seq: 3, prev: tx2.tx_id, ts: t0 + 40 * MIN, capturedAt: t0 + 35 * MIN });

    // Kept: seq 3 and 2. Seq 1's page 2 version is used by neither, so it goes;
    // the rest of seq 1 stays because seq 2 and 3 still point at it.
    expect(await fx.dag.getSiteIngest(tx1.tx_id)).toEqual(expect.objectContaining({ state: "pruned", pages: 29 }));
    expect(await fx.dag.getSitePage(pageKeyFor(tx1.tx_id, url(2)))).toBeNull();
    expect(await fx.dag.getPerceptualFingerprint(pageKeyFor(tx1.tx_id, url(2)), 0)).toBeNull();
    expect(await fx.dag.getSitePage(pageKeyFor(tx1.tx_id, firstUrl))).not.toBeNull();
    expect(await fx.dag.getPerceptualFingerprint(pageKeyFor(tx1.tx_id, firstUrl), 0)).not.toBeNull();
    await expect(fx.siteService.getPage(SITE, { url: firstUrl, at: String(t0 + 5 * MIN) }))
      .rejects.toEqual(expect.objectContaining({ status: 404, code: "site_snapshot_pruned" }));
    const now3 = await fx.siteService.getPage(SITE, { url: firstUrl });
    expect(now3.seq).toBe(3);
    expect(web.verifyPage(firstUrl, now3.text_hash, now3.proof, v3.root)).toBe(true);
    expect((await fx.siteService.getSnapshot(tx1.tx_id)).ingest.state).toBe("pruned");

    await commitSnapshot(fx, v4, { seq: 4, prev: tx3.tx_id, ts: t0 + 60 * MIN, capturedAt: t0 + 55 * MIN });
    // Kept: seq 4 and 3. Seq 2 had nothing left that a kept page uses; seq 1 loses page 3,
    // which seq 3 indexed anew, and keeps the 28 pages seq 3 still points at.
    expect(await fx.dag.getSiteIngest(tx2.tx_id)).toEqual(expect.objectContaining({ state: "pruned", pages: 0 }));
    expect(await fx.dag.listSitePages(tx2.tx_id)).toHaveLength(0);
    expect(await fx.dag.getSiteIngest(tx1.tx_id)).toEqual(expect.objectContaining({ state: "pruned", pages: 28 }));
    expect(await fx.dag.getSitePage(pageKeyFor(tx1.tx_id, url(3)))).toBeNull();
    expect(await fx.dag.getPerceptualFingerprint(pageKeyFor(tx1.tx_id, url(3)), 0)).toBeNull();
    expect(await fx.dag.getSitePage(pageKeyFor(tx1.tx_id, firstUrl))).not.toBeNull();
    expect(await fx.dag.listSitePages(tx3.tx_id)).toHaveLength(30);
  });
});

describe("pruning per part", () => {
  test("an old picture no kept version uses goes; the text rows a kept version still uses stay", async () => {
    const t0 = nowMs() - 40 * MIN;
    const v2 = repack({ seq: 2, mutate: (lines) => { Object.assign(lines[0].images.find((i) => i.pdq), { media_id: hex("5"), pdq: "f0".repeat(32) }); return lines; } });
    const fx = setup({ keep: 1, routes: { [route(real)]: real.bytes, [route(v2)]: v2.bytes } });
    const tx1 = await commitSnapshot(fx, real, { ts: t0, capturedAt: t0 - MIN });
    await commitSnapshot(fx, v2, { seq: 2, prev: tx1.tx_id, ts: t0 + 20 * MIN, capturedAt: t0 + 15 * MIN });

    const key1 = pageKeyFor(tx1.tx_id, firstUrl);
    expect((await fx.dag.getSiteIngest(tx1.tx_id)).state).toBe("pruned");
    expect(await fx.dag.getSitePage(key1)).not.toBeNull();
    expect(await fx.dag.getPerceptualFingerprint(key1, 0)).not.toBeNull();
    expect(await fx.dag.getPerceptualFingerprint(partKeyFor(key1, "image", 1), 0)).toBeNull();
    const left = (await fx.dag.getSitePageParts(key1)).map((x) => x.store_key);
    expect(left).toContain(key1);
    expect(left).not.toContain(partKeyFor(key1, "image", 1));
    expect(left.every((k) => pageKeyOfPart(k) === key1)).toBe(true);
  });
});

describe("pruning on a store whose writes land later", () => {
  test("the snapshot just indexed counts in the same pass, even when its state write is still queued", async () => {
    const t0 = nowMs() - 70 * MIN;
    const fx = setup({ keep: 2, routes: { [route(real)]: real.bytes } });
    // The Postgres store queues writes and reads from the database: mimic that.
    const queued = [];
    const save = fx.dag.saveSiteIngest.bind(fx.dag);
    fx.dag.saveSiteIngest = (row) => { queued.push(row); };
    const flush = fx.dag.flush.bind(fx.dag);
    fx.dag.flush = async () => { for (const r of queued.splice(0)) save(r); await flush(); };
    const v2 = repack({ seq: 2 });
    const v3 = repack({ seq: 3 });
    fx.fetchImpl.calls.length = 0;
    const routes = { [route(real)]: real.bytes, [route(v2)]: v2.bytes, [route(v3)]: v3.bytes };
    const fetchImpl = fakeFetch(routes);
    const siteIngest = createSiteIngest({ dag: fx.dag, sources: [SOURCE], fetchImpl, log: fx.log, keepSnapshots: 2 });
    const handler = createCommitHandler({ dag: fx.dag, nodeId: NODE_ID, siteIngest });
    const fx2 = { ...fx, siteIngest, handler };
    const tx1 = await commitSnapshot(fx2, real, { ts: t0, capturedAt: t0 - MIN });
    const tx2 = await commitSnapshot(fx2, v2, { seq: 2, prev: tx1.tx_id, ts: t0 + 20 * MIN, capturedAt: t0 + 15 * MIN });
    await commitSnapshot(fx2, v3, { seq: 3, prev: tx2.tx_id, ts: t0 + 40 * MIN, capturedAt: t0 + 35 * MIN });
    await fx.dag.flush();
    expect((await fx.dag.getSiteIngest(tx1.tx_id)).state).toBe("pruned");
  });
});

describe("a retry after a part-way run", () => {
  test("starts clean, so no page keeps a stale pointer into the index", async () => {
    const t0 = nowMs() - 40 * MIN;
    const v2 = repack({ seq: 2 });
    const fx = setup({ routes: { [route(real)]: real.bytes, [route(v2)]: v2.bytes } });
    const tx1 = await commitSnapshot(fx, real, { ts: t0, capturedAt: t0 - MIN });
    const tx2 = await commitSnapshot(fx, v2, { seq: 2, prev: tx1.tx_id, ts: t0 + 20 * MIN, capturedAt: t0 + 15 * MIN });
    const key = pageKeyFor(tx2.tx_id, firstUrl);
    expect(await storeOf(fx.dag, key)).toBe(pageKeyFor(tx1.tx_id, firstUrl));

    // What a part-way run could leave: a part pointing at index rows that are gone.
    const stale = (await fx.dag.getSitePageParts(key)).find((x) => x.kind === "text");
    fx.dag.deleteSitePageParts([stale]);
    fx.dag.saveSitePageParts([{ ...stale, store_key: `site:${hex("d")}:0000000000000000` }]);
    fx.dag.saveSiteIngest({ ...(await fx.dag.getSiteIngest(tx2.tx_id)), state: "indexing", pages: 1, next_attempt_at: 0 });

    const restarted = createSiteIngest({ dag: fx.dag, sources: [SOURCE], fetchImpl: fx.fetchImpl, log: fx.log });
    await restarted.reconcile();
    await restarted.idle();
    expect(await fx.dag.getSiteIngest(tx2.tx_id)).toEqual(expect.objectContaining({ state: "done", pages: 30 }));
    expect(await storeOf(fx.dag, key)).toBe(pageKeyFor(tx1.tx_id, firstUrl));
    expect(await fx.dag.listSitePages(tx2.tx_id)).toHaveLength(30);
  });
});

describe("private snapshots", () => {
  test("the record commits but its pack is never fetched, and a page read says why", async () => {
    const fx = setup({ routes: { [route(real)]: real.bytes } });
    const tx = await commitSnapshot(fx, real, { visibility: "private" });

    expect(fx.fetchImpl.calls).toHaveLength(0);
    expect(fx.dag.getSiteSnapshot(tx.tx_id).visibility).toBe("private");
    expect(await fx.dag.getSiteIngest(tx.tx_id)).toEqual(expect.objectContaining({ state: "private", next_attempt_at: Number.MAX_SAFE_INTEGER }));
    expect(await fx.dag.listSitePages(tx.tx_id)).toHaveLength(0);

    const snap = await fx.siteService.getSnapshot(tx.tx_id);
    expect(snap).toEqual(expect.objectContaining({ visibility: "private" }));
    expect(snap.ingest.state).toBe("private");
    expect((await fx.siteService.listSnapshots(SITE)).snapshots[0].visibility).toBe("private");
    await expect(fx.siteService.getPage(SITE, { url: firstUrl }))
      .rejects.toEqual(expect.objectContaining({ status: 404, code: "site_snapshot_private" }));

    await fx.siteIngest.reconcile();
    await fx.siteIngest.idle();
    expect(fx.fetchImpl.calls).toHaveLength(0);
  });

  test("a public snapshot after a private one is indexed, with nothing earlier to compare", async () => {
    const t0 = nowMs() - 40 * MIN;
    const v2 = repack({ seq: 2 });
    const fx = setup({ routes: { [route(real)]: real.bytes, [route(v2)]: v2.bytes } });
    const tx1 = await commitSnapshot(fx, real, { ts: t0, capturedAt: t0 - MIN, visibility: "private" });
    const tx2 = await commitSnapshot(fx, v2, { seq: 2, prev: tx1.tx_id, ts: t0 + 20 * MIN, capturedAt: t0 + 15 * MIN });

    expect(fx.dag.getSiteSnapshot(tx2.tx_id).visibility).toBeUndefined();
    expect(fx.fetchImpl.calls).toEqual([route(v2)]);
    expect(await fx.siteService.getPage(SITE, { url: firstUrl })).toEqual(expect.objectContaining({ seq: 2, changed: null, kept: null }));
    await expect(fx.siteService.getPage(SITE, { url: firstUrl, at: String(t0) }))
      .rejects.toEqual(expect.objectContaining({ code: "site_snapshot_private" }));
  });
});

describe("URL lookups", () => {
  const contentServiceFor = (fx) => createContentService({
    dag: fx.dag, scoring: initScoring(fx.dag, {}), submitTx: () => {},
    config: { nodeId: NODE_ID, nodeRegisteredId: NODE_ID, nodePrivateKey: fx.keys.node.privateKey, mediaLimits: { max_text_bytes: 1_000_000, max_image_bytes: 0, max_video_bytes: 0, max_audio_bytes: 0 } },
  });
  const line = () => LINES.find((l) => l.text && l.text.tier === "char");

  test("?url= and by-urls carry the page as the site's newest indexed snapshot holds it, with the owner's origin", async () => {
    const fx = setup({ routes: { [route(real)]: real.bytes } });
    const tx = await commitSnapshot(fx, real, { origin: "OH" });
    const svc = contentServiceFor(fx);
    const l = line();
    const out = await svc.listByUrls({ urls: [l.url, `https://${SITE}/not-in-the-snapshot`, "https://elsewhere.example/a"] });
    expect(out.results[0].site_page).toEqual({
      domain: SITE, url: l.url, seq: 1, snapshot_tx: tx.tx_id, captured_at: expect.any(Number), signer_tip_id: OWNER,
      origin_code: "OH", origin_label: "Original Human", origin_at: Number(fx.dag.getSiteSnapshot(tx.tx_id).registered_at), origin_locked: false,
      text_hash: l.text_hash, page_hash: l.page_hash,
    });
    expect(out.results.slice(1).map((r) => r.site_page)).toEqual([null, null]);
    expect(out.results.map((r) => r.items)).toEqual([[], [], []]);
    expect((await svc.listWithSitePage({ url: l.url })).site_page).toEqual(out.results[0].site_page);
    expect(await svc.listWithSitePage({ author: OWNER })).not.toHaveProperty("site_page");
  });

  test("the next snapshot decides the badge: an added page shows, a removed page no longer does, a kept page moves to the new version", async () => {
    const l = line();
    const kept = LINES.find((x) => x.url !== l.url && x.text && x.text.tier === "char");
    const added = `https://${SITE}/a-new-page`;
    const next = repack({ seq: 2, mutate: (lines) => [...lines.filter((x) => x.url !== l.url), { ...lines.find((x) => x.url === kept.url), url: added }] });
    const fx = setup({ routes: { [route(real)]: real.bytes, [route(next)]: next.bytes } });
    const t0 = nowMs() - 30 * MIN;
    const first = await commitSnapshot(fx, real, { ts: t0 });
    const svc = contentServiceFor(fx);
    const before = (await svc.listByUrls({ urls: [l.url, added] })).results.map((r) => r.site_page && r.site_page.seq);
    expect(before).toEqual([1, null]);

    const second = await commitSnapshot(fx, next, { seq: 2, prev: first.tx_id, ts: t0 + 15 * MIN });
    const after = (await svc.listByUrls({ urls: [l.url, added, kept.url] })).results.map((r) => r.site_page);
    expect(after[0]).toBeNull();
    expect(after[1]).toEqual(expect.objectContaining({ url: added, seq: 2, snapshot_tx: second.tx_id }));
    expect(after[2]).toEqual(expect.objectContaining({ url: kept.url, seq: 2, snapshot_tx: second.tx_id }));
  });

  test("a newer private snapshot leaves the lookup on the newest public one this node indexed", async () => {
    const fx = setup({ routes: { [route(real)]: real.bytes } });
    const t0 = nowMs() - 30 * MIN;
    const first = await commitSnapshot(fx, real, { ts: t0 });
    await commitSnapshot(fx, real, { seq: 2, prev: first.tx_id, ts: t0 + 15 * MIN, visibility: "private" });
    const page = (await contentServiceFor(fx).listByUrls({ urls: [line().url] })).results[0].site_page;
    expect(page).toEqual(expect.objectContaining({ seq: 1, snapshot_tx: first.tx_id, origin_code: null }));
  });
});

// Pack bytes written line by line, so a test sets every field a builder may send (origin_code).
function labeledPack({ seq = 1, labels = {} } = {}) {
  const p = repack({ seq });
  const header = web.readPack(p.bytes).header;
  const lines = p.lines.map((l) => (Object.prototype.hasOwnProperty.call(labels, l.url) ? { ...l, origin_code: labels[l.url] } : l));
  const body = `${[header, ...lines].map((x) => JSON.stringify(x)).join("\n")}\n`;
  return { ...p, bytes: new Uint8Array(zlib.gzipSync(Buffer.from(body))), lines };
}

describe("page labels", () => {
  const DAY = 24 * 60 * MIN;
  const urls = LINES.filter((l) => !l.skipped).map((l) => l.url);
  const [A, B, C] = urls;
  const allAs = (code, over = {}) => ({ ...Object.fromEntries(urls.map((u) => [u, code])), ...over });
  const rowOf = (fx, tx, url) => fx.dag.getSitePage(pageKeyFor(tx.tx_id, url));
  const codeOf = (fn) => { try { fn(); return null; } catch (err) { return err.code; } };

  test("a label changes once within 24 hours of the first label, never after and never to none; a first label is free; the site label follows the pages", () => {
    const at = 1_800_000_000_000;
    const oh = { origin_code: "OH", origin_at: at, origin_changes: 0 };
    expect(nextLabel(null, "OH", at)).toEqual(oh);
    expect(nextLabel(null, undefined, at)).toEqual({ origin_code: null, origin_at: null, origin_changes: 0 });
    expect(nextLabel(oh, undefined, at + 9 * DAY)).toEqual(oh);
    expect(nextLabel(oh, "OH", at + 9 * DAY)).toEqual(oh);
    expect(nextLabel(oh, "AA", at + DAY)).toEqual({ origin_code: "AA", origin_at: at, origin_changes: 1 });
    expect(codeOf(() => nextLabel(oh, "AA", at + DAY + 1))).toBe("label_locked");
    expect(codeOf(() => nextLabel({ ...oh, origin_code: "AA", origin_changes: 1 }, "OH", at + 1))).toBe("label_locked");
    expect(codeOf(() => nextLabel(oh, null, at + 1))).toBe("label_removed");
    expect(nextLabel({ origin_code: null, origin_at: null, origin_changes: 0 }, "AG", at + 9 * DAY)).toEqual({ origin_code: "AG", origin_at: at + 9 * DAY, origin_changes: 0 });

    expect(siteLabelOf(["OH", "OH"])).toEqual(expect.objectContaining({ label: "OH", record: "OH" }));
    expect(siteLabelOf(["OH", "AA"])).toEqual(expect.objectContaining({ label: "MX", record: "MX" }));
    expect(siteLabelOf(["OH", null])).toEqual({ label: "OH", record: null, counts: { OH: 1, AA: 0, AG: 0, MX: 0, none: 1 } });
    expect(siteLabelOf([null, null])).toEqual(expect.objectContaining({ label: null, record: null }));
  });

  test("a labeled pack gives each page its own label; the version counts them and derives the site label", async () => {
    const v1 = labeledPack({ labels: allAs("OH", { [B]: "AA" }) });
    const fx = setup({ routes: { [route(v1)]: v1.bytes } });
    const tx = await commitSnapshot(fx, v1, { origin: "MX" });
    const view = (await fx.siteService.getSnapshot(tx.tx_id)).ingest;
    expect(view).toEqual(expect.objectContaining({ state: "done", site_label: "MX", labels: { OH: urls.length - 1, AA: 1, AG: 0, MX: 0, none: 0 } }));
    expect(await fx.siteService.getPage(SITE, { url: B })).toEqual(expect.objectContaining({
      origin_code: "AA", origin_label: "AI-Assisted", origin_at: Number(fx.dag.getSiteSnapshot(tx.tx_id).registered_at), origin_locked: false,
    }));
    expect((await fx.siteService.listSnapshots(SITE)).snapshots[0]).toEqual(expect.objectContaining({ origin_code: "MX", site_label: "MX" }));
  });

  test("a labeled pack whose record is not its pages' site label, or with an unknown or null label, is refused and indexes nothing", async () => {
    const { [A]: _unlabeled, ...others } = allAs("OH");
    const partial = labeledPack({ labels: others });
    // The library's reader refuses any line label but OH, AA, AG, MX (null and "" too).
    const unknown = labeledPack({ labels: allAs("OH", { [A]: "XX" }) });
    const explicitNull = labeledPack({ labels: allAs("OH", { [A]: null }) });
    for (const [pack, origin, code] of [[partial, "OH", "site_label_mismatch"], [unknown, "MX", "pack_unreadable"], [explicitNull, "MX", "pack_unreadable"]]) {
      const fx = setup({ routes: { [route(pack)]: pack.bytes } });
      const tx = await commitSnapshot(fx, pack, { origin });
      expect(await fx.dag.getSiteIngest(tx.tx_id)).toEqual(expect.objectContaining({ state: "mismatch", last_error: expect.stringContaining(code) }));
      expect(await fx.dag.listSitePages(tx.tx_id)).toHaveLength(0);
    }
  });

  test("a legacy pack's record labels every page; an empty record states nothing, so pages keep theirs and a new page has none", async () => {
    const added = `https://${SITE}/a-new-page`;
    const v2 = repack({ seq: 2, mutate: (lines) => [...lines, { ...lines.find((x) => x.text && x.text.tier === "char"), url: added }] });
    const fx = setup({ routes: { [route(real)]: real.bytes, [route(v2)]: v2.bytes } });
    const t0 = nowMs() - 30 * MIN;
    const tx1 = await commitSnapshot(fx, real, { ts: t0, origin: "AA" });
    const tx2 = await commitSnapshot(fx, v2, { seq: 2, prev: tx1.tx_id, ts: t0 + 15 * MIN });
    const first = await rowOf(fx, tx1, A);
    expect(first).toEqual(expect.objectContaining({ origin_code: "AA", origin_changes: 0 }));
    expect(await rowOf(fx, tx2, A)).toEqual(expect.objectContaining({ origin_code: "AA", origin_at: first.origin_at, origin_changes: 0 }));
    expect((await rowOf(fx, tx2, added)).origin_code).toBeNull();
    expect((await fx.siteService.getSnapshot(tx2.tx_id)).ingest).toEqual(expect.objectContaining({
      state: "done", site_label: "AA", labels: expect.objectContaining({ AA: urls.length, none: 1 }),
    }));
  });

  test("over versions: first labels, one change, then refused relabels and removals are skipped as bases, and a late first label still goes", async () => {
    const t0 = nowMs() - 3 * DAY;
    const packs = {
      v1: real,                                                              // legacy, empty record: nothing labeled
      v2: labeledPack({ seq: 2, labels: { [A]: "OH", [B]: "AA" } }),
      v3: labeledPack({ seq: 3, labels: { [A]: "AA", [B]: "AA" } }),       // A changes once, within 24 h
      v4: labeledPack({ seq: 4, labels: { [A]: "OH", [B]: "AA" } }),       // a second change: locked
      v5: labeledPack({ seq: 5, labels: { [A]: "AA", [B]: "OH" } }),       // B, 28 h after its first label: locked
      v6: labeledPack({ seq: 6, labels: { [A]: "AA" } }),                  // B's label dropped: removed
      v7: labeledPack({ seq: 7, labels: { [A]: "AA", [B]: "AA", [C]: "AG" } }),
    };
    const fx = setup({ routes: Object.fromEntries(Object.values(packs).map((p) => [route(p), p.bytes])) });
    const at = { v1: t0, v2: t0 + 2 * 60 * MIN, v3: t0 + 3 * 60 * MIN, v4: t0 + 4 * 60 * MIN, v5: t0 + 30 * 60 * MIN, v6: t0 + 31 * 60 * MIN, v7: t0 + 32 * 60 * MIN };
    const tx = {};
    let prev = null;
    for (const [name, pack] of Object.entries(packs)) {
      tx[name] = await commitSnapshot(fx, pack, { seq: Number(name.slice(1)), prev, ts: at[name] });
      prev = tx[name].tx_id;
    }
    const state = async (name) => fx.dag.getSiteIngest(tx[name].tx_id);
    expect(await rowOf(fx, tx.v2, A)).toEqual(expect.objectContaining({ origin_code: "OH", origin_at: at.v2, origin_changes: 0 }));
    expect(await rowOf(fx, tx.v3, A)).toEqual(expect.objectContaining({ origin_code: "AA", origin_at: at.v2, origin_changes: 1 }));
    expect(await state("v4")).toEqual(expect.objectContaining({ state: "mismatch", last_error: expect.stringContaining("label_locked") }));
    expect(await state("v5")).toEqual(expect.objectContaining({ state: "mismatch", last_error: expect.stringContaining("label_locked") }));
    expect(await state("v6")).toEqual(expect.objectContaining({ state: "mismatch", last_error: expect.stringContaining("label_removed") }));
    for (const name of ["v4", "v5", "v6"]) expect(await fx.dag.listSitePages(tx[name].tx_id)).toHaveLength(0);
    expect(await state("v7")).toEqual(expect.objectContaining({ state: "done", site_label: "MX" }));
    expect(await rowOf(fx, tx.v7, A)).toEqual(expect.objectContaining({ origin_code: "AA", origin_at: at.v2, origin_changes: 1 }));
    expect(await rowOf(fx, tx.v7, C)).toEqual(expect.objectContaining({ origin_code: "AG", origin_at: at.v7, origin_changes: 0 }));
    const listed = await fx.siteService.listPages(SITE, { label: "AG" });
    expect(listed).toEqual(expect.objectContaining({ seq: 7, snapshot_tx: tx.v7.tx_id }));
    // Given 40 h before this read, so locked by now.
    expect(listed.pages).toEqual([expect.objectContaining({ url: C, origin_code: "AG", origin_at: at.v7, origin_locked: true })]);
    expect((await fx.siteService.listPages(SITE, { label: "AA" })).pages.every((p) => p.origin_locked)).toBe(true);
  });

  test("GET pages lists every page of the newest indexed version with its label, filtered by label or address and paged by cursor", async () => {
    const v1 = labeledPack({ labels: allAs("OH", { [A]: "AA" }) });
    const fx = setup({ routes: { [route(v1)]: v1.bytes } });
    const tx = await commitSnapshot(fx, v1, { origin: "MX" });
    const all = await fx.siteService.listPages(SITE);
    expect(all).toEqual(expect.objectContaining({ domain: SITE, seq: 1, snapshot_tx: tx.tx_id, next_cursor: null }));
    expect(all.pages.map((p) => p.url)).toEqual([...urls].sort());
    expect(all.pages.find((p) => p.url === A)).toEqual({
      url: A, text_hash: LINES[0].text_hash, offsite: false, origin_code: "AA", origin_label: "AI-Assisted",
      origin_at: Number(fx.dag.getSiteSnapshot(tx.tx_id).registered_at), origin_locked: false,
    });
    expect((await fx.siteService.listPages(SITE, { label: "AA" })).pages.map((p) => p.url)).toEqual([A]);
    expect((await fx.siteService.listPages(SITE, { label: "none" })).pages).toEqual([]);
    const deep = urls.find((u) => new URL(u).pathname.length > 1);
    const word = new URL(deep).pathname.split("/").filter(Boolean).pop();
    const found = (await fx.siteService.listPages(SITE, { q: word.toUpperCase() })).pages.map((p) => p.url);
    expect(found).toContain(deep);
    expect(found.every((u) => u.toLowerCase().includes(word.toLowerCase()))).toBe(true);

    const walked = [];
    let cursor;
    do {
      const page = await fx.siteService.listPages(SITE, { limit: 2, ...(cursor ? { cursor } : {}) });
      walked.push(...page.pages.map((p) => p.url));
      cursor = page.next_cursor;
    } while (cursor);
    expect(walked).toEqual([...urls].sort());

    await expect(fx.siteService.listPages(SITE, { label: "ZZ" })).rejects.toEqual(expect.objectContaining({ status: 400, code: "label_invalid" }));
    await expect(fx.siteService.listPages(SITE, { limit: SITE_INGEST.PAGES_LIST_MAX + 1 })).rejects.toEqual(expect.objectContaining({ status: 400, code: "limit_invalid" }));
    expect(await fx.siteService.listPages("nothing-here.example")).toEqual({ domain: "nothing-here.example", seq: null, snapshot_tx: null, pages: [], next_cursor: null });
  });
});
