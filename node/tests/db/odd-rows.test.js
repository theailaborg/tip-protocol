"use strict";

// Whatever a record holds, a node keeps running and reads back after a restart exactly what
// it had in memory. Runs on file SQLite through Knex, and on Postgres (the database that
// enforces lengths and types) with TIP_CONFORMANCE_PG=1.

const path = require("path");
const fs = require("fs");
const os = require("os");
const { randomBytes } = require("crypto");
const { initCrypto } = require("../../../shared/crypto");
const { KnexAdapter, PRIMARY_KEYS } = require("../../src/db/knex-adapter");
const { loadTypes } = require("../../src/network/proto");
const { log } = require("../../src/logger");

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "odd-rows-"));
let files = 0;
const DATABASES = [["SQLite", async () => {
  const f = path.join(tmp, `${files++}.db`);
  return { open: () => new KnexAdapter("better-sqlite3", { dbName: f }, log), done: async () => {} };
}]];
if (process.env.TIP_CONFORMANCE_PG === "1") {
  const { pg } = require("../../knexfile");
  DATABASES.push(["Postgres", async () => {
    const admin = require("knex")(pg);
    const schema = `odd_${randomBytes(8).toString("hex")}`;
    await admin.schema.createSchema(schema);
    return {
      open: () => new KnexAdapter("postgres", { dbUrl: { ...pg.connection, options: `-c search_path=${schema}` } }, log),
      done: async () => { await admin.schema.dropSchema(schema, true); await admin.destroy(); },
    };
  }]);
}
beforeAll(async () => { await initCrypto(); await loadTypes(); });
afterAll(() => fs.rmSync(tmp, { recursive: true, force: true }));

const T = 1767225600000;
const A = "tip://id/US-aabbccdd11223344";
const canon = (st) => [...st.iterateCanonicalState()].map((r) => JSON.stringify(r));
// The fields that differ, short enough to read in a failure.
const differences = (a, b) => {
  const [x, y] = [canon(a), canon(b)];
  const out = x.length === y.length ? [] : [`${x.length} rows, then ${y.length}`];
  for (let i = 0; i < x.length && out.length < 20; i++) {
    if (x[i] === y[i]) continue;
    const [p, q] = [JSON.parse(x[i]), JSON.parse(y[i] || "{}")];
    for (const f of new Set([...Object.keys(p.row), ...Object.keys(q.row || {})])) {
      const [u, v] = [p.row[f], (q.row || {})[f]].map((z) => `${JSON.stringify(z)}`.slice(0, 40));
      if (u !== v) out.push(`${p.table}.${f} ${u} became ${v}`);
    }
  }
  return out;
};
const TEXTS = ["plain", "nul \u0000 inside", "cut \ud83d", "\udc00", "\u0001json:\"x\"", "\u0001json:" + "n".repeat(249),
  "\ud83d".repeat(200), "x".repeat(300), "x".repeat(3000), "\ud83d\ude00".repeat(600), "\ud83d\ude00", randomBytes(6000).toString("base64"),
  5, 1.5, true, { a: 1 }, [1, "b"], "12"];
const NUMBERS = [0, 1, -1, 1.5, 3e9, 2 ** 53, 2 ** 60, 1e300, "12", "x", null, true];

const SAVES = {
  saveIdentity: { tip_id: A, region: "US", vp_id: "tip://vp/v", verification_tier: "T1", founding: false, status: "active",
    registered_at: T, tx_id: "a".repeat(64), creator_name: "n", org_type: "o", org_id_basis: "b", biometric_commit: "c",
    score_display_mode: "TIER_ONLY", tip_id_type: "personal", public_key: "aa", algorithm: "ml-dsa-65" },
  saveContent: { ctid: "tip://c/OH-1", origin_code: "OH", content_hash: "h", author_tip_id: A, signer_tip_id: A, authors: [{ tip_id: A }],
    attribution_mode: "self", extras: {}, cna_version: "2.2", status: "registered", prescan_probability: 0.25, prescan_tier: "low", prescan_status: "completed",
    prescan_completed_at: T, prescan_assigned_node_id: "n", prescan_content_type: "text", content_type_hint: "text", registered_at: T,
    registered_urls: ["https://a.b/c"], media: [], media_canonical_hash: null, tx_id: "t", parent_url: "https://a.b" },
  savePlatformLink: { id: `${A}::github`, tip_id: A, platform: "github", handle: "h", profile_url: "https://x", status: "active", linked_at: T,
    verified_at: T, unlinked_at: null, unlink_tx_id: null, node_id: "n", tx_id: "t" },
  savePrescanReview: { review_id: "r1", ctid: "tip://c/OH-1", creator_tip_id: A, assigned_reviewer: A, triggered_at_round: 1, triggered_at_ms: T,
    decided_at_round: 2, confirmed_at_round: 3, confirmed_at_ms: T, state: "triggered", decision_note: "d", suggested_origin: "AA" },
  saveVP: { vp_id: "tip://vp/v", name: "n", jurisdiction: "US", jurisdiction_tier: "green", status: "active", registered_at: T },
  saveNode: { node_id: "tip://node/n", name: "n", status: "active", api_endpoint: "https://n", operated_by: "o", registered_at: T },
  saveInterest: { slug: "s", label: "l", category: "c", registered_at: T, registered_by_vp_id: "v", tx_id: "t" },
  saveDomainBinding: { domain: "a.b", tip_id: A, binding_state: "verified", method: "dns", claimed_at: T, verified_at: T, expires_at: T,
    consecutive_failures: 0, node_id: "n", claim_signature: "s", binding_signature: "s", tx_id: "t" },
  saveOrgMember: { invite_tx_id: "i", org_tip_id: A, member_tip_id: A, role: "member", extra_roles: null, roles_claim: null, status: "active",
    invited_at: T, invited_claim: T, accepted_at: T, add_tx_id: "a", removed_at: null, remove_tx_id: null, removed_by: null },
  saveEntityKey: { entity_type: "identity", entity_id: A, public_key: "bb", algorithm: "ml-dsa-65", valid_from_ts: T + 5, valid_to_ts: null, source_tx_id: "t" },
};
const PK = { saveIdentity: ["tip_id"], saveContent: ["ctid"], savePlatformLink: ["id", "tip_id", "platform"], savePrescanReview: ["review_id"], saveVP: ["vp_id"],
  saveNode: ["node_id"], saveInterest: ["slug"], saveDomainBinding: ["domain"], saveOrgMember: ["invite_tx_id"], saveEntityKey: ["entity_type", "entity_id", "valid_from_ts"] };
const LISTS = new Set(["authors", "extras", "registered_urls", "media", "founding"]);
const isNumber = (field, v) => typeof v === "number" || /_at$|_ms$|_ts$|_claim$|_round$/.test(field);

// One row per field and odd value, each under a key of its own.
function* oddRecords() {
  let n = 0;
  for (const [save, base] of Object.entries(SAVES)) {
    for (const field of Object.keys(base)) {
      if (LISTS.has(field)) continue;
      for (const v of isNumber(field, base[field]) ? NUMBERS : TEXTS) {
        const pk = PK[save].includes(field);
        if (pk && typeof v !== "string") continue;   // keys are strings, checked before a record is accepted
        n++;
        const rec = { ...base };
        for (const k of PK[save]) if (typeof rec[k] === "string") rec[k] = `${rec[k]}-${n}`;
        rec[field] = pk ? `${v}-${n}` : v;
        if (save === "savePlatformLink") rec.id = `${rec.tip_id}::${rec.platform}`;
        yield [save, rec, field, v];
      }
    }
  }
}

describe.each(DATABASES)("%s", (_name, database) => {
  let db, exit, stores;
  const open = async () => { const s = db.open(); await s.migrate(); stores.push(s); return s; };
  // What a restart reads is what memory holds, and the periodic check agrees.
  const settled = async (s) => {
    await s.flush();
    expect(exit).not.toHaveBeenCalled();
    expect(await s._parityMismatches(s._paritySnapshot())).toEqual([]);
    const again = await open();
    expect(differences(s, again)).toEqual([]);
    expect(again.stateRoot()).toBe(s.stateRoot());
    return again;
  };
  beforeEach(async () => { stores = []; db = await database(); exit = jest.spyOn(process, "exit").mockImplementation(() => {}); });
  afterEach(async () => {
    exit.mockRestore();
    for (const s of stores) { clearInterval(s._ffWatchdog); await s.knex.destroy(); }
    await db.done();
  });

  test("any value in any field of any record is read back as it was", async () => {
    const s = await open();
    for (const [save, rec] of oddRecords()) s[save](rec);
    const again = await settled(s);
    expect(again.getPlatformLinksByTipId(A).every((r, i) => JSON.stringify(r) === JSON.stringify(s.getPlatformLinksByTipId(A)[i]))).toBe(true);
    await settled(again);
  }, 120000);

  test("the same through a bulk install, twice over the same keys", async () => {
    const s = await open();
    s.beginBulkInstall();
    for (const [save, rec] of oddRecords()) s[save](rec);
    for (const [save, rec] of oddRecords()) s[save](rec);
    s.endBulkInstall();
    await settled(s);
  }, 120000);

  test("a commit with odd rows lands whole", async () => {
    const s = await open();
    s.runInTransaction(() => {
      s.saveVP({ ...SAVES.saveVP, name: "n".repeat(300) });
      s.saveIdentity({ ...SAVES.saveIdentity, creator_name: "good" });
      s.saveContent({ ...SAVES.saveContent, content_type_hint: "h".repeat(17), prescan_status: "p".repeat(17), prescan_tier: "p".repeat(17), prescan_assigned_node_id: "n".repeat(513) });
      s.saveTx({ tx_id: "f".repeat(64), tx_type: "REGISTER_CONTENT", timestamp: T, data: { tip_id: "t".repeat(600) }, signature: "s" });
    });
    const again = await settled(s);
    expect(again.getIdentity(A).creator_name).toBe("good");
    expect(again.getTx("f".repeat(64))).toBeTruthy();
  });

  test("changes and deletes reach an odd row, and a row can turn odd and back", async () => {
    const s = await open();
    const long = "h".repeat(400);
    s.saveContent({ ...SAVES.saveContent, content_type_hint: long, verification_count: 2 });
    s.updateContentStatus("tip://c/OH-1", "verified");
    s.updateContentOrigin("tip://c/OH-1", "AA", "verified");
    s.updateContentUrls("tip://c/OH-1", ["https://q"]);
    s.incrementContentCounter("tip://c/OH-1", "verification_count");
    s.saveIdentity({ ...SAVES.saveIdentity, region: long });
    s.addRevocation(A, "REVOKE_VP", T, "t");
    s.saveNode({ ...SAVES.saveNode, name: "\u0000" });
    s.updateNodeEndpoint("tip://node/n", "https://m", T);
    s.savePlatformLink({ ...SAVES.savePlatformLink, handle: long });
    s.updatePlatformLinkStatus(A, "github", { status: "unlinked", unlinked_at: T, unlink_tx_id: "u" });
    let again = await settled(s);
    expect(again.getContent("tip://c/OH-1")).toMatchObject({ status: "verified", origin_code: "AA", registered_urls: ["https://q"], verification_count: 3, content_type_hint: long });
    expect(again.getIdentity(A)).toMatchObject({ status: "revoked", region: long });
    expect(again.getNode("tip://node/n")).toMatchObject({ api_endpoint: "https://m", name: "\u0000" });
    expect(again.getPlatformLink(A, "github")).toMatchObject({ status: "unlinked", handle: long });

    again.updateContentOrigin("tip://c/OH-1", "O".repeat(50), "verified");
    again.saveContent({ ...SAVES.saveContent });                       // fits again
    again.saveContent({ ...SAVES.saveContent, ctid: "tip://c/OH-2" });
    again.updateContentOrigin("tip://c/OH-2", "O".repeat(50), "x");     // an ordinary row turns odd
    again = await settled(again);
    expect(again._odd.all("content").map((r) => r.tip_ctid)).toEqual(["tip://c/OH-2"]);
    expect(again.getContent("tip://c/OH-2").origin_code).toBe("O".repeat(50));

    again.deleteCanonicalRow("content", { ctid: "tip://c/OH-2" });
    again.deleteCanonicalRow("platform_links", { id: `${A}::github` });
    again = await settled(again);
    expect(again.getContent("tip://c/OH-2")).toBeNull();
    again.clearCanonicalState();
    again = await settled(again);
    expect(again._odd.has("identities")).toBe(false);
    expect((await again.knex("odd_rows").select("*")).length).toBe(0);
  });

  test("the first of two rows with one key stays, odd or not", async () => {
    const s = await open();
    const tx = (type, id) => ({ tx_id: id.repeat(64), tx_type: type, timestamp: T, data: {}, signature: "s" });
    s.saveTx(tx("T".repeat(90), "a")); s.saveTx(tx("SHORT", "a"));
    s.saveTx(tx("SHORT", "b")); s.saveTx(tx("T".repeat(90), "b"));
    await s.flush();
    expect((await s._allRows("transactions")).map((r) => [r.tx_id[0], r.tx_type.length]).sort()).toEqual([["a", 90], ["b", 5]]);
    s.saveMempoolTx({ ...tx("REVOKE_VP", "c"), data: { tip_id: "t".repeat(900) } });
    s.saveMempoolTx({ ...tx("REVOKE_VP", "d"), data: { tip_id: { a: 1 } } });
    s.deleteMempoolTxs(["c".repeat(64), "\u0000", "z".repeat(900)]);
    s.deleteMempoolTx("\ud83d");
    const again = await settled(s);
    expect(again.getMempoolTxs().length).toBe(1);
  });

  test("text that looks like an earlier encoding is just text", async () => {
    const s = await open();
    await s.knex("verification_providers").insert({ vp_id: "tip://vp/raw", name: "\u0001json:\"x\"", jurisdiction: "US", jurisdiction_tier: "green", status: "active", registered_at: T });
    expect((await open()).getVP("tip://vp/raw").name).toBe("\u0001json:\"x\"");
  });

  test("the primary key of every table read at a start is the one the database has", async () => {
    const s = await open();
    const { rows } = _name === "Postgres"
      ? await s.knex.raw("SELECT c.relname AS t, a.attname AS c FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = ANY(i.indkey) WHERE i.indisprimary AND c.relnamespace = current_schema()::regnamespace")
      : { rows: await s.knex.raw("SELECT m.name AS t, p.name AS c FROM sqlite_master m, pragma_table_info(m.name) p WHERE m.type = 'table' AND p.pk > 0") };
    const has = {};
    for (const r of rows) (has[r.t] = has[r.t] || []).push(r.c);
    for (const [table, pks] of Object.entries(PRIMARY_KEYS)) expect([table, [...pks].sort()]).toEqual([table, (has[table] || []).sort()]);
  });

  test("a row an earlier release wrote to its table wins over the one in odd_rows at the next start", async () => {
    const s = await open();
    for (const [save, rec, , v] of oddRecords()) if (v === TEXTS[1]) s[save](rec);
    await s.flush();
    const odd = await s.knex("odd_rows").select("*");
    // The earlier release knows only the tables: it writes some of these rows again, with plain texts.
    let taken = 0;
    const seen = new Set();
    for (const { table_name: table, row_json } of odd) {
      const row = JSON.parse(row_json);
      const pk = Object.fromEntries(PRIMARY_KEYS[table].map((c) => [c, row[c]]));
      if (seen.has(table) || s._odd.misfit(table, pk)) continue;
      seen.add(table);
      for (const [c, x] of Object.entries(row)) if (typeof x === "string" && s._odd.misfit(table, { [c]: x })) row[c] = "newer";
      await s.knex(table).insert(row);
      taken++;
    }
    expect(taken).toBeGreaterThan(3);
    expect(await s._parityMismatches(s._paritySnapshot())).not.toEqual([]);
    const again = await open();
    expect((await again.knex("odd_rows").select("*")).length).toBe(odd.length - taken);
    expect(await again._parityMismatches(again._paritySnapshot())).toEqual([]);
    expect(canon(again).filter((r) => r.includes('"newer"')).length).toBeGreaterThan(2);
    await settled(again);
  });

  test("a row that fits again is an ordinary row from then on", async () => {
    const s = await open();
    s.saveContent({ ...SAVES.saveContent, content_type_hint: "h".repeat(17) });
    s.saveContent(SAVES.saveContent);
    s.updateContentStatus("tip://c/OH-1", "verified");
    s.saveVP({ ...SAVES.saveVP, name: "n".repeat(300) });
    s.deleteCanonicalRow("verification_providers", { vp_id: "tip://vp/v" });
    s.saveVP(SAVES.saveVP);
    await settled(s);
    expect(await s.knex("odd_rows").select("*")).toEqual([]);
  });

  test("a write of some columns keeps the others, and a key no table can hold changes nothing", async () => {
    const s = await open();
    s.saveVP(SAVES.saveVP);
    await s.flush();
    await s._putRow("verification_providers", "vp_id", { vp_id: "tip://vp/v", name: "n".repeat(300) }, "merge");
    expect(s._odd.all("verification_providers")).toMatchObject([{ vp_id: "tip://vp/v", name: "n".repeat(300), jurisdiction: "US", status: "active" }]);
    s.addRevocation("no such \u0000 id", "REVOKE_VP", T, "t");
    s.addRevocation("\ud83d".repeat(900), "REVOKE_VP", T, "t");
    s.setOwnerHead(`identity:${randomBytes(6000).toString("base64")}`, "t");
    await s.flush();
    expect(exit).not.toHaveBeenCalled();
    expect(s._odd.all("revocations").length).toBe(2);
    expect(s._odd.all("owner_heads").length).toBe(1);
  });

  test("what fits a column", async () => {
    const s = await open();
    const fits = (table, column, v) => s._odd.misfit(table, { [column]: v }) === null;
    const yes = (t, c, ...vs) => { for (const v of vs) expect([v, fits(t, c, v)]).toEqual([v, true]); };
    const no = (t, c, ...vs) => { for (const v of vs) expect([v, fits(t, c, v)]).toEqual([v, false]); };
    yes("content", "prescan_probability", 0, 0.1, -1e300);
    no("content", "prescan_probability", "0.1", NaN, Infinity, true, {}, null, undefined);
    yes("content", "registered_at", 0, T, 2 ** 53 - 1);
    no("content", "registered_at", 2 ** 53, 0.5, "1", null, undefined);
    yes("content", "content_type_hint", "h".repeat(16), "", null);
    no("content", "content_type_hint", "h".repeat(17), "\u20ac".repeat(6), 1, false, undefined);
    expect(s._odd.misfit("content", { not_a_column: undefined })).toBe(null);
    const { OddRows } = require("../../src/db/odd-rows");
    expect(OddRows.key(["a", "b"], { a: 1, b: 2 })).toBe(OddRows.key(["b", "a"], { a: 1, b: 2 }));
    expect(OddRows.key(["a", "b"], { a: 1, b: 2 })).not.toBe(OddRows.key(["a", "b"], { a: 2, b: 1 }));
  });

  test("ordinary records never leave their tables", async () => {
    const s = await open();
    for (const [save, rec] of Object.entries(SAVES)) s[save](rec);
    s.setScore(A, 500, 0, T); s.addDedupHash("1", 1, A); s.setOwnerHead(`identity:${A}`, "t");
    await settled(s);
    expect((await s.knex("odd_rows").select("*"))).toEqual([]);
  });

  test("a snapshot install leaves every ordinary row in its table", async () => {
    const { buildCommittedDag } = require("../helpers/commit-builder");
    const { attemptInstall } = require("../helpers/snapshot-install");
    const fx = buildCommittedDag({ committeeSize: 3, round: 4, seedTxs: 5,
      preCommitMutate: (d) => { for (let i = 0; i < 50; i++) d.addDedupHash(`7${i}`.padEnd(20, "0"), Math.floor(T / 1000) + i, A); } });
    const { initDAGAsync } = require("../../src/dag");
    const s = db.open();
    stores.push(s);
    const make = jest.spyOn(require("../../src/db/index"), "createStore").mockReturnValue(s);
    const dag = await initDAGAsync({});
    make.mockRestore();
    await attemptInstall(fx.sourceDag, dag, { chunkSize: 65536 });
    expect(s.dedupCount()).toBeGreaterThanOrEqual(50);
    const again = await settled(s);
    expect(again.stateRoot()).toBe(fx.stateRoot);
    expect(await s.knex("odd_rows").select("*")).toEqual([]);
  });

  test("a row without a required column stays whole through later changes", async () => {
    const s = await open();
    const { signer_tip_id: _s, ...content } = SAVES.saveContent;
    const { tx_id: _t, ...link } = SAVES.savePlatformLink;
    s.saveContent(content); s.savePlatformLink(link);
    await s.flush();
    s.updateContentStatus(content.ctid, "disputed");
    s.savePlatformLink({ ...link, handle: "other" });
    const again = await settled(s);
    expect(again.getContent(content.ctid).status).toBe("disputed");
  });

  test("bytes in an odd row come back as bytes", async () => {
    const s = await open();
    await s._putRow("prescan_jobs", "job_id", { job_id: "j".repeat(900), tip_ctid: "c", status: "pending", payload: Buffer.from([0, 1, 255]) }, "ignore");
    const again = await open();
    const [row] = again._odd.all("prescan_jobs");
    expect([Buffer.isBuffer(row.payload), [...row.payload]]).toEqual([true, [0, 1, 255]]);
  });

  test("a bulk install with two rows of one key keeps the first, odd or not", async () => {
    const s = await open();
    const tx = (type, id) => ({ tx_id: id.repeat(64), tx_type: type, timestamp: T, data: {}, signature: "s" });
    s.beginBulkInstall();
    s.saveTx(tx("T".repeat(90), "a")); s.saveTx(tx("SHORT", "a"));
    s.saveTx(tx("SHORT", "b")); s.saveTx(tx("T".repeat(90), "b"));
    s.endBulkInstall();
    await settled(s);
    expect((await s._allRows("transactions")).map((r) => [r.tx_id[0], r.tx_type.length]).sort()).toEqual([["a", 90], ["b", 5]]);
  });

  test("a commit whose index is taken is left out alone: the rest of its round, or of its chunk, is kept", async () => {
    const s = await open();
    const commit = (round, index) => ({ round, consensus_index: index, anchor_cert_hash: `c${round}`, leader_node_id: "n", committee: [], support_count: 2,
      committed_at: T, state_merkle_root: "r", txs_merkle_root: "r", ack_signer_ids: [], ack_signatures: [], ack_signed_ats: [], cert_timestamp: T });
    s.saveCommit(commit(1, 1));
    s.runInTransaction(() => { s.saveCommit(commit(2, 1)); s.saveVP(SAVES.saveVP); });
    s.beginBulkInstall();
    for (const c of [commit(3, 1), commit(4, 4)]) s.saveCommit(c);
    s.endBulkInstall();
    await s.flush();
    expect(exit).not.toHaveBeenCalled();
    expect((await s.knex("commits").select("round").orderBy("round")).map((r) => r.round)).toEqual([1, 4]);
    expect((await s.knex("verification_providers").select("*")).length).toBe(1);
  });

  test("a transaction the database refuses stops the node: nothing is written after the hole", async () => {
    const s = await open();
    s.runInTransaction(() => { s.saveVP(SAVES.saveVP); s._ff(() => { throw new Error("connection lost"); }); });
    await s.flush();
    expect(exit).toHaveBeenCalledWith(78);
    expect(await s.knex("verification_providers").select("*")).toEqual([]);
  });

  test("the search queue holds a bounded number of rows, and one large item still goes in", async () => {
    const s = await open();
    const ran = [];
    s._advisoryWrite("a", async () => ran.push("a"), 1_000_000);
    s._advisoryWrite("b", async () => ran.push("b"), 1);
    await s.flush();
    s._advisoryWrite("c", async () => ran.push("c"), 200_000);
    s._advisoryWrite("d", async () => ran.push("d"), 50_000);
    s._advisoryWrite("e", async () => ran.push("e"), 1);
    await s.flush();
    expect(ran).toEqual(["a", "c", "d"]);
    expect([s._advisoryDepth, s._advisoryRows]).toEqual([0, 0]);
  });

  test("a search index write that hangs holds nothing else up", async () => {
    const s = await open();
    s._advisoryWrite("phash_code", () => new Promise(() => {}));
    s.saveVP(SAVES.saveVP);
    await s.flushState();   // what a snapshot install waits for
    expect((await s.knex("verification_providers").select("*")).length).toBe(1);
  });
});
