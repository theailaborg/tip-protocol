"use strict";

// Scale simulation for POST /v1/content/lookup (image near match), on Postgres.
//
// Seeds N image fingerprints into phash_code through the real KnexAdapter
// schema, then times findPhashCandidates for a near-copy query with and
// without the lookup cap. A share of rows carries one "hot" chunk value, the
// way flat or near-blank pictures pile up on the same PDQ chunk in real data.
//
//   DB_HOST=localhost DB_PORT=55499 DB_NAME=tip DB_USER=tip DB_PASSWORD=tip \
//   SIM_ROWS=1000000 SIM_HOT=0.05 node tests/sim/content-lookup-scale-sim.js
//
// Prints rows read and milliseconds per query. Never point it at a live node's
// database: it drops and refills phash_code.

const { performance } = require("perf_hooks");
const { KnexAdapter } = require("../../src/db/knex-adapter");
const { queryKeys } = require("tip-content-fingerprint/src/image/mih");
const { matchImage } = require("../../src/perceptual/matcher");
const { LOOKUP } = require("../../src/schemas/content-lookup");

const N = Number(process.env.SIM_ROWS || 1000000);
const HOT = Number(process.env.SIM_HOT || 0.05);
const RUNS = Number(process.env.SIM_RUNS || 20);
const log = { info() {}, warn() {}, error() {} };

function pct(arr, p) {
  const s = [...arr].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))];
}

async function main() {
  const a = new KnexAdapter("postgres", {
    dbHost: process.env.DB_HOST, dbPort: Number(process.env.DB_PORT), dbName: process.env.DB_NAME,
    dbUser: process.env.DB_USER, dbPassword: process.env.DB_PASSWORD,
  }, log);
  await a.migrate();
  const k = a.knex;
  const have = Number((await k("phash_code").count({ n: "*" }))[0].n);
  if (have !== N) {
    console.log(`seeding ${N.toLocaleString()} image rows (${Math.round(HOT * 100)}% share one hot chunk value)...`);
    await k.raw("TRUNCATE phash_code");
    const t0 = performance.now();
    // pdq = two md5s (64 hex); each 16-bit chunk is read back out of it. Hot rows
    // get c0 = 0 and a pdq that starts 0000, the shape a blank picture produces.
    await k.raw(`
      INSERT INTO phash_code (tip_ctid, component_idx, frame, profile, modality, ts, quality, pdq,
        c0,c1,c2,c3,c4,c5,c6,c7,c8,c9,c10,c11,c12,c13,c14,c15)
      SELECT 'OH-' || lpad(to_hex(g), 14, '0') || '-0001', 0, 0, 'cf-image-1', 'image', NULL, 90, p,
        ('x' || substr(p, 1, 4))::bit(16)::int,  ('x' || substr(p, 5, 4))::bit(16)::int,
        ('x' || substr(p, 9, 4))::bit(16)::int,  ('x' || substr(p, 13, 4))::bit(16)::int,
        ('x' || substr(p, 17, 4))::bit(16)::int, ('x' || substr(p, 21, 4))::bit(16)::int,
        ('x' || substr(p, 25, 4))::bit(16)::int, ('x' || substr(p, 29, 4))::bit(16)::int,
        ('x' || substr(p, 33, 4))::bit(16)::int, ('x' || substr(p, 37, 4))::bit(16)::int,
        ('x' || substr(p, 41, 4))::bit(16)::int, ('x' || substr(p, 45, 4))::bit(16)::int,
        ('x' || substr(p, 49, 4))::bit(16)::int, ('x' || substr(p, 53, 4))::bit(16)::int,
        ('x' || substr(p, 57, 4))::bit(16)::int, ('x' || substr(p, 61, 4))::bit(16)::int
      FROM (
        SELECT g, CASE WHEN g <= ${Math.floor(N * HOT)}
                   THEN '0000' || substr(md5(g::text) || md5((g + 7)::text), 5)
                   ELSE md5(g::text) || md5((g + 7)::text) END AS p
        FROM generate_series(1, ${N}) g
      ) s`);
    await k.raw("ANALYZE phash_code");
    console.log(`seeded in ${Math.round((performance.now() - t0) / 1000)} s`);
  }

  // Fill the 32-bit key index the way a booting node does, and time it.
  const st = await k("phash_key32_state").where({ id: 1 }).first();
  if (!st || !st.done) {
    const t0 = performance.now();
    const r = await a.backfillPhashKey32({ batch: 20000, pauseMs: 0 });
    console.log(`backfilled ${r.rows.toLocaleString()} codes into phash_key32 in ${Math.round((performance.now() - t0) / 1000)} s`);
  } else {
    a._phashKey32Ready = true;
  }

  // The backfill cursor must be an index range, not a scan from the start.
  const mid = (await k.raw("SELECT tip_ctid, component_idx, frame FROM phash_code ORDER BY tip_ctid, component_idx, frame OFFSET $1 LIMIT 1".replace("$1", String(Math.floor(N / 2))))).rows[0];
  const cursorSql = k("phash_code").select("tip_ctid", "component_idx", "frame", "profile", "modality", "quality", "pdq")
    .where("tip_ctid", ">=", mid.tip_ctid).andWhere(function () {
      this.where("tip_ctid", ">", mid.tip_ctid)
        .orWhere(function () { this.where("tip_ctid", mid.tip_ctid).andWhere("component_idx", ">", mid.component_idx); })
        .orWhere(function () { this.where("tip_ctid", mid.tip_ctid).andWhere("component_idx", mid.component_idx).andWhere("frame", ">", mid.frame); });
    }).orderBy([{ column: "tip_ctid" }, { column: "component_idx" }, { column: "frame" }]).limit(5000).toSQL();
  const plan = (await k.raw("EXPLAIN (ANALYZE, BUFFERS) " + cursorSql.sql, cursorSql.bindings)).rows.map((r) => r["QUERY PLAN"]).join("\n");
  const execMs = /Execution Time: ([\d.]+)/.exec(plan);
  console.log(`backfill cursor at the midpoint: ${/Index Cond/.test(plan) ? "index range" : "NO INDEX RANGE"}, ${execMs ? execMs[1] : "?"} ms per 5,000-row batch${/Rows Removed by Filter: (\d+)/.test(plan) ? ", rows removed by filter " + /Rows Removed by Filter: (\d+)/.exec(plan)[1] : ""}`);

  // Attack: many identical black video frames (quality 0) all share the same keys.
  if (process.env.SIM_BLACK) {
    const nb = Number(process.env.SIM_BLACK);
    await k.raw(`INSERT INTO phash_code (tip_ctid, component_idx, frame, profile, modality, ts, quality, pdq,
        c0,c1,c2,c3,c4,c5,c6,c7,c8,c9,c10,c11,c12,c13,c14,c15)
      SELECT 'OH-black-' || lpad(to_hex(g / 3000), 8, '0'), 0, g % 3000, 'cf-video-1', 'video', g % 3000, 0, repeat('0', 64),
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 FROM generate_series(1, ${nb}) g ON CONFLICT DO NOTHING`);
    // Keys as a node writes them: none for codes below the quality floor.
    a.savePhashCodes([]);
    const { key32Rows } = require("../../src/perceptual/key32");
    const blackRows = (await k("phash_code").where({ modality: "video" }).select("tip_ctid", "component_idx", "frame", "profile", "modality", "quality", "pdq").limit(5)).map((r) => r);
    console.log(`black frames: ${nb.toLocaleString()} stored, key rows a node writes for them: ${key32Rows(blackRows).length} (of the first 5)`);
    const q = require("../../src/perceptual/key32").queryKeys32("00".repeat(32));
    const t0 = performance.now();
    const rows = await a.findPhashKey32Candidates("cf-video-1", "video", q, LOOKUP.MAX_ROWS.video, { minQuality: 50, timeoutMs: 1500 });
    console.log(`lookup for a black frame claiming quality 100: ${rows.length} rows, ${(performance.now() - t0).toFixed(1)} ms`);
    const t1 = performance.now();
    const old = await a.findPhashCandidates("cf-video-1", "video", require("tip-content-fingerprint/src/image/mih").queryKeys("00".repeat(32)), LOOKUP.MAX_ROWS.video, { minQuality: 50, timeoutMs: 1500 });
    console.log(`same on the 16-bit index (bounded read): ${old.length} rows, ${(performance.now() - t1).toFixed(1)} ms`);
  }

  const sample = async (hot) => (await k.raw(
    `SELECT pdq FROM phash_code WHERE modality = 'image' AND ${hot ? "c0 = 0" : "c0 <> 0"} ORDER BY random() LIMIT ${RUNS}`)).rows.map((r) => r.pdq);
  const crypto = require("crypto");
  function flipBits(hex, n) {
    const b = Buffer.from(hex, "hex");
    const picked = new Set();
    while (picked.size < n) picked.add(crypto.randomInt(256));
    for (const i of picked) b[i >> 3] ^= 1 << (i & 7);
    return b.toString("hex");
  }

  const ordinary = await sample(false);
  const hot = await sample(true);
  for (const [label, pdqs] of [["ordinary picture", ordinary], ["blank-like picture (hot chunk)", hot]]) {
    for (const bits of [1, 10, 15, 20]) {
      for (const mode of ["16-bit, no cap", "16-bit, cap", "32-bit keys"]) {
        const ms = []; const rows = []; let found = 0; let truncated = 0;
        for (const pdq of pdqs) {
          const q = flipBits(pdq, bits);
          const cap = mode === "16-bit, no cap" ? undefined : LOOKUP.MAX_ROWS.image;
          const t0 = performance.now();
          const cand = mode === "32-bit keys"
            ? await a.findPhashKey32Candidates("cf-image-1", "image", require("../../src/perceptual/key32").queryKeys32(q), cap)
            : await a.findPhashCandidates("cf-image-1", "image", queryKeys(q), cap);
          const stats = {};
          const hits = await matchImage({ findPhashCandidates: async () => cand }, { kind: "image", profile: "cf-image-1", pdq: q, quality: 90 },
            { maxRows: cap ? { image: cap } : undefined, stats });
          ms.push(performance.now() - t0);
          rows.push(cand.length);
          if (hits.length) found++;
          if (stats.truncated) truncated++;
        }
        console.log(`${label.padEnd(31)} ${String(bits).padStart(2)} bits  ${mode.padEnd(15)} rows p50=${String(pct(rows, 50)).padStart(6)} max=${String(Math.max(...rows)).padStart(6)}  ms p50=${pct(ms, 50).toFixed(1).padStart(6)} p99=${pct(ms, 99).toFixed(1).padStart(7)}  found ${found}/${pdqs.length}  truncated ${truncated}`);
      }
    }
  }
  await k.destroy();
}

main().catch((e) => { console.error(e); process.exit(1); });
