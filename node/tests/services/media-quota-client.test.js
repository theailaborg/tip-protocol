/**
 * @file tests/services/media-quota-client.test.js
 * @description Monthly media allowance client: opt-in, request shape, fail-open
 * with last-known fallback, and background record retries. Document page
 * limits (checkDocPages): request shape and fail-open with nothing remembered.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const { createMediaQuotaClient } = require(path.resolve(__dirname, "../../src/services/media-quota-client"));
const { MEDIA_QUOTA_CLIENT } = require(path.resolve(__dirname, "../../../shared/constants"));

const TIP = "tip://id/US-0123456789abcdef";
const HASH = "a".repeat(64);
const quiet = { warn() {}, error() {} };

function _fetch(responses) {
  const calls = [];
  const fn = async (url, init) => {
    calls.push({ url, init, body: JSON.parse(init.body) });
    const r = responses.shift();
    if (r instanceof Error) throw r;
    return { ok: r.status < 400, status: r.status, text: async () => JSON.stringify(r.body) };
  };
  fn.calls = calls;
  return fn;
}

describe("media-quota-client", () => {
  test("disabled without a URL or key, and then answers null without calling out", async () => {
    const f = _fetch([]);
    for (const opts of [{ url: "", key: "k" }, { url: "https://vp.example", key: "" }]) {
      const c = createMediaQuotaClient({ ...opts, fetch: f, log: quiet });
      expect(c.enabled).toBe(false);
      expect(await c.check({ tip_id: TIP, content_hash: HASH, size: 1 })).toBeNull();
      expect(await c.record({ tip_id: TIP, content_hash: HASH, size: 1 })).toBe(false);
    }
    expect(f.calls).toEqual([]);
  });

  test("check posts to /api/media-quota/check with the key and returns the answer", async () => {
    const f = _fetch([{ status: 200, body: { allowed: false, remaining_bytes: 3 } }]);
    const c = createMediaQuotaClient({ url: "https://vp.example/", key: "secret-key", fetch: f, log: quiet });
    const out = await c.check({ tip_id: TIP, content_hash: HASH, size: 10 });
    expect(out).toEqual({ allowed: false, remaining_bytes: 3 });
    expect(f.calls[0].url).toBe("https://vp.example/api/media-quota/check");
    expect(f.calls[0].init.headers["X-TIP-Quota-Key"]).toBe("secret-key");
    expect(f.calls[0].init.headers["User-Agent"]).toBe("TIP-Node/1.0");
    expect(f.calls[0].body).toEqual({ tip_id: TIP, content_hash: HASH, size: 10 });
  });

  test("check forwards tip_id_type when given, and leaves it out when not", async () => {
    const f = _fetch([{ status: 200, body: { allowed: true } }, { status: 200, body: { allowed: true } }]);
    const c = createMediaQuotaClient({ url: "https://vp.example", key: "k", fetch: f, log: quiet });
    await c.check({ tip_id: TIP, content_hash: HASH, size: 1, tip_id_type: "organization" });
    await c.check({ tip_id: TIP, content_hash: HASH, size: 1 });
    expect(f.calls[0].body.tip_id_type).toBe("organization");
    expect("tip_id_type" in f.calls[1].body).toBe(false);
  });

  test("fails open: unreachable with nothing known lets the upload through", async () => {
    const f = _fetch([new Error("ECONNREFUSED")]);
    const c = createMediaQuotaClient({ url: "https://vp.example", key: "k", fetch: f, log: quiet });
    expect(await c.check({ tip_id: TIP, content_hash: HASH, size: 10 })).toBeNull();
  });

  test("an error status or a malformed answer counts as unreachable", async () => {
    const f = _fetch([{ status: 503, body: { detail: "x" } }, { status: 200, body: { nope: 1 } }]);
    const c = createMediaQuotaClient({ url: "https://vp.example", key: "k", fetch: f, log: quiet });
    expect(await c.check({ tip_id: TIP, content_hash: HASH, size: 10 })).toBeNull();
    expect(await c.check({ tip_id: TIP, content_hash: HASH, size: 10 })).toBeNull();
  });

  test("when unreachable later, the last known remaining allowance decides", async () => {
    const f = _fetch([{ status: 200, body: { allowed: true, remaining_bytes: 100 } }, new Error("down"), new Error("down")]);
    const c = createMediaQuotaClient({ url: "https://vp.example", key: "k", fetch: f, log: quiet });
    await c.check({ tip_id: TIP, content_hash: HASH, size: 10 });
    expect(await c.check({ tip_id: TIP, content_hash: HASH, size: 100 })).toMatchObject({ allowed: true, stale: true });
    expect(await c.check({ tip_id: TIP, content_hash: HASH, size: 101 })).toMatchObject({ allowed: false, stale: true });
  });

  test("a remembered answer stops deciding once its month reset", async () => {
    let t = 1_000_000;
    const resetsAt = Math.floor((t + 60_000) / 1000);   // seconds, as the service reports it
    const f = _fetch([{ status: 200, body: { allowed: true, remaining_bytes: 0, resets_at: resetsAt } }, new Error("down"), new Error("down")]);
    const c = createMediaQuotaClient({ url: "https://vp.example", key: "k", fetch: f, log: quiet, now: () => t });
    await c.check({ tip_id: TIP, content_hash: HASH, size: 1 });
    t += 30_000;
    expect(await c.check({ tip_id: TIP, content_hash: HASH, size: 1 })).toMatchObject({ allowed: false, stale: true });
    t = resetsAt * 1000;
    expect(await c.check({ tip_id: TIP, content_hash: HASH, size: 1 })).toBeNull();   // allowed through
  });

  test("a remembered answer stops deciding once it aged past the TTL", async () => {
    let t = 1_000_000;
    const f = _fetch([{ status: 200, body: { allowed: true, remaining_bytes: 0 } }, new Error("down"), new Error("down")]);
    const c = createMediaQuotaClient({ url: "https://vp.example", key: "k", fetch: f, log: quiet, now: () => t });
    await c.check({ tip_id: TIP, content_hash: HASH, size: 1 });
    t += MEDIA_QUOTA_CLIENT.LAST_KNOWN_TTL_MS;
    expect(await c.check({ tip_id: TIP, content_hash: HASH, size: 1 })).toMatchObject({ allowed: false, stale: true });
    t += 1;
    expect(await c.check({ tip_id: TIP, content_hash: HASH, size: 1 })).toBeNull();
  });

  test("no monthly limit (remaining_bytes null) never turns an outage into a refusal", async () => {
    const f = _fetch([{ status: 200, body: { allowed: true, remaining_bytes: null, allowance_bytes: null } }, new Error("down")]);
    const c = createMediaQuotaClient({ url: "https://vp.example", key: "k", fetch: f, log: quiet });
    expect(await c.check({ tip_id: TIP, content_hash: HASH, size: 10 })).toMatchObject({ allowed: true });
    expect(await c.check({ tip_id: TIP, content_hash: HASH, size: 10 ** 9 })).toBeNull();   // allowed through
  });

  test("record retries in the background and gives up without throwing", async () => {
    const slept = [];
    const sleep = async ms => { slept.push(ms); };
    const ok = _fetch([new Error("down"), { status: 200, body: { remaining_bytes: 5 } }]);
    const c1 = createMediaQuotaClient({ url: "https://vp.example", key: "k", fetch: ok, log: quiet, sleep });
    expect(await c1.record({ tip_id: TIP, content_hash: HASH, size: 7, media_id: HASH })).toBe(true);
    expect(ok.calls[1].body).toEqual({ tip_id: TIP, content_hash: HASH, size: 7, media_id: HASH });
    expect(ok.calls[1].url).toBe("https://vp.example/api/media-quota/record");

    const never = _fetch([new Error("1"), new Error("2"), new Error("3"), new Error("4")]);
    const c2 = createMediaQuotaClient({ url: "https://vp.example", key: "k", fetch: never, log: quiet, sleep });
    expect(await c2.record({ tip_id: TIP, content_hash: HASH, size: 7 })).toBe(false);
    expect(never.calls.length).toBe(4);
    expect(slept).toEqual([2000, 2000, 10000, 60000]);
  });
});

describe("media-quota-client checkDocPages", () => {
  const ANSWER = { allowed: false, pages: 301, max_pages: 300, enforced: true, from: "2026-11-02", reason: "document_pages_exceed_plan" };

  test("disabled without a URL or key, and then answers null without calling out", async () => {
    const f = _fetch([]);
    for (const opts of [{ url: "", key: "k" }, { url: "https://vp.example", key: "" }]) {
      const c = createMediaQuotaClient({ ...opts, fetch: f, log: quiet });
      expect(await c.checkDocPages({ tip_id: TIP, pages: 301 })).toBeNull();
    }
    expect(f.calls).toEqual([]);
  });

  test("posts { tip_id, pages } to /api/doc-pages/check with the key and returns the answer", async () => {
    const f = _fetch([{ status: 200, body: ANSWER }]);
    const c = createMediaQuotaClient({ url: "https://vp.example/", key: "secret-key", fetch: f, log: quiet });
    expect(await c.checkDocPages({ tip_id: TIP, pages: 301 })).toEqual(ANSWER);
    expect(f.calls[0].url).toBe("https://vp.example/api/doc-pages/check");
    expect(f.calls[0].init.method).toBe("POST");
    expect(f.calls[0].init.headers["X-TIP-Quota-Key"]).toBe("secret-key");
    expect(f.calls[0].init.headers["User-Agent"]).toBe("TIP-Node/1.0");
    expect(f.calls[0].body).toEqual({ tip_id: TIP, pages: 301 });
  });

  test("an allowed answer comes back as is", async () => {
    const ok = { allowed: true, pages: 120, max_pages: 300, enforced: true, from: null, reason: null };
    const c = createMediaQuotaClient({ url: "https://vp.example", key: "k", fetch: _fetch([{ status: 200, body: ok }]), log: quiet });
    expect(await c.checkDocPages({ tip_id: TIP, pages: 120 })).toEqual(ok);
  });

  test("fails open: unreachable, a 404 from a VP without the endpoint, another error status, or a malformed answer is null, with a warning", async () => {
    const warned = [];
    const log = { warn: (m) => warned.push(m), error() {} };
    const f = _fetch([
      new Error("ECONNREFUSED"),
      { status: 404, body: { error: "not found" } },
      { status: 503, body: { detail: "x" } },
      { status: 200, body: { pages: 301 } },
    ]);
    const c = createMediaQuotaClient({ url: "https://vp.example", key: "k", fetch: f, log });
    for (let i = 0; i < 4; i++) expect(await c.checkDocPages({ tip_id: TIP, pages: 301 })).toBeNull();
    expect(warned).toHaveLength(4);
    expect(warned[0]).toContain("doc-pages check unavailable");
    expect(warned[1]).toContain("HTTP 404");
  });

  test("a slow service is abandoned at the timeout and lets the document through", async () => {
    const slow = (url, init) => new Promise((resolve, reject) => {
      init.signal.addEventListener("abort", () => reject(new Error("aborted")));
    });
    const c = createMediaQuotaClient({ url: "https://vp.example", key: "k", fetch: slow, log: quiet, timeoutMs: 20 });
    expect(await c.checkDocPages({ tip_id: TIP, pages: 301 })).toBeNull();
  });

  test("never remembers an answer: a refusal does not decide once the service is down", async () => {
    const f = _fetch([{ status: 200, body: ANSWER }, new Error("down"), { status: 200, body: { allowed: true, remaining_bytes: 0 } }, new Error("down")]);
    const c = createMediaQuotaClient({ url: "https://vp.example", key: "k", fetch: f, log: quiet });
    expect(await c.checkDocPages({ tip_id: TIP, pages: 301 })).toMatchObject({ allowed: false });
    expect(await c.checkDocPages({ tip_id: TIP, pages: 301 })).toBeNull();
    // ...and it leaves the byte allowance's last known answer alone.
    await c.check({ tip_id: TIP, content_hash: HASH, size: 1 });
    expect(await c.check({ tip_id: TIP, content_hash: HASH, size: 1 })).toMatchObject({ allowed: false, stale: true });
  });
});

describe("media-quota-client checkEmailSigns", () => {
  const ANSWER = { limit: 100, enforced: true, from: "2026-12-14", month: "2026-12", resets_at: 1798761600,
                   upgrade_url: "https://vp.theailab.org/plans#personal", policy_url: "" };

  test("disabled without a URL or key, and then answers null without calling out", async () => {
    const f = _fetch([]);
    for (const opts of [{ url: "", key: "k" }, { url: "https://vp.example", key: "" }]) {
      const c = createMediaQuotaClient({ ...opts, fetch: f, log: quiet });
      expect(await c.checkEmailSigns({ tip_id: TIP })).toBeNull();
    }
    expect(f.calls).toEqual([]);
  });

  test("posts { tip_id } to /api/email-signs/check with the key and returns the answer", async () => {
    const f = _fetch([{ status: 200, body: ANSWER }]);
    const c = createMediaQuotaClient({ url: "https://vp.example/", key: "secret-key", fetch: f, log: quiet });
    expect(await c.checkEmailSigns({ tip_id: TIP })).toEqual(ANSWER);
    expect(f.calls[0].url).toBe("https://vp.example/api/email-signs/check");
    expect(f.calls[0].init.method).toBe("POST");
    expect(f.calls[0].init.headers["X-TIP-Quota-Key"]).toBe("secret-key");
    expect(f.calls[0].body).toEqual({ tip_id: TIP });
  });

  test("fails open: unreachable, a 404 from a VP without the endpoint, another error status, or a malformed answer is null", async () => {
    const warned = [];
    const log = { warn: (m) => warned.push(m), error() {} };
    const f = _fetch([
      new Error("ECONNREFUSED"),
      { status: 404, body: { error: "not found" } },
      { status: 503, body: { detail: "x" } },
      { status: 200, body: { limit: "100", enforced: true } },
      { status: 200, body: { limit: 100 } },
    ]);
    const c = createMediaQuotaClient({ url: "https://vp.example", key: "k", fetch: f, log });
    for (let i = 0; i < 5; i++) expect(await c.checkEmailSigns({ tip_id: TIP })).toBeNull();
    expect(warned).toHaveLength(5);
    expect(warned[0]).toContain("email-signs check unavailable");
    expect(warned[1]).toContain("HTTP 404");
  });

  test("release posts once to /api/media-quota/release and never throws", async () => {
    const f = _fetch([{ status: 200, body: { released: true } }, { status: 404, body: {} }, new Error("down")]);
    const c = createMediaQuotaClient({ url: "https://vp.example", key: "k", fetch: f, log: quiet });
    expect(await c.release({ tip_id: TIP, content_hash: HASH })).toBe(true);
    expect(f.calls[0].url).toBe("https://vp.example/api/media-quota/release");
    expect(f.calls[0].body).toEqual({ tip_id: TIP, content_hash: HASH });
    expect(await c.release({ tip_id: TIP, content_hash: HASH, started_at_ms: 1765000000000 })).toBe(false);   // a VP without the endpoint
    expect(f.calls[1].body).toEqual({ tip_id: TIP, content_hash: HASH, started_at_ms: 1765000000000 });
    expect(await c.release({ tip_id: TIP, content_hash: HASH })).toBe(false);   // unreachable: the hold lapses
    expect(f.calls).toHaveLength(3);                                           // one try each, no retries
    const off = createMediaQuotaClient({ url: "", key: "", fetch: f, log: quiet });
    expect(await off.release({ tip_id: TIP, content_hash: HASH })).toBe(false);
    expect(f.calls).toHaveLength(3);
  });
});
