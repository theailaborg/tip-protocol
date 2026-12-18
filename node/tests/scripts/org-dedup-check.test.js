/**
 * @file tests/scripts/org-dedup-check.test.js
 * @description register-org.js and attach-org-registry.js refuse an organization
 * when any number it holds already backs an identity, not only the one it registers with.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SCRIPTS = path.resolve(__dirname, "../../../scripts");
const { findRegistered } = require(path.join(SCRIPTS, "org-dedup-check"));

const hashOf = async (id) => `h-${id}`;
function node(registered) {
  const asked = [];
  const lookup = async (url, hash) => {
    asked.push(hash);
    return registered[hash]
      ? { status: 200, body: { ok: true, data: { tip_id: registered[hash] } } }
      : { status: 404, body: { ok: false } };
  };
  return { lookup, asked };
}
const base = { incorporated: "2021-04-01", region: "IN", nodeUrl: "http://node" };

describe("findRegistered", () => {
  test("a company whose PAN already backs an identity is refused, though its CIN is new", async () => {
    const n = node({ "h-ABCCD1234E": "tip://id/IN-0123456789abcdef" });
    const hits = await findRegistered({ ...base, ids: ["U72900MH2021PTC362851", "ABCCD1234E"], hashOf, lookup: n.lookup });
    expect(hits).toEqual([{ id: "ABCCD1234E", tipId: "tip://id/IN-0123456789abcdef" }]);
  });

  test("nothing registered: no hits, every number asked once", async () => {
    const n = node({});
    const hits = await findRegistered({ ...base, ids: ["U72900MH2021PTC362851", "ABCCD1234E"], hashOf, lookup: n.lookup });
    expect(hits).toEqual([]);
    expect(n.asked).toEqual(["h-U72900MH2021PTC362851", "h-ABCCD1234E"]);
  });

  test("a hash already computed is reused, not rebuilt", async () => {
    const n = node({});
    let built = 0;
    await findRegistered({ ...base, ids: ["ABCFD1234E"], knownHashes: { ABCFD1234E: "proof-hash" },
      hashOf: async () => { built++; return "x"; }, lookup: n.lookup });
    expect(built).toBe(0);
    expect(n.asked).toEqual(["proof-hash"]);
  });

  test("a node that cannot answer stops the check instead of passing it", async () => {
    const lookup = async () => ({ status: 503, body: null });
    await expect(findRegistered({ ...base, ids: ["ABCFD1234E"], hashOf, lookup })).rejects.toThrow(/could not check ABCFD1234E/);
  });
});
