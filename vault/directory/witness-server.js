// Stand-alone witness, meant to run OUTSIDE The AI Lab (a partner, a university). It cosigns
// a key-log checkpoint only if the log grew append-only since the last one it cosigned,
// fetching the consistency proof from the log itself. State survives restarts.
import http from "node:http";
import { readFileSync, writeFileSync, renameSync, existsSync } from "node:fs";
import { createWitness } from "./directory.js";
import { unb64 } from "../lib/util.js";

export async function createWitnessServer({ sk, logPub, logUrl, stateFile, port = 0, host = "127.0.0.1", fetchImpl = fetch }) {
  const w = createWitness({ sk, logPub });
  if (stateFile && existsSync(stateFile)) w.restore(JSON.parse(readFileSync(stateFile, "utf8")));
  const server = http.createServer((req, res) => {
    const send = (s, o) => { res.writeHead(s, { "content-type": "application/json" }); res.end(JSON.stringify(o)); };
    if (req.method !== "POST" || req.url !== "/v1/witness/cosign") return send(404, { error: "Not found." });
    const ch = []; let n = 0;
    req.on("data", (c) => { n += c.length; if (n > 65536) req.destroy(); else ch.push(c); });
    req.on("end", async () => {
      try {
        const { checkpoint } = JSON.parse(Buffer.concat(ch).toString());
        const getProof = async (m) => { const r = await fetchImpl(`${logUrl}/v1/dir/consistency?from=${m}&to=${checkpoint.body.size}`, { signal: AbortSignal.timeout(10000) }); if (!r.ok) throw new Error("no proof"); return (await r.json()).proof; };
        const c = await w.cosign({ checkpoint, getProof });
        if (stateFile) { writeFileSync(stateFile + ".tmp", JSON.stringify(w.last)); renameSync(stateFile + ".tmp", stateFile); }
        send(200, { cosig: c });
      } catch (e) { send(409, { error: e.message }); }
    });
  });
  await new Promise((r) => server.listen(port, host, r));
  return { server, port: server.address().port, close: () => new Promise((r) => server.close(r)) };
}

// A log uses a remote witness through this adapter.
export function remoteWitness(url, fetchImpl = fetch) {
  return { async cosign({ checkpoint }) { const r = await fetchImpl(`${url}/v1/witness/cosign`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ checkpoint }), signal: AbortSignal.timeout(15000) }); if (!r.ok) throw new Error((await r.json()).error); return (await r.json()).cosig; } };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const env = process.env; const k = JSON.parse(readFileSync(env.VAULT_WITNESS_KEY_FILE, "utf8"));
  const s = await createWitnessServer({ sk: unb64(k.sig_sk), logPub: unb64(env.VAULT_LOG_PUB), logUrl: env.VAULT_LOG_URL, stateFile: env.VAULT_WITNESS_STATE ?? "./witness-state.json", port: Number(env.VAULT_PORT ?? 7690), host: env.VAULT_HOST ?? "0.0.0.0" });
  console.log(`[vault witness] listening on ${s.port}`);
}
