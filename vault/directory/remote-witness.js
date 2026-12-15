// A key log uses a remote witness through this adapter. Kept in its own module so the key log's
// start-up never imports the witness server, which imports the key log back (a cycle that left
// the key log waiting forever when run as a service).
export function remoteWitness(url, fetchImpl = fetch) {
  return { async cosign({ checkpoint, rotations = [] }) { const r = await fetchImpl(`${url}/v1/witness/cosign`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ checkpoint, rotations }), signal: AbortSignal.timeout(15000) }); if (!r.ok) throw new Error((await r.json()).error); return (await r.json()).cosig; } };
}
