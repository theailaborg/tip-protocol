// The audit service's operations switch for one machine's copy 2 (SPEC section 14,
// "Operations switch"). deploy/switch-copy2.sh runs it inside the vault image, so the node
// machine needs no Node.js of its own.
//
//   node scripts/copy2-switch.js on|off|status <audit url> <copy 1 place id> <copy 2 place id> < token
//
// The operations token is read from stdin (never from the command line or the environment of
// a sudo call). Off puts copy 2's place on standby (no new copies go there) and switches the
// second copy off for files whose first copy is on copy 1; on undoes both. Other places in
// either list are left as they are. Prints the switch as JSON.
export function nextOps(ops, { copy1, copy2, on }) {
  const standby = new Set(ops.standby ?? []), offFor = new Set(ops.second_copy_off_for ?? []);
  if (on) { standby.delete(copy2); offFor.delete(copy1); } else { standby.add(copy2); offFor.add(copy1); }
  return { standby: [...standby], second_copy_off_for: [...offFor] };
}
export function copy2State(ops, { copy1, copy2 }) {
  const off = !ops.second_copy || (ops.standby ?? []).includes(copy2) || (ops.second_copy_off_for ?? []).includes(copy1);
  return off ? "off" : "on";
}

export async function copy2Switch({ url, token, copy1, copy2, action, fetchImpl = fetch, timeoutMs = 15000 }) {
  if (!/^https?:\/\/[^\s]+$/.test(url ?? "")) throw new Error("the audit service URL must start with http:// or https://");
  if (!token) throw new Error("no operations token");
  if (!copy1 || !copy2 || copy1 === copy2) throw new Error("copy 1 and copy 2 need two different place ids");
  const call = async (method, body) => {
    const r = await fetchImpl(url.replace(/\/+$/, "") + "/v1/coord/ops", { method, headers: { "x-tip-vault-ops": token, "content-type": "application/json" }, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(timeoutMs) });
    const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = { error: text.slice(0, 200) }; }
    if (r.status !== 200) throw new Error(`the audit service answered ${r.status}: ${j.error ?? text.slice(0, 200)}`);
    return j;
  };
  const before = await call("GET");
  if (action === "status") return { copy2: copy2State(before, { copy1, copy2 }), ops: before };
  if (action !== "on" && action !== "off") throw new Error("action must be on, off or status");
  const after = await call("POST", nextOps(before, { copy1, copy2, on: action === "on" }));
  return { copy2: copy2State(after, { copy1, copy2 }), ops: after };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const [action, url, copy1, copy2] = process.argv.slice(2);
  let token = ""; for await (const c of process.stdin) token += c;
  try {
    const out = await copy2Switch({ url, token: token.trim(), copy1, copy2, action });
    console.log(JSON.stringify(out));
  } catch (e) { console.error("copy2-switch: " + e.message); process.exit(1); }
}
