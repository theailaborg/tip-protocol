// Upload brake (spec, stability rules). It watches only this machine: free disk, event loop
// delay and memory. It never reacts to consensus speed, so nobody can freeze the vault by
// slowing the network. Hysteresis: trips after `tripMs` of trouble, releases after `releaseMs`
// of calm. Repair keeps a small floor of throughput even while the brake is on.
import { monitorEventLoopDelay } from "node:perf_hooks";
import { statfs } from "node:fs/promises";
import { readFileSync } from "node:fs";

// The container's memory limit from its cgroup (v2 memory.max, else v1 limit_in_bytes), or
// null when there is none ("max", or a v1 value near 2^63 that means unlimited).
export function cgroupMemoryLimit(read = (f) => readFileSync(f, "utf8")) {
  for (const f of ["/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"]) {
    let v; try { v = read(f).trim(); } catch { continue; }
    if (v === "max") return null;
    const n = Number(v); if (Number.isSafeInteger(n) && n > 0 && n < 2 ** 52) return n;
    return null;
  }
  return null;
}
// The memory brake trips at VAULT_BRAKE_RSS_BYTES when set, else at about 80% of the
// container's memory limit, else at 1.5 GiB (a machine with no limit).
export function defaultMaxRss({ env = process.env, read } = {}) {
  const o = Number(env.VAULT_BRAKE_RSS_BYTES); if (Number.isSafeInteger(o) && o > 0) return o;
  const lim = cgroupMemoryLimit(read);
  return lim ? Math.floor(lim * 0.8) : 1.5 * 2 ** 30;
}

export function createBrake({ dataDir, minFreeRatio = 0.10, maxLagMs = 250, maxRssBytes = defaultMaxRss(), tripMs = 10000, releaseMs = 30000, repairFloorBytesPerSec = 8 * 2 ** 20, probe } = {}) {
  const h = monitorEventLoopDelay({ resolution: 20 }); h.enable();
  let engaged = false, troubleSince = 0, calmSince = 0, last = {};
  let bucket = repairFloorBytesPerSec, lastFill = Date.now();
  async function sample() {
    if (probe) return probe();
    const fs = await statfs(dataDir);
    const free = fs.bavail / fs.blocks;
    const lag = h.percentile(99) / 1e6; h.reset();
    return { free, lag, rss: process.memoryUsage().rss };
  }
  async function tick(now = Date.now()) {
    last = await sample();
    const trouble = last.free < minFreeRatio || last.lag > maxLagMs || last.rss > maxRssBytes;
    if (trouble) { calmSince = 0; if (!troubleSince) troubleSince = now; if (!engaged && now - troubleSince >= tripMs) engaged = true; }
    else { troubleSince = 0; if (!calmSince) calmSince = now; if (engaged && now - calmSince >= releaseMs) engaged = false; }
    return state();
  }
  function state() { return { engaged, free_ratio: last.free, loop_p99_ms: last.lag, rss: last.rss, max_rss: maxRssBytes }; }
  // Repair floor: a token bucket that lets repairs through while engaged.
  function allowRepair(bytes) {
    const now = Date.now(); bucket = Math.min(repairFloorBytesPerSec, bucket + ((now - lastFill) / 1000) * repairFloorBytesPerSec); lastFill = now;
    if (!engaged) return true;
    if (bucket >= bytes) { bucket -= bytes; return true; }
    return false;
  }
  const timer = setInterval(() => tick().catch(() => {}), 2000); timer.unref?.();
  return { tick, state, allowRepair, get engaged() { return engaged; }, stop() { clearInterval(timer); h.disable(); } };
}
