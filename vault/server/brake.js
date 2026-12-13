// Upload brake (spec, stability rules). It watches only this machine: free disk, event loop
// delay and memory. It never reacts to consensus speed, so nobody can freeze the vault by
// slowing the network. Hysteresis: trips after `tripMs` of trouble, releases after `releaseMs`
// of calm. Repair keeps a small floor of throughput even while the brake is on.
import { monitorEventLoopDelay } from "node:perf_hooks";
import { statfs } from "node:fs/promises";

export function createBrake({ dataDir, minFreeRatio = 0.10, maxLagMs = 250, maxRssBytes = 1.5 * 2 ** 30, tripMs = 10000, releaseMs = 30000, repairFloorBytesPerSec = 8 * 2 ** 20, probe } = {}) {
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
  function state() { return { engaged, free_ratio: last.free, loop_p99_ms: last.lag, rss: last.rss }; }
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
