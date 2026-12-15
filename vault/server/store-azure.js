// A vault place on Azure Blob Storage (block blobs), with the official @azure/storage-blob SDK.
// Layout, packing and why: see store-object.js and SPEC section 14a.
//
// Sign-in: a connection string (VAULT_AZURE_CONNECTION_STRING, a secret, from the environment
// or a secret file), or an account URL with a managed identity when the optional
// @azure/identity package is installed.
//
// Encryption layers (README "Encryption layers"): every byte here is already AES-256-GCM
// ciphertext made on the owner's device. Azure Storage Service Encryption (AES-256, always on,
// cannot be switched off) is the second layer. Azure Key Vault is not used, and no vault file
// key ever reaches Azure. Only HTTPS endpoints are accepted (plain HTTP only for Azurite on
// this machine); the storage account must also require secure transfer and TLS 1.2 or later.
import { BlobServiceClient } from "@azure/storage-blob";
import { createObjectStore } from "./store-object.js";

export const AZURE_TIERS = ["Hot", "Cool", "Cold"];
const MiB = 1024 * 1024;
const notFound = (e) => e?.statusCode === 404;

// HTTPS only. A loopback http endpoint is allowed for Azurite and nothing else.
export function checkBlobUrl(url) {
  let u; try { u = new URL(url); } catch { throw new Error("the Azure blob endpoint is not a URL"); }
  const loopback = ["127.0.0.1", "localhost", "[::1]"].includes(u.hostname);
  if (u.protocol !== "https:" && !(u.protocol === "http:" && loopback)) throw new Error("the Azure blob endpoint must use https (plain http only for Azurite on 127.0.0.1)");
}

async function serviceClient(cfg) {
  if (cfg.connectionString) return BlobServiceClient.fromConnectionString(cfg.connectionString);
  if (!cfg.accountUrl) throw new Error("set VAULT_AZURE_CONNECTION_STRING or VAULT_AZURE_ACCOUNT_URL");
  let cred;
  try { const { DefaultAzureCredential } = await import("@azure/identity"); cred = new DefaultAzureCredential(); }
  catch { throw new Error("VAULT_AZURE_ACCOUNT_URL needs the @azure/identity package for a managed identity; or use VAULT_AZURE_CONNECTION_STRING"); }
  return new BlobServiceClient(cfg.accountUrl, cred);
}

export async function azureBackend(cfg) {
  const { container, prefix = "", tier = "Cool", smallTier = "Hot", blockBytes = 32 * MiB, immutableDays = 0 } = cfg;
  if (!container) throw new Error("VAULT_AZURE_CONTAINER is required");
  for (const t of [tier, smallTier]) if (!AZURE_TIERS.includes(t)) throw new Error(`unknown Azure access tier ${t}`);
  if (blockBytes < 1 * MiB || blockBytes > 4000 * MiB) throw new Error("VAULT_AZURE_BLOCK_BYTES must be 1 MiB to 4000 MiB");
  const svc = cfg.serviceClient ?? (await serviceClient(cfg));
  checkBlobUrl(svc.url);
  const cc = svc.getContainerClient(container);
  const blob = (k) => cc.getBlockBlobClient(prefix + k);
  // Version-level WORM: the container (or account) must have version-level immutability
  // support enabled. "Unlocked" lets an operator shorten the date; lock it in the portal once
  // the restore drill has passed.
  const worm = () => (immutableDays > 0 ? { immutabilityPolicy: { expiriesOn: new Date(Date.now() + immutableDays * 86400e3), policyMode: "Unlocked" } } : {});
  const read = async (k, offset, count) => {
    try { return new Uint8Array(await blob(k).downloadToBuffer(offset, count)); } catch (e) { if (notFound(e)) return null; throw e; }
  };

  return {
    name: "azure", containerClient: cc,
    async init() { if (!(await cc.exists())) throw new Error(`Azure container ${container} does not exist`); },
    get: (k) => read(k),
    async getRange(k, start, end) {
      const b = await read(k, start, end - start);
      if (b && b.length !== end - start) throw new Error(`short ranged read from ${k}`);
      return b;
    },
    async putSmall(k, bytes, type) {
      await blob(k).upload(bytes, bytes.length, { tier: smallTier, blobHTTPHeaders: { blobContentType: type }, ...(k.startsWith("aux/") ? worm() : {}) });
    },
    // One blob per stored file: a single Put Blob when it fits in one block, otherwise one Put
    // Block per block and one Put Block List. Blocks grow so a file never needs over 40,000.
    async putData(k, open, size, { hot }) {
      const bb = blob(k); const opts = { tier: hot ? smallTier : tier, blobHTTPHeaders: { blobContentType: "application/octet-stream" }, ...worm() };
      const bs = Math.max(blockBytes, Math.ceil(size / 40000));
      if (size <= bs) {
        const ch = []; for await (const c of open()) ch.push(c);
        const buf = Buffer.concat(ch); if (buf.length !== size) throw new Error("size mismatch");
        await bb.upload(buf, size, opts); return;
      }
      const ids = []; let pending = [], n = 0, total = 0; const inflight = new Set();
      const stage = async (buf) => {
        const id = Buffer.from(String(n++).padStart(8, "0")).toString("base64"); ids.push(id);
        const p = bb.stageBlock(id, buf, buf.length).finally(() => inflight.delete(p)); inflight.add(p);
        if (inflight.size >= 2) await Promise.race(inflight);
      };
      let have = 0;
      for await (const c of open()) {
        pending.push(c); have += c.length; total += c.length;
        while (have >= bs) { const all = Buffer.concat(pending); await stage(all.subarray(0, bs)); pending = [all.subarray(bs)]; have = pending[0].length; }
      }
      if (have) await stage(Buffer.concat(pending));
      await Promise.all(inflight);
      if (total !== size) throw new Error("size mismatch");
      await bb.commitBlockList(ids, opts);
    },
    async del(k) { try { await blob(k).deleteIfExists(); } catch (e) { if (!notFound(e)) throw e; } },
    async *list(p) { for await (const b of cc.listBlobsFlat({ prefix: prefix + p })) yield b.name.slice(prefix.length); },
  };
}

export async function createAzureStore(cfg) {
  return createObjectStore(await azureBackend(cfg), cfg);
}
