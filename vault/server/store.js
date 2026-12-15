// Picks where a place keeps its bytes, from the environment (README "Storage backends").
//   VAULT_STORE=fs     (default) the local disk under VAULT_DATA_DIR, store-fs.js
//   VAULT_STORE=s3     Amazon S3 or an S3-compatible service, store-s3.js
//   VAULT_STORE=azure  Azure Blob Storage, store-azure.js
// The cloud SDKs load only when their backend is chosen.
import { join, basename, resolve } from "node:path";
import { createFsStore } from "./store-fs.js";

const num = (v, d) => (v == null || v === "" ? d : Number(v));
const bool = (v) => /^(1|true|yes)$/i.test(v ?? "");
// "{place}" becomes the place id, "{data_dir}" the data folder's name (several places on one
// machine, or one test run, sharing a bucket).
const fillPrefix = (p, { placeId, dataDir }) => {
  const out = (p ?? "").replaceAll("{place}", placeId ?? "local").replaceAll("{data_dir}", basename(resolve(dataDir ?? ".")));
  if (out && !out.endsWith("/")) return out + "/";
  return out;
};

export async function createStore({ env = process.env, dataDir = env.VAULT_DATA_DIR ?? "./data", placeId = env.VAULT_PLACE_ID, quiet = false } = {}) {
  const kind = (env.VAULT_STORE || "fs").toLowerCase();
  if (kind === "fs") return createFsStore(dataDir);
  const common = {
    stagingDir: env.VAULT_STAGING_DIR || join(dataDir, "staging"),
    metaCacheBytes: num(env.VAULT_META_CACHE_BYTES, 64 << 20),
    auxCacheBytes: num(env.VAULT_AUX_CACHE_BYTES, 32 << 20),
    log: quiet ? () => {} : (...a) => console.error("[vault store]", ...a),
  };
  if (kind === "s3") {
    const { createS3Store } = await import("./store-s3.js");
    return createS3Store({
      ...common,
      bucket: env.VAULT_S3_BUCKET || undefined, region: env.VAULT_S3_REGION || env.AWS_REGION, prefix: fillPrefix(env.VAULT_S3_PREFIX || "vault/{place}/", { placeId, dataDir }),
      endpoint: env.VAULT_S3_ENDPOINT, forcePathStyle: bool(env.VAULT_S3_FORCE_PATH_STYLE),
      storageClass: env.VAULT_S3_STORAGE_CLASS || "STANDARD", smallStorageClass: env.VAULT_S3_SMALL_STORAGE_CLASS || "STANDARD",
      hotBelowBytes: num(env.VAULT_S3_HOT_BELOW_BYTES, 128 * 1024), partBytes: num(env.VAULT_S3_PART_BYTES, 32 << 20),
      lockMode: env.VAULT_S3_LOCK_MODE || null, lockDays: num(env.VAULT_S3_LOCK_DAYS, 0),
    });
  }
  if (kind === "azure") {
    const { createAzureStore } = await import("./store-azure.js");
    return createAzureStore({
      ...common,
      connectionString: env.VAULT_AZURE_CONNECTION_STRING || undefined, accountUrl: env.VAULT_AZURE_ACCOUNT_URL || undefined,
      container: env.VAULT_AZURE_CONTAINER || undefined, prefix: fillPrefix(env.VAULT_AZURE_PREFIX || "vault/{place}/", { placeId, dataDir }),
      tier: env.VAULT_AZURE_TIER || "Cool", smallTier: env.VAULT_AZURE_SMALL_TIER || "Hot",
      hotBelowBytes: num(env.VAULT_AZURE_HOT_BELOW_BYTES, 128 * 1024), blockBytes: num(env.VAULT_AZURE_BLOCK_BYTES, 32 << 20),
      immutableDays: num(env.VAULT_AZURE_IMMUTABLE_DAYS, 0),
    });
  }
  throw new Error(`VAULT_STORE must be fs, s3 or azure (got ${kind})`);
}
