// A vault place on Amazon S3 (or any S3-compatible service), with the official AWS SDK v3.
// Layout, packing and why: see store-object.js and SPEC section 14a.
//
// Credentials come from the standard AWS chain (instance role, IRSA, or AWS_ACCESS_KEY_ID and
// AWS_SECRET_ACCESS_KEY in the environment). They are never part of this configuration.
//
// Encryption layers (README "Encryption layers"): every byte here is already AES-256-GCM
// ciphertext made on the owner's device. Each write also asks S3 for server-side encryption
// with S3-managed keys (SSE-S3, AES256) as a second layer. AWS KMS is not used, and no vault
// file key ever reaches AWS. Only HTTPS endpoints are accepted (plain HTTP only for an
// emulator on this machine).
import { S3Client, GetObjectCommand, PutObjectCommand, DeleteObjectCommand, ListObjectsV2Command, HeadBucketCommand } from "@aws-sdk/client-s3";
import { Upload } from "@aws-sdk/lib-storage";
import { createObjectStore } from "./store-object.js";

export const S3_CLASSES = ["STANDARD", "STANDARD_IA", "GLACIER_IR", "INTELLIGENT_TIERING", "ONEZONE_IA"];
const MiB = 1024 * 1024;

// HTTPS only. A loopback http endpoint is allowed for local emulators and nothing else.
export function checkEndpoint(endpoint) {
  if (!endpoint) return;
  let u; try { u = new URL(endpoint); } catch { throw new Error("VAULT_S3_ENDPOINT is not a URL"); }
  const loopback = ["127.0.0.1", "localhost", "[::1]"].includes(u.hostname);
  if (u.protocol !== "https:" && !(u.protocol === "http:" && loopback)) throw new Error("VAULT_S3_ENDPOINT must use https (plain http only for an emulator on 127.0.0.1)");
}
const SSE = { ServerSideEncryption: "AES256" };
const notFound = (e) => e?.name === "NoSuchKey" || e?.name === "NotFound" || e?.$metadata?.httpStatusCode === 404;

export function s3Backend(cfg) {
  const { bucket, prefix = "", storageClass = "STANDARD", smallStorageClass = "STANDARD", partBytes = 32 * MiB, lockMode = null, lockDays = 0 } = cfg;
  if (!bucket) throw new Error("VAULT_S3_BUCKET is required");
  for (const c of [storageClass, smallStorageClass]) if (!S3_CLASSES.includes(c)) throw new Error(`unknown S3 storage class ${c}`);
  if (lockMode && !["GOVERNANCE", "COMPLIANCE"].includes(lockMode)) throw new Error("VAULT_S3_LOCK_MODE must be GOVERNANCE or COMPLIANCE");
  if (partBytes < 5 * MiB) throw new Error("VAULT_S3_PART_BYTES must be at least 5 MiB");
  checkEndpoint(cfg.endpoint);
  const client = cfg.client ?? new S3Client({
    region: cfg.region, endpoint: cfg.endpoint || undefined, forcePathStyle: !!cfg.forcePathStyle,
    ...(cfg.requestHandler ? { requestHandler: cfg.requestHandler } : {}), ...(cfg.credentials ? { credentials: cfg.credentials } : {}),
  });
  const key = (k) => prefix + k;
  // The 7-day deletion lock (lib/places.js BACKUP_LOCK_MIN_DAYS) on data and aux objects. The
  // bucket must have Object Lock (and so versioning) enabled; see README.
  const lock = () => (lockMode && lockDays > 0 ? { ObjectLockMode: lockMode, ObjectLockRetainUntilDate: new Date(Date.now() + lockDays * 86400e3) } : {});
  const bytesOf = async (body) => new Uint8Array(await body.transformToByteArray());

  return {
    name: "s3", client,
    async init() { await client.send(new HeadBucketCommand({ Bucket: bucket })); },
    async get(k) {
      try { return await bytesOf((await client.send(new GetObjectCommand({ Bucket: bucket, Key: key(k) }))).Body); } catch (e) { if (notFound(e)) return null; throw e; }
    },
    async getRange(k, start, end) {
      let b; try { b = await bytesOf((await client.send(new GetObjectCommand({ Bucket: bucket, Key: key(k), Range: `bytes=${start}-${end - 1}` }))).Body); } catch (e) { if (notFound(e)) return null; throw e; }
      if (b.length !== end - start) throw new Error(`short ranged read from ${k}`);
      return b;
    },
    async putSmall(k, bytes, type) {
      await client.send(new PutObjectCommand({ Bucket: bucket, Key: key(k), Body: bytes, ContentLength: bytes.length, ContentType: type, StorageClass: smallStorageClass, ...SSE, ...(k.startsWith("aux/") ? lock() : {}) }));
    },
    // One object per stored file. lib-storage sends a single PUT when the body fits in one part
    // and a multipart upload otherwise; parts grow so a file never needs more than 9,000.
    async putData(k, open, size, { hot }) {
      const partSize = Math.max(partBytes, Math.ceil(size / 9000));
      const up = new Upload({
        client, partSize, queueSize: 2, leavePartsOnError: false,
        params: { Bucket: bucket, Key: key(k), Body: open(), ContentLength: size, ContentType: "application/octet-stream", StorageClass: hot ? smallStorageClass : storageClass, ...SSE, ...lock() },
      });
      await up.done();
    },
    async del(k) { try { await client.send(new DeleteObjectCommand({ Bucket: bucket, Key: key(k) })); } catch (e) { if (!notFound(e)) throw e; } },
    async *list(p) {
      let token;
      do {
        const r = await client.send(new ListObjectsV2Command({ Bucket: bucket, Prefix: key(p), ContinuationToken: token }));
        for (const o of r.Contents ?? []) yield o.Key.slice(prefix.length);
        token = r.IsTruncated ? r.NextContinuationToken : undefined;
      } while (token);
    },
  };
}

export function createS3Store(cfg) {
  return createObjectStore(s3Backend(cfg), cfg);
}
