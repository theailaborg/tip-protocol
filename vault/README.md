# TIP Vault

Keep signed files locked on the owner's device, in places the owner chooses, with the same TIP record. Status: closed test, not live. Nothing here changes TIP consensus or any node code.

## What runs where

| Service | What it does | Holds | Where it runs |
|---|---|---|---|
| Gateway (`server/gateway.js`) | One storage place. Stores sealed bytes, answers audits, enforces each account's allowance, the place's storage budget, deletion and the upload brake | Sealed bytes, encrypted account records, signed statements. Never a file key | Its own container, with the deploy kit's limits on a TIP node machine |
| Audit service (`coordinator/coordinator.js`) | Copies files between places, resealed per place; signs each copy's root; audits a rotating daily sample (every copy at least once in 30 days); rebuilds lost copies inside the owner's regions; deletion beats repair | Per-place seal keys, wrapped to its own X-Wing key. Never a file key | Its own container on one control machine (a TIP node machine with the deploy kit) |
| Key log (`directory/directory.js`) | Append-only log of vault public keys and library states, with witnessed checkpoints | Public data only | The control machine |
| Witness (`directory/witness-server.js`) | Cosigns a checkpoint only when the log grew append-only | Its own signing key and the last checkpoint it saw | Outside The AI Lab (a partner or a university) |
| VP page (`tip-vp-with-mobile-web-app/public/vault.html`) | Setup, library, add, open, share, delete | Keys in the tab's memory only | The VP, later its own host `vault.theailab.org` |

## Rules that keep the network safe

1. Every vault service runs in its own container. On a TIP node machine it runs only through the deploy kit ([deploy/RUNBOOK.md](deploy/RUNBOOK.md)), with its hard caps on CPU, memory, processes and disk throughput, a lower CPU weight than the node, its own network and data folder, and nothing of the node mounted. Uncapped, storage on the same machine made the slowest 1% of round gaps about 11% longer on a local 3-node network; with the kit's caps the test network kept the same round rate (1.88 rounds a second before and after).
2. Each place has its own disk or bucket, its own admin keys and its own cloud account. No single login may be able to delete every copy.
3. Library reads use a read replica (`VAULT_IDENTITY_URL`), never a validator API.
4. The upload brake reacts only to the place's own disk, memory and event loop, never to consensus speed.

## On a TIP node machine

The vault runs on the same machines as the TIP node, each service in its own capped container, with a second copy that can be switched on and off (`deploy/switch-copy2.sh`, which also flips the audit service's operations switch). Copy 1 goes on S3 Standard, copy 2 on a cool tier (Azure Blob Cold or S3 Glacier Instant Retrieval). The kit, its limits and the steps are in [deploy/RUNBOOK.md](deploy/RUNBOOK.md).

## First deployment (closed test)

Step 1. Make keys on the control machine, into a folder only root can read.

```
node scripts/keygen.js --out /etc/tip-vault/secrets audit log
```

The witness operator runs `node scripts/keygen.js --out <their folder> witness` on their own machine and sends back only the public key it prints.

Step 2. On each place machine, set the environment from `docker-compose.place.yml` (place id, region, domain, read replica URL, the audit public key) and run `docker compose -f docker-compose.place.yml up -d`.

Step 3. On the control machine, write `places.json` (id, url, region, country, domain, org, label for each place) and run `docker compose -f docker-compose.control.yml up -d`.

Step 4. Put HTTPS in front of every service. Set `TIP_VAULT_CONFIG` on the VP to the public configuration (place URLs and labels, audit service URL and public keys, key log URL, log and witness public keys). The page stays off while it is unset.

Step 5. Run the restore drill before inviting anyone: store a file, switch off the audit service and the key log, then restore it from one place alone with only the recovery code.

## Storage backends

A place keeps its bytes on local disk (default), on Amazon S3 or on Azure Blob Storage. `server/store.js` picks one from `VAULT_STORE`; the gateway and the audit service work the same on all three. The plan for the TIP node machines runs the vault in its own container. Copy 1 goes on S3 Standard in the node's region. Copy 2, which can be switched off, goes on a cool tier, either Azure Blob Cold or Cool, or S3 Glacier Instant Retrieval or Standard-IA. Each copy is its own place with its own account.

The layout is in SPEC section 14b. While a file uploads, its segments, table and thumbnail wait on the place's own disk (the staging folder). When it completes, all sealed segments go to the bucket as ONE data object (`data/<id>`, written by multipart upload on S3 or a block list on Azure), the table, thumbnail and audit leaves go into ONE small packed object (`aux/<id>`), and the record that changes (history, shares, deletion) is `meta/<id>.json`. Downloads and audits read the data object with HTTP Range requests. Only the data object uses the cool tier; the small objects stay on the hot tier, and a data object under `*_HOT_BELOW_BYTES` (default 128 KiB) stays hot too, so nothing pays the 128 KB minimum or cool-tier write fees for small items.

| Variable | Backend | Default | Meaning |
|---|---|---|---|
| `VAULT_STORE` | all | `fs` | `fs`, `s3` or `azure` |
| `VAULT_DATA_DIR` | all | `./data` | Local folder: the whole place for `fs`; the access list, the brake state and the staging folder for the cloud backends |
| `VAULT_STAGING_DIR` | s3, azure | `$VAULT_DATA_DIR/staging` | Files still uploading. Needs room for the uploads in flight (3 per person at most) |
| `VAULT_META_CACHE_BYTES` | s3, azure | 67108864 | Memory for cached records (one gateway owns a prefix, so the cache is safe) |
| `VAULT_AUX_CACHE_BYTES` | s3, azure | 33554432 | Memory for cached tables, thumbnails and leaves |
| `VAULT_S3_BUCKET` | s3 | required | Bucket name |
| `VAULT_S3_REGION` | s3 | `AWS_REGION` | The node's region, for example `us-east-1` |
| `VAULT_S3_PREFIX` | s3 | `vault/{place}/` | Key prefix. `{place}` is `VAULT_PLACE_ID`; `{data_dir}` is the data folder's name |
| `VAULT_S3_STORAGE_CLASS` | s3 | `STANDARD` | Class of the data objects: `STANDARD`, `STANDARD_IA`, `GLACIER_IR` (also `INTELLIGENT_TIERING`, `ONEZONE_IA`) |
| `VAULT_S3_SMALL_STORAGE_CLASS` | s3 | `STANDARD` | Class of records, packed aux objects and data objects under the floor |
| `VAULT_S3_HOT_BELOW_BYTES` | s3 | 131072 | Data objects smaller than this use the small class (IA and Glacier IR bill anything under 128 KB as 128 KB) |
| `VAULT_S3_PART_BYTES` | s3 | 33554432 | Multipart part size, at least 5 MiB; grows by itself so a file never needs more than 9,000 parts. Memory use is about 2 parts per upload being completed |
| `VAULT_S3_LOCK_MODE` | s3 | unset | `GOVERNANCE` or `COMPLIANCE`: puts Object Lock retention on data and aux objects |
| `VAULT_S3_LOCK_DAYS` | s3 | 0 | Retention days, 7 or more for a backup that qualifies (lib/places.js) |
| `VAULT_S3_ENDPOINT` | s3 | unset | Only for an S3-compatible service or an emulator. Must be `https`; plain `http` is refused except on 127.0.0.1 |
| `VAULT_S3_FORCE_PATH_STYLE` | s3 | unset | `1` for emulators and some S3-compatible services |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | s3 | unset | Standard AWS SDK chain. Prefer an instance role so no key is stored; never put keys in a compose file |
| `VAULT_AZURE_CONTAINER` | azure | required | Container name |
| `VAULT_AZURE_CONNECTION_STRING` | azure | unset | A secret. Give it through the environment or a secret file, never in a compose file. Must use `DefaultEndpointsProtocol=https` (plain http only for Azurite on 127.0.0.1) |
| `VAULT_AZURE_ACCOUNT_URL` | azure | unset | `https://<account>.blob.core.windows.net`, used with a managed identity instead of a connection string (needs the optional `@azure/identity` package in the image) |
| `VAULT_AZURE_PREFIX` | azure | `vault/{place}/` | Blob name prefix, same tokens as S3 |
| `VAULT_AZURE_TIER` | azure | `Cool` | Tier of the data blobs: `Hot`, `Cool` or `Cold` |
| `VAULT_AZURE_SMALL_TIER` | azure | `Hot` | Tier of records, packed aux blobs and data blobs under the floor |
| `VAULT_AZURE_HOT_BELOW_BYTES` | azure | 131072 | Data blobs smaller than this use the small tier |
| `VAULT_AZURE_BLOCK_BYTES` | azure | 33554432 | Block size (1 to 4000 MiB); a file that fits in one block is one Put Blob |
| `VAULT_AZURE_IMMUTABLE_DAYS` | azure | 0 | Version-level WORM: an unlocked immutability policy this many days long on data and aux blobs. The account or container must have version-level immutability support enabled; lock the policy in the portal after the restore drill |

The operator sets up each bucket or container once. The gateway never does it.

1. One bucket or container per place, in its own cloud account, with versioning on. For the 7-day lock, create the S3 bucket with Object Lock enabled, or enable version-level immutability on the Azure container.
2. A lifecycle rule that aborts incomplete multipart uploads after 1 day (S3), and one that removes noncurrent versions (S3 and Azure). S3: 8 days after they become noncurrent. Azure: Data protection, "Delete versions after" 1 day, with blob soft delete at 7 days. Azure's default, "Keep all versions", keeps every deleted file for good, because soft delete does not cover the version a delete leaves behind. The two together must stay under `STORAGE_BACKUP_DAYS` (lib/erase.js), which a deletion certificate waits for. Records are rewritten on every change, so their old versions pile up without the rule.
3. Give the gateway only get, put, delete and list on its prefix. No permission to change the lock, the lifecycle or the bucket.
4. Cool tiers have minimum storage times (Azure Cool 30 days, Cold 90 days; S3 Standard-IA 30 days, Glacier Instant Retrieval 90 days). A file deleted earlier is billed to that minimum, after the 7-day purge delay.
5. A completed upload is written to the bucket inside the `complete` request, so very large files (tens of GB) need a proxy timeout long enough for that upload.
6. HTTPS only. The gateway refuses a plain `http` endpoint (an emulator on 127.0.0.1 is the one exception, for tests). On S3, also add the bucket policy below, which refuses any request that does not use TLS, and leave default encryption at SSE-S3. On Azure, set the storage account to require secure transfer and a minimum TLS version of 1.2.

```
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "DenyPlainHttp",
    "Effect": "Deny",
    "Principal": "*",
    "Action": "s3:*",
    "Resource": ["arn:aws:s3:::BUCKET", "arn:aws:s3:::BUCKET/*"],
    "Condition": { "Bool": { "aws:SecureTransport": "false" } }
  }]
}
```

For Azure, the same through the CLI is `az storage account update --name ACCOUNT --resource-group GROUP --https-only true --min-tls-version TLS1_2`.

## Encryption layers

1. Every file is encrypted with AES-256-GCM on the owner's device before it is uploaded. Its keys never leave the owner's devices, and a place only ever holds ciphertext (SPEC sections 2 to 6).
2. The cloud's own encryption at rest is a second layer under that. On S3 each write asks for SSE-S3 (`ServerSideEncryption` set to `AES256`) on every PutObject and CreateMultipartUpload, so the objects are encrypted at rest even if the bucket default changes. Azure Storage Service Encryption is always on for every blob and cannot be switched off.
3. Cloud key managers are not used for file keys. AWS KMS and Azure Key Vault never hold a vault file key, a seal key or an account key, and the connectors do not ask for SSE-KMS or customer-managed keys.
4. Traffic to the cloud uses HTTPS only, as set out in step 6 above. Whether a cloud's HTTPS endpoints offer hybrid ML-KEM key exchange is not relied on and not claimed. The post-quantum protection of a file comes from step 1, which is done before any byte leaves the device.

## Tests

```
npm test                                   # 182 tests: format, keys, audits, gateway, audit service, key log, witness, copies, sampled audits, key rotation, allowance and billing, object store, copy 2 switch
npm run test:s3                            # the same suite with every place on S3 (Adobe S3Mock in Docker; or VAULT_TEST_S3_ENDPOINT)
npm run test:azure                         # the same suite with every place on Azure Blob (Azurite, in memory, telemetry off)
bash deploy/test/local-test.sh             # the node deploy kit end to end in Docker (never on a node machine)
node scripts/make-vectors.js               # rewrites vectors/tipv1.json (only when the format changes on purpose)
node scripts/local-stack.js --identity-file ids.json   # five places, audit service, key log and a witness on this machine
```

The VP browser tests (`tests/e2e/vault-flow.spec.js`) start this stack themselves when `TIP_VAULT_SRC` points at this folder.

## Not built yet

Browser plugin integration ("Keep a private copy" after signing), the cloud buckets themselves (the S3 and Azure adapters are built and tested on emulators only), partner places, termed prepaid plans, a public link share, and the external cryptography review.
