# TIP Vault

Keep signed files locked on the owner's device, in places the owner chooses, with the same TIP record. Status: closed test, not live. Nothing here changes TIP consensus or any node code.

## What runs where

| Service | What it does | Holds | Where it runs |
|---|---|---|---|
| Gateway (`server/gateway.js`) | One storage place. Stores sealed bytes, answers audits, enforces quotas, deletion and the upload brake | Sealed bytes, encrypted account records, signed statements. Never a file key | Its own machine per place, never a validator host |
| Audit service (`coordinator/coordinator.js`) | Copies files between places, resealed per place; signs each copy's root; audits daily; rebuilds lost copies inside the owner's regions; deletion beats repair | Per-place seal keys, wrapped to its own X-Wing key. Never a file key | A control machine, separate from places and validators |
| Key log (`directory/directory.js`) | Append-only log of vault public keys and library states, with witnessed checkpoints | Public data only | The control machine |
| Witness (`directory/witness-server.js`) | Cosigns a checkpoint only when the log grew append-only | Its own signing key and the last checkpoint it saw | Outside The AI Lab (a partner or a university) |
| VP page (`tip-vp-with-mobile-web-app/public/vault.html`) | Setup, library, add, open, share, delete | Keys in the tab's memory only | The VP, later its own host `vault.theailab.org` |

## Rules that keep the network safe

1. A vault service never runs on a machine that runs a TIP validator. Measured on a local 3-node network, storage on the same machine made the slowest 1% of round gaps about 11% longer, even when capped.
2. Each place has its own disk or bucket, its own admin keys and its own cloud account. No single login may be able to delete every copy.
3. Library reads use a read replica (`VAULT_IDENTITY_URL`), never a validator API.
4. The upload brake reacts only to the place's own disk, memory and event loop, never to consensus speed.

## On a TIP node machine

The founder decided on 2026-12-14 that the vault runs on the same machines as the TIP node, each service in its own capped container, with a second copy that can be switched on and off. For those machines this replaces rule 1 above. The kit, its limits and the steps are in [deploy/RUNBOOK.md](deploy/RUNBOOK.md).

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

## Tests

```
npm test                                   # 67 tests: format, keys, audits, gateway, audit service, key log, witness
node scripts/make-vectors.js               # rewrites vectors/tipv1.json (only when the format changes on purpose)
node scripts/local-stack.js --identity-file ids.json   # five places, audit service, key log and a witness on this machine
```

The VP browser tests (`tests/e2e/vault-flow.spec.js`) start this stack themselves when `TIP_VAULT_SRC` points at this folder.

## Not built yet

Browser plugin integration ("Keep a private copy" after signing), the second cloud provider's buckets, the S3 storage adapter, partner places, termed prepaid plans, a public link share, and the external cryptography review.
