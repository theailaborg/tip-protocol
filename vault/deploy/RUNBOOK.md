# Runbook for TIP Vault on a TIP node machine

This folder runs TIP Vault in its own containers on the same machine as a TIP node. Each machine runs one vault place (copy 1). A second place (copy 2) can be switched on and off. One machine also runs the control services, which are the audit service and the key log.

The node always comes first. Every rule below exists so the vault can be turned off, throttled or removed without touching the node, and so the vault can never read the node's keys or fill the node's disk.

## What is in this folder

| File | What it does |
|---|---|
| `docker-compose.node-place.yml` | The place (copy 1) and copy 2 (profile `copy2`), with hard limits and hardening |
| `docker-compose.node-control.yml` | The audit service, the key log, a witness for test networks (profile `witness`), and the sender of encrypted backups (profile `backup`) |
| `docker-compose.node-tunnel.yml` | Example cloudflared sidecar, so Cloudflare reaches the services with no open port |
| `cloudflared/` | Placeholder token file and a locally managed tunnel example. No real ids or secrets |
| `env.example` | Every setting, with placeholders. `install.sh` copies it to `.env` (mode 600, never committed) |
| `install.sh` | Checks, makes folders, writes `.env`, builds the image, starts, checks again. Safe to rerun |
| `preflight.sh` | Read-only checks before and after install. Exit 1 on any failure |
| `switch-copy2.sh` | `on`, `off` or `status` for copy 2, on this machine and in the audit service's operations switch. Off keeps the data |
| `pause.sh` | The lever for a slow node. Stops, throttles or resumes the vault only |
| `uninstall.sh` | Removes the vault containers only. `--purge` deletes vault data after a typed phrase |
| `disk-alert.sh` | Disk warnings at 70% and critical at 85%, for the vault disk and the node's disks, and a warning when a backup of the audit service or the key log is late |
| `monitoring/vault-disk-alerts.rules.yml` | Prometheus rules for the same lines, plus the node's own disk metric |
| `test/local-test.sh` | The full test on a developer machine with Docker. Never on a node machine |

## The limits and why

| Service | CPU cap | Memory (no swap) | Processes | Disk caps |
|---|---|---|---|---|
| Place, copy 1 and copy 2 | 0.5 | 512 MB | 256 | read 60 MB/s and 1000 ops/s, write 40 MB/s and 600 ops/s |
| Audit service | 0.5 | 512 MB | 256 | same |
| Key log, witness | 0.25 | 256 MB | 256 | same |
| cloudflared | 0.25 | 128 MB | 64 | none |

1. The CPU and memory caps are the ones that ran on the test network on 2026-12-13. Round timing measured before and after was 1.88 rounds a second both times.
2. Every vault container has a CPU weight of 256 against the node's default 1024, so when both want the CPU the node gets four times the share.
3. Swap equals the memory cap, so the vault can never push the machine into swap.
4. Every vault process has an out-of-memory score of 500. If the whole machine runs short, the kernel stops a vault process before the node. Compose 2.10 silently drops `oom_score_adj`, so each vault command also raises its own score as it starts, which needs no privilege.
5. The CPU cap is written as `deploy.resources.limits.cpus`, because Compose 2.10 silently drops a plain `cpus:` key. This was measured on 2026-12-14. The local test reads every cap back from Docker so a silent drop cannot pass unnoticed.
6. The disk caps sit on the disk under the vault data folder. They stay well under a common cloud disk baseline (about 125 MB/s and 3000 ops/s), so the node keeps most of the disk even when both share it. They need cgroup v2 to cover ordinary buffered writes; preflight says which version the machine has.
7. Node.js is told to keep its heap at about 60% of the memory cap, so it cleans up before it reaches the cap.
8. The vault also has its own upload brake (`server/brake.js`). It pauses uploads when its disk falls under 10% free, its event loop lags, or its memory passes about 80% of the container's memory cap, which it reads from its own cgroup (about 410 MB at the 512 MB cap). There is no brake setting in `.env`; change `VAULT_PLACE_MEM` and the brake follows. That brake is for the vault's own health. The 30% rule for the node's disk is enforced by `install.sh` and watched by `disk-alert.sh`.
9. Each place has a storage budget (`VAULT_PLACE_BUDGET_BYTES`, and `VAULT_COPY2_PLACE_BUDGET_BYTES` for copy 2). Past it the place refuses new files and new copies, and the audit service puts them elsewhere; changes and deletions always work. For a place on the local disk `install.sh` sets it once to `VAULT_DISK_BUDGET`; when you change the disk budget later, change this one too. For a place on S3 or Azure it must be set, and it counts what the place keeps in the bucket. The place's health check shows `storage.used_bytes` and `storage.budget_bytes`.
10. A place can start small and grow with use. Set `VAULT_PLACE_BUDGET_START_BYTES` (for example 50000000000, which is 50 GB). When the files would fill 80% of the current budget it doubles, up to `VAULT_PLACE_BUDGET_BYTES`, before any upload is refused. Each step is one line in the log ("storage budget grew") and the health check shows it as `storage.budget_now_bytes`. On S3 and Azure nothing is bought ahead in either case, because a bucket is billed by what is in it.

Change any cap in `.env`, then run `./install.sh` again.

## Where the copies keep their bytes

Copy 1 keeps its bytes on S3 Standard in the node's region (`VAULT_STORE=s3`, `VAULT_S3_STORAGE_CLASS=STANDARD`). Copy 2 keeps them on a cool tier in another cloud account, Azure Blob Cold (`VAULT_COPY2_STORE=azure`, `VAULT_COPY2_AZURE_TIER=Cold`) or S3 Glacier Instant Retrieval (`VAULT_COPY2_STORE=s3`, `VAULT_COPY2_S3_STORAGE_CLASS=GLACIER_IR`). `env.example` holds both, with placeholders. Either copy can stay on the vault disk with `fs`. On a cloud backend the vault disk holds only files still uploading, and each stored file is three objects in the bucket (SPEC section 14b). Prefer an instance role or a managed identity; keys and connection strings go only in `.env`, which is mode 600 and never committed.

## Hardening in every vault container

1. Read-only root filesystem, with a small `/tmp` in memory that cannot run programs.
2. All Linux capabilities dropped, no new privileges, a dedicated user id (10100), an init process for clean shutdown.
3. Its own network, `tip-vault-net`. The node is never on it, and the vault containers are on no other network.
4. Ports bound to 127.0.0.1 only. Public traffic arrives through the Cloudflare tunnel.
5. Its own data folder, owned by user 10100 with mode 700. The node's folder, data, logs and key files are never mounted. Each control service gets only its own key file, read only.
6. Log rotation at 10 MB times 3 files per container, and `restart: unless-stopped`, so a stopped vault stays stopped after a reboot.
7. Identity lookups go to a read replica. Preflight fails if `VAULT_IDENTITY_URL` points at this machine's node.

## Install on a node machine

Reach the machine the way The AI Lab's server access rules say. Do every step as the normal admin user, not as root.

Step 1. Pick the vault disk. A separate disk or cloud volume is best, sized to the vault budget. If the vault must share the node's disk, `install.sh` still refuses any budget that would leave the node's disk under 30% free.

Step 2. Get the code. Clone or update the `tip-protocol` repository in a folder of its own, never inside the node's checkout, and check out the release you mean to run.

```
cd <vault checkout>/vault/deploy
```

Step 3. First run. It writes `.env` and stops to ask for the values it cannot work out.

```
./install.sh --data-root /mnt/vault-data/tip-vault --node-dir <node checkout> --budget 200g
```

Step 4. Fill `.env`. Set the place id, region, domain, the read replica URL, the audit service's public key, and where copy 1 keeps its bytes (bucket and region, or `VAULT_STORE=fs`) with its budget. Leave nothing in angle brackets for the roles you run.

Step 5. Run it again. It runs preflight, checks the disk rule, makes the folders, finds the disk for the caps, builds the image, starts the place and waits for it to be healthy, then runs preflight once more.

```
./install.sh --install-cron
```

Step 6. On the one machine that runs the control services, put `places.json` in `VAULT_CONFIG_DIR` (one entry per place with id, url, region, country, domain, org, label and account), then run:

```
./install.sh --roles place,control --make-keys
```

`--make-keys` makes the audit and key log keys inside the image with no network, prints only the public keys and never overwrites a key. Copy the audit public key into `VAULT_AUDIT_PUB` on every other place machine.

On this machine `install.sh` also makes the operations token for the copy 2 switch (`VAULT_OPS_TOKEN` in `.env`, and its SHA-256 in `VAULT_OPS_TOKEN_SHA256` for the audit service). To let another machine's `switch-copy2.sh` flip the switch, copy `VAULT_OPS_TOKEN` into that machine's `.env` and set `VAULT_OPS_URL` to the audit service's HTTPS address.

Step 7. For HTTPS, copy `cloudflared/tunnel.env.example` to `cloudflared/tunnel.env`, paste the tunnel token, and run `./install.sh --roles place,tunnel` (add `control` where it runs). Point each public hostname at its service name, as in `cloudflared/config.example.yml`.

Step 8. Copy 2, when wanted. Set the `VAULT_COPY2_*` values (its own place id, the cool tier, its budget), list its place id in `places.json`, then run `./switch-copy2.sh on`. It starts the container, waits for health, then tells the audit service: copy 2's place leaves standby and copy 1's files want their second copy again, which the audit service makes at its repair rate. `./switch-copy2.sh off` asks the audit service first (copy 2's place goes on standby and copy 1's files stop wanting a second copy), and stops the container only when the audit service took it. Without `VAULT_OPS_URL` and `VAULT_OPS_TOKEN` only the container is switched, and the script says what to ask the audit operator.

Step 9. Run `./preflight.sh` and keep the output with the change record.

## A place on an organization's own node

An organization with a managed node can have its vault storage on that node. Install the place as above, with these differences.

1. Set `VAULT_NODE_ORG` to the organization's TIP-ID. The place then keeps files only for the organization, its team and the guests it lets in. The organization chooses its guests in its vault, VP signs who stores there, and the audit service passes that on, so there is no list to keep on this machine.
2. Give it a bucket of its own, `VAULT_PLACE_BUDGET_BYTES` a little above what the contract includes (files are padded, so 5% more), and `VAULT_PLACE_BUDGET_START_BYTES=50000000000`.
3. In the audit service's `places.json`, add the place with `"node_org"` set to the same TIP-ID. Other accounts are never sent there.
4. In VP's vault settings (`TIP_VAULT_CONFIG`), add the place with the same `node_org` and `"restricted": true`. The vault page shows it only to people who store there.
5. Upgrade the audit service and VP before the first such place goes in. An older audit service does not pass the organization on, and the place then refuses everyone.

## Upgrade

1. Check the node first. It must be healthy with its peers, and no node upgrade may be running on this machine.
2. In the vault checkout, fetch and check out the new release.
3. Set `VAULT_IMAGE` in `.env` to the new version, for example `tip-vault:0.2.0`.
4. Run `./install.sh`. It tags the image it replaces as `tip-vault:rollback`, builds, recreates only the vault services, waits for health and runs preflight.
5. Upgrade one machine at a time, the same way the node is upgraded, and watch the node's round timing for 10 minutes after each one.
6. Shared folder editors (SPEC section 19): upgrade BOTH places to 0.9.0 or later (health lists `payer-ticket`) before switching `VAULT_FOLDER_EDITORS` on. A file an editor adds is billed to the folder's owner and is placed, and copied a second time, only at places that list `payer-ticket`: with one upgraded place such files keep a single copy (their status does not say "protected") until the other is upgraded; with none, editors cannot add files at all. The owners' own files are not affected.

## Rollback

1. If the audit service ran a release with the SQLite store (SPEC section 17) and the older release keeps JSON files, write the JSON files first: `docker stop tip-vault-audit`, then `docker compose -f docker-compose.node-control.yml run --rm --no-deps vault-audit node coordinator/export-legacy.js /data`. It prints how many file records it wrote.
2. Set `VAULT_IMAGE=tip-vault:rollback` in `.env`, or the exact older tag.
3. Run `./install.sh --skip-build`.
4. A place rolled back below 0.8.0 keeps any uploads from request links (SPEC section 22) in quarantine but can no longer serve, sweep or delete them, and the audit service stops sending uploads there. Upgrade it again within 14 days so they are served or swept; meanwhile they count toward nothing the owner pays for.
5. The audit service rolled back below the shared folder editors release (SPEC section 19): first set `VAULT_FOLDER_EDITORS=off` and restart it, wait at least 26 hours (every payer upload ticket and its upload window has ended), then check that no payer upload is still waiting to go into its folder. Either read `payer_pending` in `curl -s http://127.0.0.1:7670/v1/coord/health` (it must be 0), or run `docker exec tip-vault-audit node -e "const { DatabaseSync } = require('node:sqlite'); const d = new DatabaseSync('/data/audit.db', { readOnly: true }); console.log(d.prepare('SELECT count(*) AS n FROM objects WHERE pending_payer IS NOT NULL AND tombstoned = 0').get().n)"`, which must print 0. Roll back only then; an older release would bill nobody for a file still waiting.
6. A place rolled back below 0.9.0 still holds files an editor added to someone's shared folder (SPEC section 19) and deletes none of them; the audit service's ledger is unchanged, so nothing is billed twice. That place counts them toward the editor again (its own allowance check only), refuses their later history changes (the `payer` change, the owner's Trash), which the audit service keeps and retries (the copy shows as behind), cannot delete them for the folder owner's deletion order, and is sent no new such files or copies. Upgrade it again before a deletion order for a folder owner is carried out.
7. If the upgrade changed the stored data format, the release notes say so and say how to roll back. Never roll back over such a change without them.

## If the node slows down

The vault comes off first, and the node is never restarted to make room for the vault.

1. Throttle, live, with no stop. `./pause.sh --throttle` cuts every vault container to a quarter of its CPU cap.
2. If the node is still slow after 5 minutes, stop the vault. `./pause.sh` stops every vault container and leaves the node alone. They stay stopped after a reboot.
3. Check that the node recovers (`/health` and round timing). If it does not, the vault was not the cause; follow the node's own runbook.
4. Resume with `./pause.sh --resume`, which brings back the caps from `.env`. Consider lower caps in `.env` first.
5. A stopped place misses audits. After 3 misses the audit service marks its copies lost and rebuilds them on other places. Resume within a day, or tell the audit operator before a longer stop.

## Reading the alerts

`disk-alert.sh` runs every 5 minutes when installed with `--install-cron`. It checks the vault disk, the copy 2 disk while it is on, the node's data disk and Docker's disk. Lines go to syslog with the tag `tip-vault-disk`. When `VAULT_TEXTFILE_DIR` names a node_exporter textfile folder, Prometheus gets `tip_vault_disk_used_percent` and `tip_vault_disk_alert_level`, and `monitoring/vault-disk-alerts.rules.yml` turns them into alerts. The rules also watch `tip_disk_free_bytes` and `tip_disk_total_bytes`, which every TIP node already publishes.

| Alert | Meaning | Do this |
|---|---|---|
| WARNING vault disk, 70% | The vault is filling its disk | Plan more space within a week, or lower the place's `VAULT_PLACE_BUDGET_BYTES` |
| CRITICAL vault disk, 85% | Close to the vault's own brake at 90% | Add space now. Uploads pause by themselves at 90% |
| WARNING node disk, 70% | The node's disk is filling, whoever filled it | Find what grew (`du`). If the vault shares this disk, stop new uploads to this place |
| CRITICAL node disk, 85% | The node is at risk | Run `./pause.sh` now, then free space. The node's needs come before the vault's |
| WARNING audit backup is late | No backup of the audit service reached storage for about 38 hours | Read `docker logs tip-vault-backup` and `docker logs tip-vault-audit`. The storage pass may have ended |
| WARNING keylog backup is late | No full backup of the key log for about 38 hours, or the last new entry was refused | Act now, new vaults cannot finish setup. Read `docker logs tip-vault-keylog` and `docker logs tip-vault-backup` |
| Report stale | `disk-alert.sh` has not reported for 30 minutes | Check the cron entry in `/etc/cron.d/tip-vault-disk` |

## Restore drill

A file lives in one place only when its owner chose one place, or when the second copy is switched off and that place keeps a backup that meets every rule in `lib/places.js`. The audit service checks those backup rules before the switch brings a file down to one place.

1. The backup is in another region from the place.
2. The backup is in another cloud account, so no single login can delete the place and its backup.
3. The backup is locked against deletion for at least 7 days (object lock or an equal setting).
4. A restore has been tested within the last 92 days. Record the date as `restore_tested` in `places.json`. After 92 days the audit service stops treating the backup as a backup.

Run the drill every quarter, and before inviting anyone new.

Step 1. Store a test file through the vault page with a test TIP-ID, and note its name.

Step 2. Restore the newest backup of this place into an empty folder on a test machine, never over live data.

Step 3. Start a place on that folder with `install.sh` on the test machine, with the same place id.

Step 4. Switch off the audit service and the key log for the drill. Open the test file from the restored place alone, with only the recovery code. It must open and match.

Step 5. Write the date in `restore_tested` in `places.json`, then restart the audit service (`docker restart tip-vault-audit`).

Step 6. Remove the test machine's copy with `./uninstall.sh --purge` there.

## Backups of the audit service

SPEC section 25 says what a backup holds. These steps set it up.

Step 1. On your own computer, never on a server, run `node scripts/keygen.js --out <private folder> backup`. It prints the public key. Keep the private file in two safe places that are not servers. Without it no backup can ever be opened.

Step 2. Create an Azure container for backups only, in another cloud account from the audit service. Set a rule that deletes blobs 21 days after creation, and a time-based retention of 14 days so nobody can delete one earlier. Versions and soft delete, where on, must end within 35 days in total.

Step 3. Make a container SAS with the permission Create only, HTTPS only, for one year. Put a reminder in the calendar a month before it ends. The sender also says so in its log for the last 30 days.

Step 4. In `.env` set `VAULT_BACKUP_PUB` and `VAULT_BACKUP_URL`, and add `backup` to `COMPOSE_PROFILES`. Run `./install.sh`, which makes the folder `backup` in `VAULT_DATA_ROOT`.

Step 5. After two minutes `docker logs tip-vault-audit` says `backup made`, and after five more `docker logs tip-vault-backup` says `backup sent`. Download that backup to your own computer and run the check below. A backup that was never opened is not a backup.

Check one, every quarter and after every change to this service. It writes nothing but a temporary copy, which it removes.

```
node scripts/audit-restore.js --check --key <restore key> --audit-pub <VAULT_AUDIT_PUB> --in <backup>
```

After an audit key rotation, wait for the next backup before you retire the old key.

These steps restore it when the audit service's data is lost.

Step 1. Make sure the old audit service is stopped and stays stopped. Two running at once would sign two different histories.

Step 2. Export VP's billing entries as one JSON object a line, with `seq`, `at_ms`, `tip_id`, `object_id`, `kind`, `bytes` and `plain_len_declared`. Export every entry of this audit service, not only the newest.

Step 3. On a computer you trust, run `node scripts/audit-restore.js --out <new folder> --vp-ledger <export> --key <restore key> --audit-pub <VAULT_AUDIT_PUB> --in <newest backup>`. It refuses a folder that holds anything.

Step 4. Copy `data` to `VAULT_DATA_ROOT/audit`, owned by user 10100. Copy the key files in `secrets` to the secrets folder only if they were lost too. Then remove the readable copy from your computer.

Step 5. Start the service. It asks the places about every file before it answers, so the first start takes longer with many files. The log ends with `after a restore`, the number of files compared, and how many are still to try. It also names every file whose history does not check out. Look at each of those by hand.

Step 6. Tell people what is missing. Folders, renames, links and comments made after the backup are gone, files stored after it are not in anyone's list, and anyone who asked to delete their vault after it must ask again.

## Backups of the key log

SPEC section 25a says how they work. They use the same restore key, storage and sender as the audit service, and the same two settings switch both on. Three things differ.

1. While they are on, people can publish a sharing key only while the sender reaches the storage. A stopped `tip-vault-backup` container means new vaults cannot finish setup. Reading keys goes on. The storage pass ending has the same effect, so renew it a month early.
2. The storage must keep every file for at least two full backups. The 21 days of the audit service are plenty.
3. Check it with the whole folder, not one file. Download every file whose name starts with `keylog`.

```
node scripts/keylog-restore.js --check --key <restore key> --log-pub <VAULT_LOG_PUB> --in <folder>
```

These steps restore it when the key log's data is lost.

Step 1. Make sure the old key log is stopped and stays stopped. Never start one with an empty folder in its place, because it would begin a second history. It refuses when it can tell.

Step 2. Download every file whose name starts with `keylog` into one folder on a computer you trust. The newest ones matter most. If a key log ran with an empty folder after the loss, leave out the files made since then.

Step 3. Run `node scripts/keylog-restore.js --out <new folder> --key <restore key> --log-pub <VAULT_LOG_PUB> --in <folder>`. When it says an entry is missing, look for that file in the storage again.

Step 4. Copy `data/log.json` to `VAULT_DATA_ROOT/keylog`, owned by user 10100, and the key files in `secrets` to the secrets folder only if they were lost too. Then remove the readable copy from your computer.

Step 5. Start it. The log says `restored key log cosigned by every witness` and opens. If it says `stays closed`, read the reason. `log went backwards` means an entry is still missing, so go back to step 2. When a witness does not answer, start the witness. The key log tries again every minute.

Never delete the `restored` mark in `log.json`, and never reset a witness, to make it open. Every person who saw the newer log would refuse it from then on.

## Remove the vault

`./uninstall.sh` removes the vault containers, the vault network and the disk alert schedule, and keeps the data, the keys and `.env`. `./uninstall.sh --purge` also deletes the vault data folders, but only after you type the phrase it shows, and only folders it made. Keys are never deleted by a script.

## Test before a change

On a developer machine with Docker, run `bash vault/deploy/test/local-test.sh`. It builds the image, starts a stand-in node, checks the refusals, installs place and control, reads every limit back from Docker, stores and reads a file on copy 1 and copy 2, checks the brake follows the memory cap and the budget is set, flips the audit service's copy 2 switch, runs copy 1 on S3 (S3Mock), probes the memory, process and disk caps, exercises pause, alerts and uninstall, and then removes everything it made.
