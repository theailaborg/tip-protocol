# Issue 492: certificates kept for a slow joiner

Two checks, both in the workflow or runnable by hand: a slow joiner on three real nodes, and start-up memory with node 3's number of certificates.

## A slow joiner on three real nodes

Node 3 loses its data and joins again over a link of 2.2 Mbit/s while nodes 1 and 2 go on and records arrive. The window is 300 rounds here instead of 4,500, so a run takes about six minutes. When node 3 is more than one window behind, the link recovers.

```
research/issue-492/prepare.sh /tmp/net
sudo env "PATH=$PATH" python3 research/issue-492/slow_joiner.py /tmp/net before   # 2.10.1
sudo env "PATH=$PATH" python3 research/issue-492/slow_joiner.py /tmp/net after    # this branch
```

It needs Linux with root (for the slow link), Node 24, Python 3 and a local Postgres.

| Code | Most certificates in memory on the serving node | Most in its database |
|---|---|---|
| Node 2.10.1 | 839 and still growing | 839 |
| With the change in this pull request | 659, one window | 831 |

In both runs node 3 catches up after the link recovers, every accepted record is committed on all three nodes and the history is the same.

What this run does not show: on such a link node 3 asks for a new snapshot when its catch-up request stalls for 30 seconds. That is existing behaviour, the same in both versions. That a joiner receives every old certificate from the database is shown by `node/tests/db/knex-cert-window.test.js`, on Postgres too.

One number to decide: a joiner is kept for up to two windows, as the issue proposes. A download that takes longer than that starts again from a new snapshot (`CERT_PIN_MAX_WINDOWS` in `shared/constants.js`).

## Start-up memory with node 3's number of certificates

An empty Postgres database and these variables are needed: `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`.
The certificates are made up; only their number, rounds and size follow the issue.

```
node research/issue-492/start.cjs schema
psql -f research/issue-492/fill.sql
node --expose-gc --max-old-space-size=2048 research/issue-492/start.cjs
```

| Code | 2 GB heap limit |
|---|---|
| Node 2.10.1 (TIP pull request 489, a3623a26) | JavaScript heap out of memory at start |
| With the change in this pull request | starts, 14,824 certificates in memory, heap 660 MB |
