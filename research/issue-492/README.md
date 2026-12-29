# Issue 492: start-up memory with node 3's number of certificates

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

Not covered here: a run on real nodes with a joiner on a slow link.
