# Finding a TIP-ID by name or TIP-ID

How `/v1/identity/search` stays fast from thousands to billions of identities.

## What is searchable

- The TIP-ID itself, by exact match or by prefix (`US-a1b2...`).
- The published name (`creator_name`), only when its owner chose to publish it. It is on-chain data already.
- Nothing else. No email, no phone, no photo.

A name matches when each word of the query starts a word of the name, in any order. `smi jo` finds "John Smith". Accents, case and punctuation do not matter (`jose` finds "José"). A piece from inside a word (`ohn`) does not match, which keeps every lookup bounded and makes listing everyone harder.

## How one lookup works (all sizes)

`node/src/services/name-index.js` keeps three sorted indexes: every word of every published name, whole-name keys (the name as written, first and last word, last word first), and every TIP-ID.

1. The query is normalized the same way as names (NFKD, marks removed, lowercase, punctuation to spaces).
2. A TIP-ID or its start is looked up in the TIP-ID index.
3. The whole query is looked up in the whole-name index, so "john smith" or "smith john" reaches that person directly, even when millions share one of the words.
4. If fewer than the wanted results came back, the query word with the fewest matches (counted in O(log n)) is read from the word index, and each hit is checked for the other words.
5. Each lookup finds its first key by binary search, O(log n), and reads at most 2,000 entries (`SEARCH_SCAN`) plus those people's records from memory. At most 20 results are returned (VP asks for 8).

Recent additions sit in a small sorted run beside each large one and are merged only when the small run grows past a sixteenth of the large one, so busy prefixes such as "jo" or "ma" take steady registrations without a rewrite each time. Deletions are skipped on read and compacted later.

Measured on a laptop (Node 22), the whole search, index and record reads included:

| | Old search (scan every identity) | Indexed |
|---|---|---|
| 2,000,000 people, one search | about 55 ms (137 ms at 5 million) | about 1 ms |
| Memory | none extra | about 590 bytes per person (1.2 GB for 2 million) |
| Index build | none | 30 s at 2 million, in slices between other work |

## Up to about ten million: inside each node

The index lives in the node process.
- A network of up to 50,000 identities indexes when the service starts. A bigger one indexes in slices of 20,000 between other work, and search answers 503 for those seconds.
- Saves reach the index at once through `dag.onIdentitySaved`. A snapshot sync that clears, prunes or deletes identity rows triggers a fresh build through `dag.onIdentitiesReset`.
- A timer checks the count every 10 minutes and rebuilds if it drifted.
- No request ever rebuilds the index or walks the table. Each search is counted as one TIP-ID lookup.

Limit: memory. At about 590 bytes per person, a node gives about 6 GB to ten million people. Past that, move search to the service below.

## Billions: a separate search service

Consensus nodes stop serving name search. A search service does, built from the same class.

1. **Feed.** A follower reads committed `REGISTER_IDENTITY`, name updates and revocations from a node and applies them to the index. The index is derived data and can be rebuilt from the chain at any time.
2. **Shards.** Bucket keys (the first two normalized characters, or three for crowded buckets such as `jo` or `ma`) are spread over shards by a hash. A query goes to the one shard that owns its bucket, so adding shards adds capacity without adding work per query. About 70 million keys fit in an 8 GB shard. A billion people is about 7 billion keys across the three indexes, so about 100 shards, each with 2 copies, in each region that serves searches.
3. **Router.** A small stateless service maps a bucket to its shard and caches answers for 60 seconds at the edge (Cloudflare). Common prefixes are answered from cache.
4. **Same contract.** The response format of `/v1/identity/search` stays the same, so VP, the plugin and the Team page change only the address they call.
5. **Off the shelf instead.** OpenSearch or Elasticsearch with an edge n-gram field gives the same behavior and scales the same way (sharded index, replicas). It costs more to run per query than this compact index, and it brings another system to secure and operate. Choose before reaching about 50 million people.

## Preview (who it is before sharing)

- Picking a result shows the name, country, tier, the full TIP-ID and whether the person has TIP Vault. That is one identity lookup and one key log lookup, only for the person picked.
- Identity answers are cached by VP (10 minutes for keys) and can be cached at the edge, because a TIP-ID's public record changes only through a committed transaction.
- Each result also shows up to three organizations the person is an active member of (their Team roster, already public), from an indexed lookup by member.

## Cost of every lookup (cross-project rule)

Every search and every preview is a lookup The AI Lab pays for. Unit costs are not measured yet, so they are named variables here.

| Line | Volume | Unit cost | Monthly cost |
|---|---|---|---|
| Name search queries reaching the node or search service | Q_search a month | C_search per query (not measured) | Q_search × C_search |
| TIP-ID resolution for the preview card | Q_preview a month | C_tipid per lookup (not measured) | Q_preview × C_tipid |
| Key log lookup for "has TIP Vault" | Q_preview a month | C_keylog per lookup (not measured) | Q_preview × C_keylog |

What keeps Q_search low:
- The page waits 250 ms after typing and drops older answers, so a typed name is about one query.
- The browser keeps answers for the tab.
- VP keeps each answer for 60 seconds for everyone.

Limits: VP allows 1,800 searches an hour per address; the node caps each answer at 20 rows and 2,000 index reads. A high-volume partner (a platform searching millions of times a day) needs its own search shard or a lookup fee.

## Privacy

- Only names their owners published, and only public fields, are returned.
- No paging and at most 8 results on VP, so the box cannot list everyone.
- Words inside a word do not match.
- Sharing still needs the other person's OK in their vault, and they can decline or block.
