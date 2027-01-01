-- As many certificates as node 3 held after the incident: 40,955 rows, rounds 31,644,407 to 31,657,117, about 1.7 GB of text.
TRUNCATE certificates;
INSERT INTO certificates (hash, round, author_node_id, batch_data, acknowledgments, parent_hashes, signature, timestamp, local_inserted_at)
SELECT md5(g::text) || md5('b' || g), 31644407 + floor(g * 12711.0 / 40955)::int, 'tip://node/n' || (g % 4),
       '{"txs":[],"pad":"' || repeat(md5(g::text), 1100) || '"}', '["' || repeat(md5('a' || g), 250) || '"]', '[]',
       md5('s' || g), 1767225600000 + g, 0
FROM generate_series(0, 40954) g;
SELECT count(*), min(round), max(round) FROM certificates;
