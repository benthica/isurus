# isurus-searchd

Turnkey hybrid full-text (Okapi BM25) + WGS-84 geospatial discovery engine and HTTP/1.1 server built in strict ISO C99 with zero external dependencies and no `-lm`.

## Runtime Modules Composed

- `runtime/isurus_rt.h` — Core runtime & HTTP path traversal checks
- `runtime/isurus_bm25_search.h` — Dynamic Okapi BM25 inverted index (`OR`, `AND`, prefix `term*`)
- `runtime/isurus_geo.h` — Pure C99 WGS-84 Haversine distance, radius search & Base32 Geohash encoding
- `runtime/isurus_feature_flags.h` — Deterministic A/B ranking weight evaluation (`control` vs `geo_heavy`), allow/deny lists & kill-switch
- `runtime/isurus_json_schema_patch.h` — Strict JSON DOM parser & RFC 9457 Problem Details (`application/problem+json`) serializer

## Files

- `searchd_core.h` — Header-only (`static inline`) hybrid indexing, ranking, A/B weight resolution, and JSON/RFC 9457 serialization
- `main.c` — Runnable HTTP/1.1 server (`--port <N>`) and built-in smoke check (`--self-test`)
- `test_searchd.c` — Unit & integration test suite

## Build & Verify (No `-lm`)

```sh
# Self-test
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
   -I runtime -I products/isurus-searchd \
   products/isurus-searchd/main.c -o /tmp/isurus_searchd
/tmp/isurus_searchd --self-test

# Full test suite
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
   -I runtime -I products/isurus-searchd \
   products/isurus-searchd/test_searchd.c -o /tmp/test_searchd
/tmp/test_searchd
```

## HTTP API (`--port <N>`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/health` | Service status, indexed document count, geohash precision |
| `GET` | `/search?q=...&mode=or\|and&lat=...&lon=...&radius_m=...&limit=...&subject=...` | Hybrid BM25 + Haversine search with A/B ranking weights; returns RFC 9457 `400` on invalid coordinates/queries |
| `POST` | `/docs` | Upsert JSON document `{"doc_id":1,"title":"...","body":"...","lat":13.75,"lon":100.50}` |
| `DELETE` | `/docs/<id>` | Remove document from BM25 & geospatial indexes |
| `GET` | `/flags/eval?subject=...&region=...` | Inspect resolved `hybrid_ranking` feature flag variant and weights |
