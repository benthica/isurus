# Isurus Live Drivers Demo

Demonstrates the Wave 12 Track 1 live TCP `.isr` built-ins powered by the
zero-dependency ISO C99 Wave 11 drivers:

- `pg_query(host: str, port: int, user: str, db: str, sql: str) -> res[str, str]`
- `redis_cmd(host: str, port: int, cmd: str, key: str, val: str) -> res[str, str]`
- `http_live_request(host: str, port: int, method: str, path: str, body: str) -> res[str, str]`
- `http_live_post_json(host: str, port: int, path: str, body: str) -> res[str, str]`

All four require the `uses [Net]` capability.

## Build & Check

```sh
isurus check src/main.isr
isurus build src/main.isr -o live_drivers_demo
```
