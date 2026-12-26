# `isurus_live_api_server`

Production-style full-stack API server example in pure `.isr` demonstrating Wave 12–13 language features working together:

- **Inline lambdas & collection pipelines**: `vec.filter(|p| p > 0)`, `vec.map(|p| ...)`, and `vec.fold(0, |acc, p| acc + p)` for catalog filtering, discounting, and aggregation.
- **`Opt` / `Res` ergonomics**: `.is_ok()`, `.is_err()`, and `.unwrap_or(...)` for route parameter extraction, item lookup, JSON decoding, and upstream HTTP probe fallback.
- **Typed routing & security guards**: `enum Route` exhaustive dispatch with path-traversal (`..`, `\`, `%2e`, `%2f`, `%5c`, `%00`) and CRLF header-injection rejection.
- **Typed JSON serialization**: `#[derive(Json)]` on `ApiItem`, `HealthPayload`, `CatalogSummary`, and `ErrorPayload` with round-trip verification.
- **Least-privilege capabilities**: explicit `uses [IO, Net]` boundary at the entrypoint, `uses [Net]` only on functions that invoke `http_live_request`, and pure `uses []` domain logic.
- **Built-in unit tests**: `test_*` functions runnable via `isurus test`.

## Routes

| Method | Path | Behavior |
|--------|------|----------|
| `GET` | `/health` | Returns `HealthPayload` JSON with active item count |
| `GET` | `/api/v1/catalog/summary` | Runs lambda `filter` → `map` → `fold` pipeline (10% discount, 7% VAT) and returns `CatalogSummary` JSON |
| `GET` | `/api/v1/items/:id` | Looks up item price via `lookup_item_price(id)` with `.is_ok()` / `.unwrap_or()` |
| `GET` | `/api/v1/upstream/probe` | Probes `127.0.0.1:8089/health` via `http_live_request` and falls back to `503` if offline |

## Commands

```bash
isurus check --manifest examples/isurus_live_api_server/isurus.toml
isurus test --manifest examples/isurus_live_api_server/isurus.toml
```
