# Migration Guide: Coming to Isurus from Go, Rust, Python, and PHP

Practical side-by-side translation recipes using **verified Isurus `.isr` syntax** from `examples/isurus_fullstack_app/src/main.isr` and `SPEC.md`.

## Quick Syntax Rosetta Stone

| Concept | Go | Rust | Python | PHP | Isurus (`.isr`) |
| --- | --- | --- | --- | --- | --- |
| Error return | `(T, error)` | `Result<T, E>` | `raise` / `try..except` | `throw` / `try..catch` | `res[T, E]` (`Ok(v)` / `Err(e)`) |
| Optional value | `*T` / `(T, bool)` | `Option<T>` | `Optional[T]` / `None` | `?T` / `null` | `opt[T]` (`Some(v)` / `None`) |
| String interp. | `fmt.Sprintf(...)` | `format!(...)` | `f"{x}"` | `"$x"` | `f"{x}"` (rejects `secret[T]`) |
| JSON codec | `encoding/json` | `#[derive(Serialize, Deserialize)]` | `dataclasses` / `pydantic` | `json_encode` / DTOs | `#[derive(Json)]` -> `<T>_to_json` / `<T>_from_json` |
| Side effects | Implicit | Implicit | Implicit | Implicit | Explicit `uses [Env, IO, Net.Listen]` |
| Contracts | Runtime `if` | External crates | Decorators / asserts | `phpstan` / `assert` | `pre ...` / `post (r) => ...` (`isurus prove`) |
| Unit tests | `func TestX(t *testing.T)` | `#[test] fn x()` | `def test_x():` (`pytest`) | PHPUnit `testX()` | `pub fn test_x()` (`isurus test`) |
| Manifest | `go.mod` | `Cargo.toml` | `pyproject.toml` | `composer.json` | `isurus.toml` + `isurus.lock` |

---

## 1. Migrating from Go (`net/http`, `error`, `os.Getenv`)

### 1.1 Error Handling & Environment Configuration

**Go:**
```go
func envPort(key string, fallback int64) int64 {
    raw := strings.TrimSpace(os.Getenv(key))
    if raw == "" {
        return fallback
    }
    n, err := strconv.ParseInt(raw, 10, 64)
    if err != nil || n < 1024 || n > 65535 {
        return fallback
    }
    return n
}
```

**Isurus (`.isr`):**
```isurus
pub fn env_i64_or(key: str, default_val: i64, min_val: i64, max_val: i64) -> i64
    uses [Env]
{
    match env_get(key) {
        Some(v) => {
            let trimmed: str = str_trim(v)
            match json_parse_i64(trimmed) {
                Ok(n) => {
                    if n >= min_val && n <= max_val {
                        return n
                    }
                    return default_val
                }
                Err(_e) => return default_val,
            }
        }
        None => return default_val,
    }
}
```
*Key difference:* Every caller of `env_i64_or` must transitively declare `uses [Env]`, and `isurus.toml` can restrict readable keys via `allow_env = ["ORDER_SVC_PORT"]`.

### 1.2 HTTP Route Dispatch (`net/http`)

**Go:**
```go
http.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodGet {
        w.WriteHeader(http.StatusMethodNotAllowed)
        return
    }
    w.Header().Set("Content-Type", "application/json; charset=utf-8")
    w.WriteHeader(http.StatusOK)
    w.Write([]byte(`{"status":"ok"}`))
})
```

**Isurus (`.isr`):**
{% raw %}
```isurus
pub fn http_json(status: i64, body: str) -> str {
    return http_format_response(status, "application/json; charset=utf-8", body)
}

pub fn dispatch_request(raw_req: str, service_name: str) -> str {
    let method = http_parse_method(raw_req)
    let path = http_parse_path(raw_req)
    if http_route_match("/healthz", path) {
        if str_eq(method, "GET") {
            let s = json_escape(service_name)
            return http_json(200, f"{{\"status\":\"ok\",\"service\":\"{s}\"}}")
        }
        return http_json(405, "{\"status\":\"error\",\"code\":405,\"error\":\"method not allowed\"}")
    }
    return http_json(404, "{\"status\":\"error\",\"code\":404,\"error\":\"route not found\"}")
}
```
{% endraw %}
To accept a real TCP connection, declare `uses [Net.Listen]` and bind with `tcp_listen_addr(host, port)` (see `serve_once` in `examples/isurus_fullstack_app/src/main.isr`).

---

## 2. Migrating from Rust (`Result`, `Option`, `serde`)

### 2.1 Algebraic Data Types & JSON Derivation

**Rust:**
```rust
#[derive(Serialize, Deserialize)]
pub enum OrderStatus {
    Pending,
    Confirmed(i64),
    Rejected(String),
}

#[derive(Serialize, Deserialize)]
pub struct OrderRecord {
    pub id: String,
    pub customer: String,
    pub qty: u32,
    pub unit_price_cents: i64,
    pub total_cents: i64,
    pub status: OrderStatus,
    pub meta: HashMap<String, String>,
}
```

**Isurus (`.isr`):**
```isurus
#[derive(Json)]
pub enum OrderStatus {
    Pending,
    Confirmed(i64),
    Rejected(str),
}

#[derive(Json)]
pub struct OrderRecord {
    id: str,
    customer: str,
    qty: u32,
    unit_price_cents: i64,
    total_cents: i64,
    status: OrderStatus,
    meta: map[str, str],
}
```
*Generated pure functions (no capability needed):*
- `OrderRecord_to_json(rec) -> str`
- `OrderRecord_from_json(encoded) -> res[OrderRecord, str]`

Note the differences from `serde`:
- Generic syntax uses square brackets (`res[T, E]`, `opt[T]`, `map[str, str]`, `vec[T]`).
- `secret[T]` fields and `linear struct` types are rejected at compile time with `E202_TYPE_MISMATCH` to prevent accidental secret serialization.
- Top-level `<T>_from_json` validates RFC 8259 syntax and enforces `ISURUS_MAX_JSON_DEPTH` (default `64`).

### 2.2 `Result` / `Option` Matching & Ownership

**Rust:**
```rust
match OrderRecord::from_json(&encoded) {
    Ok(decoded) => assert_eq!(decoded.total_cents, 4000),
    Err(e) => panic!("json failed: {e}"),
}
```

**Isurus (`.isr`):**
```isurus
match OrderRecord_from_json(encoded) {
    Ok(decoded) => {
        assert_str_eq(decoded.id, "ord-1001")
        assert_eq(decoded.total_cents, 4000)
    }
    Err(err) => {
        print(f"json roundtrip failed: {err}")
        return 1
    }
}
```
*Memory model note:* You do not write lifetime annotations (`'a`) or `.clone()` calls for ordinary values. Perceus RC reuses unique allocations in place (`rc == 1`) and performs copy-on-write when shared (`rc > 1`).

---

## 3. Migrating from Python (`FastAPI`, `dataclasses`, `pytest`)

### 3.1 Pure Verified Domain Logic (`dataclass` + validation -> `#[no_heap]` + `pre`/`post`)

**Python:**
```python
def compute_order_total(qty: int, unit_price_cents: int, discount_cents: int) -> int:
    assert 1 <= qty <= 10000
    assert 0 <= unit_price_cents <= 10_000_000
    assert 0 <= discount_cents <= 10_000_000
    gross = qty * unit_price_cents
    return 0 if discount_cents >= gross else gross - discount_cents
```

**Isurus (`.isr`):**
```isurus
#[no_heap]
pub fn compute_order_total(qty: i64, unit_price_cents: i64, discount_cents: i64) -> i64
    pre qty >= 1 && qty <= 10000
    pre unit_price_cents >= 0 && unit_price_cents <= 10000000
    pre discount_cents >= 0 && discount_cents <= 10000000
    post (total) => total >= 0
{
    let gross: i64 = qty * unit_price_cents
    if discount_cents >= gross {
        return 0
    }
    return gross - discount_cents
}
```
*Key difference:* `#[no_heap]` rejects heap allocation inside the function (`E262_NO_HEAP_VIOLATION`), and `isurus prove` can discharge `pre`/`post` integer contracts via SMT-LIB2 / `z3`.

### 3.2 `FastAPI` Path Params & `pytest`

**Python (`pytest`):**
```python
def test_contract_math():
    assert compute_order_total(3, 1500, 500) == 4000
    assert compute_order_total(1, 500, 999) == 0
```

**Isurus (`isurus test`):**
```isurus
pub fn test_contract_math() {
    assert(is_valid_port(18080))
    assert(!is_valid_port(80))
    assert_eq(compute_order_total(3, 1500, 500), 4000)
    assert_eq(compute_order_total(1, 500, 999), 0)
}
```
Path parameters are matched explicitly without decorators:
```isurus
if http_route_match("/api/v1/orders/:id", path) {
    match http_route_param("/api/v1/orders/:id", path, "id") {
        Some(id) => {
            let rec = sample_order(id)
            return http_json(200, OrderRecord_to_json(rec))
        }
        None => return http_json(404, "{\"status\":\"error\",\"code\":404,\"error\":\"order id missing\"}"),
    }
}
```
Run tests with `isurus test examples/isurus_fullstack_app/src/main.isr` (pass `--ai` for JSON output or `--seeds N` for property tests).

---

## 4. Migrating from PHP (`Laravel`, `Composer`, Typed DTOs)

### 4.1 `composer.json` -> `isurus.toml` (with Capability Sandbox)

**PHP (`composer.json`):**
```json
{
  "name": "acme/order-service",
  "require": {
    "php": "^8.2"
  }
}
```

**Isurus (`isurus.toml`, from `examples/isurus_fullstack_app/isurus.toml`):**
```toml
[package]
name = "isurus_fullstack_app"
version = "0.1.0"
entry = "src/main.isr"

[policy]
allow = ["IO", "Net.Listen", "Clock", "Env"]
deny = ["Proc", "FS.Read", "FS.Write", "Net.Http", "Net.Https", "FFI"]
allow_hosts = ["127.0.0.1", "localhost"]
allow_env = ["ORDER_SVC_HOST", "ORDER_SVC_PORT", "ORDER_SVC_NAME"]
allow_cmds = []

[ai]
local_only = true
max_steps = 16

[fuzz]
iters = 200
```
Dependencies in `[dependencies]` are locked with SHA-256 tree checksums in `isurus.lock` (`isurus lock` / `isurus lock --check`) and bounded by `[dep_caps]` (`E214_DEPENDENCY_CAP_EXCEEDED`).

### 4.2 Laravel DTO & Validation -> Explicit `res[T, str]`

**PHP:**
```php
function validateQty(int $qty): bool {
    return $qty >= 1 && $qty <= 10000;
}
```

**Isurus (`.isr`):**
```isurus
#[no_heap]
pub fn is_valid_qty(qty: i64) -> bool
    pre qty >= 0
    post (ok) => ok == (qty >= 1 && qty <= 10000)
{
    return qty >= 1 && qty <= 10000
}
```
And JSON request validation returns `res[OrderRecord, str]` instead of throwing `ValidationException`, ensuring every caller handles both `Ok(rec)` and `Err(reason)` exhaustively (`E207_NON_EXHAUSTIVE_MATCH`).

---

## 5. End-to-End Verification Workflow

```sh
# 1. Type-, capability-, and policy-check the module
isurus check --manifest examples/isurus_fullstack_app/isurus.toml

# 2. Run built-in unit & seeded property tests
isurus test examples/isurus_fullstack_app/src/main.isr

# 3. Discharge pre/post contracts via SMT-LIB2 (optional z3)
isurus prove --emit-smt2 examples/isurus_fullstack_app/src/main.isr

# 4. Build standalone native binary (zero external runtime dependencies)
isurus build --release examples/isurus_fullstack_app/src/main.isr -o /tmp/order_service

# 5. Security audit (SARIF 2.1.0 available with --sarif)
isurus audit examples/isurus_fullstack_app/src/main.isr
```
