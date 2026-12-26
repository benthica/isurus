mod isurus_live_api_server

// Production-style full-stack API server example demonstrating Wave 12-13 features:
//   - Inline lambdas (`|x| ...`) with `vec.map`, `vec.filter`, and `vec.fold`
//   - `Opt` / `Res` ergonomics (`.is_ok()`, `.is_err()`, `.unwrap_or()`)
//   - Typed route dispatch with path-traversal and CRLF guards
//   - `#[derive(Json)]` typed serialization / deserialization
//   - Explicit least-privilege capability annotations (`uses [IO, Net]`)
//   - Built-in `test_*` unit tests runnable via `isurus test`

// ---------------------------------------------------------------------------
// Typed domain models (`#[derive(Json)]`)
// ---------------------------------------------------------------------------

#[derive(Json)]
pub struct ApiItem {
    id: i64,
    price_cents: i64,
    active: bool,
}

#[derive(Json)]
pub struct HealthPayload {
    status: str,
    service: str,
    version: str,
    active_items: i64,
}

#[derive(Json)]
pub struct CatalogSummary {
    service: str,
    total_items: i64,
    active_count: i64,
    subtotal_cents: i64,
    discounted_cents: i64,
    tax_cents: i64,
    grand_total_cents: i64,
}

#[derive(Json)]
pub struct ErrorPayload {
    status: str,
    code: i64,
    error: str,
}

// ---------------------------------------------------------------------------
// Typed Route Classification
// ---------------------------------------------------------------------------

pub enum Route {
    Health,
    CatalogSummary,
    ItemById(str),
    ProbeUpstream,
    BadRequest(str),
    MethodNotAllowed(str),
    NotFound(str),
}

fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

pub fn is_unsafe_path(path: str) -> bool
    uses []
{
    if !str_starts_with(path, "/") {
        return true
    }
    if has_crlf(path) {
        return true
    }
    if str_contains(path, "..") || str_contains(path, "\\") {
        return true
    }
    if str_contains(path, "%2e") || str_contains(path, "%2E") {
        return true
    }
    if str_contains(path, "%2f") || str_contains(path, "%2F") {
        return true
    }
    if str_contains(path, "%5c") || str_contains(path, "%5C") {
        return true
    }
    if str_contains(path, "%00") {
        return true
    }
    return false
}

pub fn classify_route(method: str, path: str) -> Route
    uses []
{
    if has_crlf(method) || is_unsafe_path(path) {
        return Route.BadRequest("invalid or unsafe request target")
    }
    let is_get = str_eq(method, "GET")
    if http_route_match("/health", path) {
        if is_get {
            return Route.Health
        }
        return Route.MethodNotAllowed("GET required for /health")
    }
    if http_route_match("/api/v1/catalog/summary", path) {
        if is_get {
            return Route.CatalogSummary
        }
        return Route.MethodNotAllowed("GET required for /api/v1/catalog/summary")
    }
    if http_route_match("/api/v1/items/:id", path) {
        if is_get {
            let item_id = http_route_param("/api/v1/items/:id", path, "id").unwrap_or("")
            if str_eq(item_id, "") {
                return Route.BadRequest("missing item id")
            }
            return Route.ItemById(item_id)
        }
        return Route.MethodNotAllowed("GET required for /api/v1/items/:id")
    }
    if http_route_match("/api/v1/upstream/probe", path) {
        if is_get {
            return Route.ProbeUpstream
        }
        return Route.MethodNotAllowed("GET required for /api/v1/upstream/probe")
    }
    return Route.NotFound("route not found")
}

// ---------------------------------------------------------------------------
// Higher-order item processing pipeline (inline lambdas + map/filter/fold)
// ---------------------------------------------------------------------------

pub fn sample_prices_cents() -> vec[i64]
    uses []
{
    let mut prices: vec[i64] = vec[i64]()
    prices.push(1200)
    prices.push(0)
    prices.push(4500)
    prices.push(-300)
    prices.push(2800)
    prices.push(1500)
    return prices
}

pub fn compute_catalog_summary(service: str, raw_prices: vec[i64], discount_bps: i64, tax_bps: i64) -> CatalogSummary
    uses []
{
    let total_items = raw_prices.len()
    // Filter out invalid/inactive non-positive price entries
    let active = raw_prices.filter(|p| p > 0)
    let active_count = active.len()
    let subtotal = active.fold(0, |acc, p| acc + p)
    // Apply per-item discount in basis points using inline lambda + map
    let discounted_items = active.map(|p| p - ((p * discount_bps) / 10000))
    let discounted = discounted_items.fold(0, |acc, p| acc + p)
    let tax = (discounted * tax_bps) / 10000
    return CatalogSummary {
        service: service,
        total_items: total_items,
        active_count: active_count,
        subtotal_cents: subtotal,
        discounted_cents: discounted,
        tax_cents: tax,
        grand_total_cents: discounted + tax,
    }
}

pub fn lookup_item_price(item_id: str) -> res[i64, str]
    uses []
{
    if str_eq(item_id, "1") {
        return Ok(1200)
    }
    if str_eq(item_id, "2") {
        return Ok(4500)
    }
    if str_eq(item_id, "3") {
        return Ok(2800)
    }
    if str_eq(item_id, "4") {
        return Ok(1500)
    }
    return Err("item not found")
}

// ---------------------------------------------------------------------------
// JSON & HTTP/1.1 response builders
// ---------------------------------------------------------------------------

fn http_json(status: i64, body: str) -> str
    uses []
{
    return http_format_response(status, "application/json; charset=utf-8", body)
}

fn json_error_body(code: i64, msg: str) -> str
    uses []
{
    let payload = ErrorPayload { status: "error", code: code, error: msg }
    return ErrorPayload_to_json(payload)
}

// ---------------------------------------------------------------------------
// Live upstream probe helper (`uses [Net]`) with graceful Opt/Res fallback
// ---------------------------------------------------------------------------

pub fn probe_upstream(host: str, port: i64, path: str) -> res[str, str]
    uses [Net]
{
    return http_live_request(host, port, "GET", path, "")
}

// ---------------------------------------------------------------------------
// Request Dispatcher
// ---------------------------------------------------------------------------

pub fn dispatch_request(raw_req: str) -> str
    uses [Net]
{
    let method = http_parse_method(raw_req)
    let path = http_parse_path(raw_req)
    let prices = sample_prices_cents()
    match classify_route(method, path) {
        Route.Health => {
            let active = prices.filter(|p| p > 0)
            let h = HealthPayload {
                status: "ok",
                service: "isurus-live-api-server",
                version: "0.1.0",
                active_items: active.len(),
            }
            return http_json(200, HealthPayload_to_json(h))
        }
        Route.CatalogSummary => {
            // 10% discount (1000 bps) + 7% VAT (700 bps)
            let summary = compute_catalog_summary("isurus-live-api-server", prices, 1000, 700)
            return http_json(200, CatalogSummary_to_json(summary))
        }
        Route.ItemById(id) => {
            let price_res = lookup_item_price(id)
            if price_res.is_ok() {
                let price = price_res.unwrap_or(0)
                let body = str_format_i64(
                    str_concat("{\"status\":\"ok\",\"id\":\"", str_concat(json_escape(id), "\",\"price_cents\":")),
                    price,
                    "}",
                )
                return http_json(200, body)
            }
            return http_json(404, json_error_body(404, "item not found"))
        }
        Route.ProbeUpstream => {
            let probe = probe_upstream("127.0.0.1", 8089, "/health")
            let status_txt = probe.unwrap_or("offline")
            if probe.is_ok() {
                return http_json(200, str_concat("{\"status\":\"ok\",\"upstream\":\"", str_concat(json_escape(status_txt), "\"}")))
            }
            return http_json(503, json_error_body(503, str_concat("upstream unreachable: ", status_txt)))
        }
        Route.BadRequest(reason) => return http_json(400, json_error_body(400, reason)),
        Route.MethodNotAllowed(reason) => return http_json(405, json_error_body(405, reason)),
        Route.NotFound(reason) => return http_json(404, json_error_body(404, reason)),
    }
}

// ---------------------------------------------------------------------------
// Built-in unit tests (`isurus test`)
// ---------------------------------------------------------------------------

pub fn test_lambda_catalog_pipeline() {
    let prices = sample_prices_cents()
    // Active prices: 1200, 4500, 2800, 1500 => sum = 10000
    // 10% discount per item: 1080, 4050, 2520, 1350 => sum = 9000
    // 7% tax on 9000 => 630 => grand total = 9630
    let summary = compute_catalog_summary("test-svc", prices, 1000, 700)
    assert(summary.total_items == 6)
    assert(summary.active_count == 4)
    assert(summary.subtotal_cents == 10000)
    assert(summary.discounted_cents == 9000)
    assert(summary.tax_cents == 630)
    assert(summary.grand_total_cents == 9630)

    let encoded = CatalogSummary_to_json(summary)
    assert(str_contains(encoded, "\"grand_total_cents\":9630"))
    let decoded_res = CatalogSummary_from_json(encoded)
    assert(decoded_res.is_ok())
}

pub fn test_opt_res_item_lookup() {
    let ok_res = lookup_item_price("2")
    assert(ok_res.is_ok())
    assert(ok_res.unwrap_or(-1) == 4500)

    let miss_res = lookup_item_price("999")
    assert(miss_res.is_err())
    assert(miss_res.unwrap_or(-1) == -1)
}

pub fn test_typed_routing_and_security_guards()
    uses [Net]
{
    let r_health = dispatch_request("GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert(str_starts_with(r_health, "HTTP/1.1 200 OK"))
    assert(str_contains(r_health, "\"active_items\":4"))

    let r_cat = dispatch_request("GET /api/v1/catalog/summary HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert(str_starts_with(r_cat, "HTTP/1.1 200 OK"))
    assert(str_contains(r_cat, "\"grand_total_cents\":9630"))

    let r_item = dispatch_request("GET /api/v1/items/3 HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert(str_starts_with(r_item, "HTTP/1.1 200 OK"))
    assert(str_contains(r_item, "\"price_cents\":2800"))

    let r_miss = dispatch_request("GET /api/v1/items/999 HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert(str_starts_with(r_miss, "HTTP/1.1 404 Not Found"))

    let r_bad = dispatch_request("GET /api/v1/../etc/passwd HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert(str_starts_with(r_bad, "HTTP/1.1 400 Bad Request"))

    let r_405 = dispatch_request("POST /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert(str_starts_with(r_405, "HTTP/1.1 405 Method Not Allowed"))

    let r_404 = dispatch_request("GET /unknown/route HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert(str_starts_with(r_404, "HTTP/1.1 404 Not Found"))
}

// ---------------------------------------------------------------------------
// Entrypoint (`uses [IO, Net]`)
// ---------------------------------------------------------------------------

pub fn main() -> i64
    uses [IO, Net]
{
    let r_health = dispatch_request("GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
    let r_summary = dispatch_request("GET /api/v1/catalog/summary HTTP/1.1\r\nHost: localhost\r\n\r\n")
    let r_item = dispatch_request("GET /api/v1/items/1 HTTP/1.1\r\nHost: localhost\r\n\r\n")
    let r_probe = dispatch_request("GET /api/v1/upstream/probe HTTP/1.1\r\nHost: localhost\r\n\r\n")

    print(r_health)
    print(r_summary)
    print(r_item)
    print(r_probe)
    return 0
}
