mod isurus_fullstack_app

// Full-Stack Order & Inventory Microservice (Dogfooding Example)
//
// Showcases idiomatic Isurus systems programming:
//   - #[derive(Json)] algebraic data types (structs & tagged enums)
//   - Explicit capability-scoped effects (`uses [Env]`, `uses [Net.Listen]`, `uses [IO, ...]`)
//   - Compile-time contracts (`pre` / `post`) verified by `isurus prove`
//   - `#[no_heap]` pure business logic
//   - Structured error handling with `res[T, E]` and `opt[T]`
//   - Path-traversal-safe HTTP/1.1 route dispatch & JSON validation
//   - Built-in `test_*` unit tests runnable with `isurus test`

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

pub struct ServiceConfig {
    host: str,
    port: i64,
    service_name: str,
}

// ---------------------------------------------------------------------------
// Pure #[no_heap] verified domain logic
// ---------------------------------------------------------------------------

#[no_heap]
pub fn is_valid_port(port: i64) -> bool
    pre port >= 0
    post (ok) => ok == (port >= 1024 && port <= 65535)
{
    return port >= 1024 && port <= 65535
}

#[no_heap]
pub fn is_valid_qty(qty: i64) -> bool
    pre qty >= 0
    post (ok) => ok == (qty >= 1 && qty <= 10000)
{
    return qty >= 1 && qty <= 10000
}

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

#[no_heap]
pub fn status_for_route(route_id: i64) -> i64
    pre route_id >= 0 && route_id <= 6
    post (code) => code >= 200 && code <= 599
{
    if route_id == 1 || route_id == 2 || route_id == 3 {
        return 200
    }
    if route_id == 4 {
        return 201
    }
    if route_id == 5 {
        return 400
    }
    if route_id == 6 {
        return 405
    }
    return 404
}

// ---------------------------------------------------------------------------
// Capability-scoped configuration loading
// ---------------------------------------------------------------------------

pub fn env_str_or(key: str, default_val: str) -> str
    uses [Env]
{
    match env_get(key) {
        Some(v) => {
            let trimmed: str = str_trim(v)
            if str_len(trimmed) > 0 {
                return trimmed
            }
            return default_val
        }
        None => return default_val,
    }
}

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

pub fn load_config() -> ServiceConfig
    uses [Env]
{
    return ServiceConfig {
        host: env_str_or("ORDER_SVC_HOST", "127.0.0.1"),
        port: env_i64_or("ORDER_SVC_PORT", 18080, 1024, 65535),
        service_name: env_str_or("ORDER_SVC_NAME", "isurus-order-service"),
    }
}

// ---------------------------------------------------------------------------
// Structured JSON helpers & validation
// ---------------------------------------------------------------------------

pub fn json_ok(service: str, message: str) -> str {
    let s = json_escape(service)
    let m = json_escape(message)
    return f"{{\"status\":\"ok\",\"service\":\"{s}\",\"message\":\"{m}\"}}"
}

pub fn json_error(code: i64, reason: str) -> str {
    let r = json_escape(reason)
    return f"{{\"status\":\"error\",\"code\":{code},\"error\":\"{r}\"}}"
}

pub fn http_json(status: i64, body: str) -> str {
    return http_format_response(status, "application/json; charset=utf-8", body)
}

pub fn is_unsafe_path(path: str) -> bool {
    if !str_starts_with(path, "/") {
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
    if str_contains(path, "\r") || str_contains(path, "\n") {
        return true
    }
    return false
}

pub fn validate_and_build_order(raw_json: str) -> res[OrderRecord, str] {
    let mut order_id: str = ""
    match json_get(raw_json, "id") {
        Some(v) => { order_id = str_trim(v) }
        None => return Err("missing required field: id"),
    }
    if str_len(order_id) == 0 || str_len(order_id) > 64 {
        return Err("invalid id length")
    }
    let mut customer: str = ""
    match json_get(raw_json, "customer") {
        Some(v) => { customer = str_trim(v) }
        None => return Err("missing required field: customer"),
    }
    if str_len(customer) == 0 || str_len(customer) > 128 {
        return Err("invalid customer length")
    }
    let mut qty_raw: str = ""
    match json_get(raw_json, "qty") {
        Some(v) => { qty_raw = str_trim(v) }
        None => return Err("missing required field: qty"),
    }
    let mut qty_i64: i64 = 0
    match json_parse_i64(qty_raw) {
        Ok(n) => { qty_i64 = n }
        Err(_e) => return Err("qty must be an integer"),
    }
    if !is_valid_qty(qty_i64) {
        return Err("qty must be in 1..=10000")
    }
    let mut price_raw: str = ""
    match json_get(raw_json, "unit_price_cents") {
        Some(v) => { price_raw = str_trim(v) }
        None => return Err("missing required field: unit_price_cents"),
    }
    let mut price_i64: i64 = 0
    match json_parse_i64(price_raw) {
        Ok(n) => { price_i64 = n }
        Err(_e) => return Err("unit_price_cents must be an integer"),
    }
    if price_i64 < 0 || price_i64 > 10000000 {
        return Err("unit_price_cents out of bounds")
    }
    let mut discount_i64: i64 = 0
    match json_get(raw_json, "discount_cents") {
        Some(v) => {
            match json_parse_i64(str_trim(v)) {
                Ok(n) => { discount_i64 = n }
                Err(_e) => return Err("discount_cents must be an integer"),
            }
        }
        None => { discount_i64 = 0 }
    }
    if discount_i64 < 0 || discount_i64 > 10000000 {
        return Err("discount_cents out of bounds")
    }

    let total: i64 = compute_order_total(qty_i64, price_i64, discount_cents_clamp(discount_i64))
    let mut qty_u32: u32 = 0
    for _ in 0..qty_i64 {
        qty_u32 = qty_u32 + 1
    }
    let mut meta: map[str, str] = map[str, str]()
    meta.set("currency", "USD")
    meta.set("source", "api-v1")

    return Ok(OrderRecord {
        id: order_id,
        customer: customer,
        qty: qty_u32,
        unit_price_cents: price_i64,
        total_cents: total,
        status: OrderStatus.Confirmed(total),
        meta: meta,
    })
}

#[no_heap]
pub fn discount_cents_clamp(d: i64) -> i64
    post (out) => out >= 0 && out <= 10000000
{
    if d < 0 {
        return 0
    }
    if d > 10000000 {
        return 10000000
    }
    return d
}

pub fn extract_http_body(raw_req: str) -> str {
    let parts = str_split(raw_req, "\r\n\r\n")
    match parts.get(1) {
        Some(body) => return body,
        None => return "",
    }
    return ""
}

// ---------------------------------------------------------------------------
// HTTP route classification & dispatch
// ---------------------------------------------------------------------------

pub fn classify_route(method: str, path: str) -> i64 {
    if is_unsafe_path(path) {
        return 5
    }
    let is_get = str_eq(method, "GET")
    let is_post = str_eq(method, "POST")
    if http_route_match("/healthz", path) {
        if is_get {
            return 1
        }
        return 6
    }
    if http_route_match("/api/v1/info", path) {
        if is_get {
            return 2
        }
        return 6
    }
    if http_route_match("/api/v1/orders/:id", path) {
        if is_get {
            return 3
        }
        return 6
    }
    if http_route_match("/api/v1/orders", path) {
        if is_post {
            return 4
        }
        return 6
    }
    return 0
}

pub fn sample_order(order_id: str) -> OrderRecord {
    let mut meta: map[str, str] = map[str, str]()
    meta.set("currency", "USD")
    meta.set("tier", "standard")
    let total: i64 = compute_order_total(3, 1500, 500)
    return OrderRecord {
        id: order_id,
        customer: "alice@example.com",
        qty: 3,
        unit_price_cents: 1500,
        total_cents: total,
        status: OrderStatus.Confirmed(total),
        meta: meta,
    }
}

pub fn dispatch_request(raw_req: str, service_name: str) -> str {
    let method = http_parse_method(raw_req)
    let path = http_parse_path(raw_req)
    let route_id = classify_route(method, path)
    let status = status_for_route(route_id)

    if route_id == 1 {
        return http_json(status, json_ok(service_name, "healthy"))
    }
    if route_id == 2 {
        return http_json(status, json_ok(service_name, "order-service-v1"))
    }
    if route_id == 3 {
        match http_route_param("/api/v1/orders/:id", path, "id") {
            Some(id) => {
                let rec = sample_order(id)
                return http_json(status, OrderRecord_to_json(rec))
            }
            None => return http_json(404, json_error(404, "order id missing")),
        }
    }
    if route_id == 4 {
        let body = extract_http_body(raw_req)
        match validate_and_build_order(body) {
            Ok(rec) => return http_json(status, OrderRecord_to_json(rec)),
            Err(reason) => return http_json(400, json_error(400, reason)),
        }
    }
    if route_id == 5 {
        return http_json(status, json_error(status, "invalid or unsafe path"))
    }
    if route_id == 6 {
        return http_json(status, json_error(status, "method not allowed"))
    }
    return http_json(status, json_error(status, "route not found"))
}

// ---------------------------------------------------------------------------
// Single-shot loopback HTTP server (requires Net.Listen capability)
// ---------------------------------------------------------------------------

pub fn serve_once(host: str, port: i64, timeout_ms: i64, service_name: str) -> res[str, str]
    uses [Net.Listen]
{
    if !is_valid_port(port) {
        return Err("port must be in 1024..=65535")
    }
    let listen_fd = tcp_listen_addr(host, port)
    if listen_fd < 0 {
        return Err("failed to bind listener socket")
    }
    let cli_fd = tcp_accept_timeout(listen_fd, timeout_ms)
    if cli_fd < 0 {
        tcp_close(listen_fd)
        return Err("accept timed out or failed")
    }
    let rc_to = http_set_sock_timeouts(cli_fd, timeout_ms, timeout_ms)
    if rc_to < 0 {
        tcp_close(cli_fd)
        tcp_close(listen_fd)
        return Err("failed to set socket timeouts")
    }
    let raw_req = reactor_recv_nb(cli_fd, 4096)
    let resp = dispatch_request(raw_req, service_name)
    let written = tcp_write_all_timeout(cli_fd, resp, timeout_ms)
    tcp_close(cli_fd)
    tcp_close(listen_fd)
    match written {
        Ok(n) => {
            if n < 0 {
                return Err("write failed")
            }
            return Ok(http_parse_path(raw_req))
        }
        Err(e) => return Err(e),
    }
    return Err("write failed")
}

// ---------------------------------------------------------------------------
// Built-in unit tests (run via `isurus test`)
// ---------------------------------------------------------------------------

pub fn test_contract_math() {
    assert(is_valid_port(18080))
    assert(!is_valid_port(80))
    assert(is_valid_qty(1))
    assert(!is_valid_qty(0))
    assert_eq(compute_order_total(3, 1500, 500), 4000)
    assert_eq(compute_order_total(1, 500, 999), 0)
    assert_eq(status_for_route(1), 200)
    assert_eq(status_for_route(4), 201)
    assert_eq(status_for_route(5), 400)
    assert_eq(status_for_route(6), 405)
    assert_eq(status_for_route(0), 404)
}

pub fn test_json_serde_roundtrip() {
    let rec = sample_order("ord-1001")
    let encoded = OrderRecord_to_json(rec)
    assert(str_contains(encoded, "\"id\":\"ord-1001\""))
    assert(str_contains(encoded, "\"total_cents\":4000"))
    match OrderRecord_from_json(encoded) {
        Ok(decoded) => {
            assert_str_eq(decoded.id, "ord-1001")
            assert_eq(decoded.total_cents, 4000)
            let reencoded = OrderRecord_to_json(decoded)
            assert_str_eq(reencoded, encoded)
        }
        Err(_e) => assert(false),
    }
}

pub fn test_http_dispatch_and_validation() {
    let svc = "isurus-order-service"
    let r_health = dispatch_request("GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", svc)
    assert(str_starts_with(r_health, "HTTP/1.1 200 OK"))

    let r_get = dispatch_request("GET /api/v1/orders/ord-42 HTTP/1.1\r\nHost: localhost\r\n\r\n", svc)
    assert(str_starts_with(r_get, "HTTP/1.1 200 OK"))
    assert(str_contains(r_get, "\"id\":\"ord-42\""))

    let body = "{\"id\":\"ord-99\",\"customer\":\"bob@example.com\",\"qty\":2,\"unit_price_cents\":2500,\"discount_cents\":1000}"
    let post_req = f"POST /api/v1/orders HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\r\n{body}"
    let r_post = dispatch_request(post_req, svc)
    assert(str_starts_with(r_post, "HTTP/1.1 201 Created"))
    assert(str_contains(r_post, "\"total_cents\":4000"))

    let bad_body = "{\"id\":\"ord-bad\",\"customer\":\"bob@example.com\",\"qty\":0,\"unit_price_cents\":2500}"
    let bad_post = f"POST /api/v1/orders HTTP/1.1\r\nHost: localhost\r\n\r\n{bad_body}"
    let r_bad_post = dispatch_request(bad_post, svc)
    assert(str_starts_with(r_bad_post, "HTTP/1.1 400 Bad Request"))

    let r_trav = dispatch_request("GET /api/v1/../etc/passwd HTTP/1.1\r\nHost: localhost\r\n\r\n", svc)
    assert(str_starts_with(r_trav, "HTTP/1.1 400 Bad Request"))

    let r_405 = dispatch_request("DELETE /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", svc)
    assert(str_starts_with(r_405, "HTTP/1.1 405 Method Not Allowed"))

    let r_404 = dispatch_request("GET /nope HTTP/1.1\r\nHost: localhost\r\n\r\n", svc)
    assert(str_starts_with(r_404, "HTTP/1.1 404 Not Found"))
}

// ---------------------------------------------------------------------------
// Entrypoint
// ---------------------------------------------------------------------------

pub fn main() -> i64
    uses [IO, Net.Listen, Env]
{
    let cfg = load_config()

    // Verify contract-checked pricing math
    let total = compute_order_total(3, 1500, 500)
    assert_eq(total, 4000)

    // Verify #[derive(Json)] round-trip
    let sample = sample_order("ord-1001")
    let encoded = OrderRecord_to_json(sample)
    match OrderRecord_from_json(encoded) {
        Ok(decoded) => {
            assert_str_eq(decoded.id, "ord-1001")
            assert_eq(decoded.total_cents, 4000)
        }
        Err(err) => {
            print(f"isurus_fullstack_app: json roundtrip failed: {err}")
            return 1
        }
    }

    // Verify HTTP route dispatch & validation
    let r_health = dispatch_request("GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", cfg.service_name)
    let r_order = dispatch_request("GET /api/v1/orders/ord-42 HTTP/1.1\r\nHost: localhost\r\n\r\n", cfg.service_name)
    let post_body = "{\"id\":\"ord-99\",\"customer\":\"bob@example.com\",\"qty\":2,\"unit_price_cents\":2500,\"discount_cents\":1000}"
    let r_create = dispatch_request(
        f"POST /api/v1/orders HTTP/1.1\r\nHost: localhost\r\n\r\n{post_body}",
        cfg.service_name,
    )
    let r_bad = dispatch_request("GET /api/v1/../etc/passwd HTTP/1.1\r\nHost: localhost\r\n\r\n", cfg.service_name)
    let r_405 = dispatch_request("POST /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", cfg.service_name)
    let r_404 = dispatch_request("GET /missing HTTP/1.1\r\nHost: localhost\r\n\r\n", cfg.service_name)

    assert(str_starts_with(r_health, "HTTP/1.1 200 OK"))
    assert(str_starts_with(r_order, "HTTP/1.1 200 OK"))
    assert(str_contains(r_order, "\"id\":\"ord-42\""))
    assert(str_starts_with(r_create, "HTTP/1.1 201 Created"))
    assert(str_contains(r_create, "\"total_cents\":4000"))
    assert(str_starts_with(r_bad, "HTTP/1.1 400 Bad Request"))
    assert(str_starts_with(r_405, "HTTP/1.1 405 Method Not Allowed"))
    assert(str_starts_with(r_404, "HTTP/1.1 404 Not Found"))

    // Verify ephemeral loopback bind under Net.Listen capability
    let fd = tcp_listen_addr(cfg.host, 0)
    if fd >= 0 {
        let bound_port = tcp_listen_port(fd)
        tcp_close(fd)
        print(f"isurus_fullstack_app: loopback bind ok on {cfg.host}:{bound_port}")
    } else {
        print("isurus_fullstack_app: loopback bind skipped")
    }

    print(f"isurus_fullstack_app: json={encoded}")
    print("isurus_fullstack_app: all checks passed")
    return 0
}
