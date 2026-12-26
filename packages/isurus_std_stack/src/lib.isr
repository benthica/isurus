mod isurus_std_stack

// Isurus Unified Standard-Stack Ergonomic Facade (`isurus_std_stack`)
//
// Zero-capability (`allow = []`) pure Isurus facade mirroring the flat C99
// runtime bridge (`runtime/isurus_isr_bridge.h`, 54-module `isurus_stack.h`):
//   - HTTP API responses (`#[derive(Json)]`, path-safe route matching)
//   - TLS config validation (min version, PEM pair markers, ALPN guard)
//   - KV RESP3 command building (GET, SET, SET PX with CRLF rejection)
//   - Search query normalization (trim, collapse whitespace, lowercase ASCII)
//   - Ledger transfers (banker's rounding fee + balance-conservation contracts)
//   - Built-in `test_*` unit tests runnable via `isurus test`

// ---------------------------------------------------------------------------
// 1. Typed Facade Models (`#[derive(Json)]`)
// ---------------------------------------------------------------------------

#[derive(Json)]
pub struct ApiResponse {
    status: i64,
    content_type: str,
    body: str,
    ok: bool,
}

#[derive(Json)]
pub struct TlsConfig {
    cert_pem: str,
    key_pem: str,
    min_version: str,
    alpn_h2: bool,
}

#[derive(Json)]
pub struct LedgerTransfer {
    reference: str,
    currency: str,
    gross_minor: i64,
    fee_bps: i64,
    fee_minor: i64,
    net_minor: i64,
}

// ---------------------------------------------------------------------------
// Internal pure helpers
// ---------------------------------------------------------------------------

fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

fn is_unsafe_path(path: str) -> bool
    uses []
{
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
    if str_contains(path, "%00") || has_crlf(path) {
        return true
    }
    return false
}

fn ascii_lower_char(ch: str) -> str
    uses []
{
    if str_eq(ch, "A") { return "a" }
    if str_eq(ch, "B") { return "b" }
    if str_eq(ch, "C") { return "c" }
    if str_eq(ch, "D") { return "d" }
    if str_eq(ch, "E") { return "e" }
    if str_eq(ch, "F") { return "f" }
    if str_eq(ch, "G") { return "g" }
    if str_eq(ch, "H") { return "h" }
    if str_eq(ch, "I") { return "i" }
    if str_eq(ch, "J") { return "j" }
    if str_eq(ch, "K") { return "k" }
    if str_eq(ch, "L") { return "l" }
    if str_eq(ch, "M") { return "m" }
    if str_eq(ch, "N") { return "n" }
    if str_eq(ch, "O") { return "o" }
    if str_eq(ch, "P") { return "p" }
    if str_eq(ch, "Q") { return "q" }
    if str_eq(ch, "R") { return "r" }
    if str_eq(ch, "S") { return "s" }
    if str_eq(ch, "T") { return "t" }
    if str_eq(ch, "U") { return "u" }
    if str_eq(ch, "V") { return "v" }
    if str_eq(ch, "W") { return "w" }
    if str_eq(ch, "X") { return "x" }
    if str_eq(ch, "Y") { return "y" }
    if str_eq(ch, "Z") { return "z" }
    return ch
}

fn is_ws(ch: str) -> bool
    uses []
{
    return str_eq(ch, " ") || str_eq(ch, "\t") || str_eq(ch, "\r") || str_eq(ch, "\n")
}

// ---------------------------------------------------------------------------
// 2. HTTP API Response & Route Helpers
// ---------------------------------------------------------------------------

#[no_heap]
pub fn is_success_status(status: i64) -> bool
    uses []
    pre status >= 100 && status <= 599
    post (ok) => ok == (status >= 200 && status < 300)
{
    return status >= 200 && status < 300
}

pub fn api_ok(status: i64, json_body: str) -> res[ApiResponse, str]
    uses []
{
    if status < 200 || status >= 300 {
        return Err("api_ok requires a 2xx status code")
    }
    return Ok(ApiResponse {
        status: status,
        content_type: "application/json; charset=utf-8",
        body: json_body,
        ok: true,
    })
}

pub fn api_error(status: i64, title: str, detail: str, instance: str) -> res[ApiResponse, str]
    uses []
{
    if status < 400 || status > 599 {
        return Err("api_error requires a 4xx or 5xx status code")
    }
    let e_title = json_escape(title)
    let e_detail = json_escape(detail)
    let e_instance = json_escape(instance)
    let body = f"{{\"type\":\"about:blank\",\"title\":\"{e_title}\",\"status\":{status},\"detail\":\"{e_detail}\",\"instance\":\"{e_instance}\"}}"
    return Ok(ApiResponse {
        status: status,
        content_type: "application/problem+json",
        body: body,
        ok: false,
    })
}

pub fn api_route_matches(pattern: str, path: str) -> bool
    uses []
{
    if !str_starts_with(pattern, "/") || is_unsafe_path(path) {
        return false
    }
    return http_route_match(pattern, path)
}

pub fn api_route_param(pattern: str, path: str, name: str) -> opt[str]
    uses []
{
    if !str_starts_with(pattern, "/") || is_unsafe_path(path) {
        return None
    }
    return http_route_param(pattern, path, name)
}

// ---------------------------------------------------------------------------
// 3. TLS Config Validation
// ---------------------------------------------------------------------------

fn has_pem_pair_markers(pem: str, begin_marker: str, end_marker: str) -> bool
    uses []
{
    return str_contains(pem, begin_marker) && str_contains(pem, end_marker)
}

pub fn validate_tls_config(cfg: TlsConfig) -> res[str, str]
    uses []
{
    if !str_eq(cfg.min_version, "1.2") && !str_eq(cfg.min_version, "1.3") {
        return Err("min_version must be 1.2 or 1.3")
    }
    if str_len(str_trim(cfg.cert_pem)) == 0 {
        return Err("cert_pem must not be empty")
    }
    if str_len(str_trim(cfg.key_pem)) == 0 {
        return Err("key_pem must not be empty")
    }
    if !has_pem_pair_markers(cfg.cert_pem, "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----") {
        return Err("cert_pem missing CERTIFICATE PEM markers")
    }
    let pkcs8 = has_pem_pair_markers(cfg.key_pem, "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----")
    let rsa = has_pem_pair_markers(cfg.key_pem, "-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----")
    let ec = has_pem_pair_markers(cfg.key_pem, "-----BEGIN EC PRIVATE KEY-----", "-----END EC PRIVATE KEY-----")
    if !pkcs8 && !rsa && !ec {
        return Err("key_pem missing PRIVATE KEY PEM markers")
    }
    if cfg.alpn_h2 {
        return Ok(f"tls-{cfg.min_version}+h2")
    }
    return Ok(f"tls-{cfg.min_version}+http/1.1")
}

// ---------------------------------------------------------------------------
// 4. KV RESP3 Command Building
// ---------------------------------------------------------------------------

fn resp3_bulk(value: str) -> str
    uses []
{
    let n: i64 = str_len(value)
    return f"${n}\r\n{value}\r\n"
}

pub fn kv_cmd_get(key: str) -> res[str, str]
    uses []
{
    if str_len(key) == 0 {
        return Err("key must not be empty")
    }
    if has_crlf(key) {
        return Err("key must not contain CR/LF")
    }
    let c = resp3_bulk("GET")
    let k = resp3_bulk(key)
    return Ok(f"*2\r\n{c}{k}")
}

pub fn kv_cmd_set(key: str, value: str) -> res[str, str]
    uses []
{
    if str_len(key) == 0 {
        return Err("key must not be empty")
    }
    if has_crlf(key) {
        return Err("key must not contain CR/LF")
    }
    let c = resp3_bulk("SET")
    let k = resp3_bulk(key)
    let v = resp3_bulk(value)
    return Ok(f"*3\r\n{c}{k}{v}")
}

pub fn kv_cmd_set_px(key: str, value: str, ttl_ms: i64) -> res[str, str]
    uses []
{
    if ttl_ms <= 0 {
        return Err("ttl_ms must be positive")
    }
    if str_len(key) == 0 {
        return Err("key must not be empty")
    }
    if has_crlf(key) {
        return Err("key must not contain CR/LF")
    }
    let c = resp3_bulk("SET")
    let k = resp3_bulk(key)
    let v = resp3_bulk(value)
    let px = resp3_bulk("PX")
    let t = resp3_bulk(f"{ttl_ms}")
    return Ok(f"*5\r\n{c}{k}{v}{px}{t}")
}

// ---------------------------------------------------------------------------
// 5. Search Query Normalization
// ---------------------------------------------------------------------------

pub fn normalize_search_query(raw: str) -> str
    uses []
{
    let n: i64 = str_len(raw)
    let mut out: str = ""
    let mut in_ws: bool = true
    let mut i: i64 = 0
    while i < n {
        let ch: str = str_slice(raw, i, i + 1)
        if is_ws(ch) {
            if !in_ws {
                out = str_concat(out, " ")
                in_ws = true
            }
        } else {
            out = str_concat(out, ascii_lower_char(ch))
            in_ws = false
        }
        i = i + 1
    }
    return str_trim(out)
}

pub fn search_query_terms(raw: str) -> vec[str]
    uses []
{
    let norm = normalize_search_query(raw)
    let mut terms = vec[str]()
    if str_len(norm) == 0 {
        return terms
    }
    let parts = str_split(norm, " ")
    let mut i: i64 = 0
    while i < parts.len() {
        match parts.get(i) {
            Some(tok) => {
                if str_len(tok) > 0 {
                    terms.push(tok)
                }
            }
            None => {}
        }
        i = i + 1
    }
    return terms
}

// ---------------------------------------------------------------------------
// 6. Double-Entry Ledger Transfer & Banker's-Rounding Fee Helpers
// ---------------------------------------------------------------------------

#[no_heap]
pub fn bankers_round_div(num: i64, denom: i64) -> i64
    uses []
    pre num >= 0
    pre denom > 0
    post (r) => r >= 0
{
    let q: i64 = num / denom
    let rem: i64 = num % denom
    let twice_rem: i64 = rem * 2
    if twice_rem > denom {
        return q + 1
    }
    if twice_rem < denom {
        return q
    }
    if (q % 2) != 0 {
        return q + 1
    }
    return q
}

#[no_heap]
pub fn compute_fee_bps_bankers(amount_minor: i64, fee_bps: i64) -> i64
    uses []
    pre amount_minor >= 0 && amount_minor <= 100000000000
    pre fee_bps >= 0 && fee_bps <= 10000
    post (fee) => fee >= 0 && fee <= amount_minor
{
    let fee: i64 = bankers_round_div(amount_minor * fee_bps, 10000)
    if fee > amount_minor {
        return amount_minor
    }
    return fee
}

#[no_heap]
pub fn ledger_net_after_fee(gross_minor: i64, fee_minor: i64) -> i64
    uses []
    pre gross_minor >= 0
    pre fee_minor >= 0 && fee_minor <= gross_minor
    post (net) => net >= 0 && net + fee_minor == gross_minor
{
    return gross_minor - fee_minor
}

pub fn plan_ledger_transfer(
    reference: str,
    currency: str,
    gross_minor: i64,
    fee_bps: i64,
) -> res[LedgerTransfer, str]
    uses []
{
    if str_len(str_trim(reference)) == 0 {
        return Err("reference must not be empty")
    }
    if str_len(currency) != 3 {
        return Err("currency must be a 3-letter ISO code")
    }
    if gross_minor < 0 || gross_minor > 100000000000 {
        return Err("gross_minor out of bounds")
    }
    if fee_bps < 0 || fee_bps > 10000 {
        return Err("fee_bps must be in 0..=10000")
    }
    let fee = compute_fee_bps_bankers(gross_minor, fee_bps)
    let net = ledger_net_after_fee(gross_minor, fee)
    return Ok(LedgerTransfer {
        reference: reference,
        currency: currency,
        gross_minor: gross_minor,
        fee_bps: fee_bps,
        fee_minor: fee,
        net_minor: net,
    })
}

// ---------------------------------------------------------------------------
// 7. Built-in Unit Tests (`isurus test`)
// ---------------------------------------------------------------------------

pub fn test_http_api_responses_and_routes() {
    assert(is_success_status(200))
    assert(!is_success_status(404))

    match api_ok(200, "{\"ok\":true}") {
        Ok(resp) => {
            assert_eq(resp.status, 200)
            assert(resp.ok)
            assert_str_eq(resp.content_type, "application/json; charset=utf-8")
            let encoded = ApiResponse_to_json(resp)
            assert(str_contains(encoded, "\"status\":200"))
        }
        Err(_e) => assert(false),
    }

    match api_error(404, "Not Found", "missing item", "/v1/items/9") {
        Ok(resp) => {
            assert_eq(resp.status, 404)
            assert(!resp.ok)
            assert_str_eq(resp.content_type, "application/problem+json")
            assert(str_contains(resp.body, "\"title\":\"Not Found\""))
        }
        Err(_e) => assert(false),
    }

    assert(api_route_matches("/v1/items/:id", "/v1/items/42"))
    assert(!api_route_matches("/v1/items/:id", "/v1/items/../secret"))
    match api_route_param("/v1/items/:id", "/v1/items/42", "id") {
        Some(v) => assert_str_eq(v, "42"),
        None => assert(false),
    }
}

pub fn test_tls_config_validation() {
    let good = TlsConfig {
        cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        key_pem: "-----BEGIN PRIVATE KEY-----\nMIGH\n-----END PRIVATE KEY-----\n",
        min_version: "1.3",
        alpn_h2: true,
    }
    match validate_tls_config(good) {
        Ok(profile) => assert_str_eq(profile, "tls-1.3+h2"),
        Err(_e) => assert(false),
    }

    let bad_ver = TlsConfig {
        cert_pem: good.cert_pem,
        key_pem: good.key_pem,
        min_version: "1.1",
        alpn_h2: false,
    }
    match validate_tls_config(bad_ver) {
        Ok(_p) => assert(false),
        Err(_e) => assert(true),
    }

    let bad_pem = TlsConfig {
        cert_pem: "not-a-cert",
        key_pem: good.key_pem,
        min_version: "1.2",
        alpn_h2: false,
    }
    match validate_tls_config(bad_pem) {
        Ok(_p) => assert(false),
        Err(_e) => assert(true),
    }
}

pub fn test_kv_resp3_command_builders() {
    match kv_cmd_get("acct:1") {
        Ok(f) => assert_str_eq(f, "*2\r\n$3\r\nGET\r\n$6\r\nacct:1\r\n"),
        Err(_e) => assert(false),
    }
    match kv_cmd_set("acct:1", "1000") {
        Ok(f) => assert_str_eq(f, "*3\r\n$3\r\nSET\r\n$6\r\nacct:1\r\n$4\r\n1000\r\n"),
        Err(_e) => assert(false),
    }
    match kv_cmd_set_px("sess:9", "ok", 5000) {
        Ok(f) => assert_str_eq(f, "*5\r\n$3\r\nSET\r\n$6\r\nsess:9\r\n$2\r\nok\r\n$2\r\nPX\r\n$4\r\n5000\r\n"),
        Err(_e) => assert(false),
    }
    match kv_cmd_get("bad\r\nkey") {
        Ok(_f) => assert(false),
        Err(_e) => assert(true),
    }
    match kv_cmd_set_px("sess:9", "ok", 0) {
        Ok(_f) => assert(false),
        Err(_e) => assert(true),
    }
}

pub fn test_search_query_normalization() {
    assert_str_eq(normalize_search_query("  Isurus   C99\tSDK\n"), "isurus c99 sdk")
    assert_str_eq(normalize_search_query("   \t\n  "), "")
    let terms = search_query_terms("  Native  Runtime\tBridge ")
    assert_eq(terms.len(), 3)
    match terms.get(0) {
        Some(t) => assert_str_eq(t, "native"),
        None => assert(false),
    }
    match terms.get(2) {
        Some(t) => assert_str_eq(t, "bridge"),
        None => assert(false),
    }
}

pub fn test_ledger_transfer_bankers_rounding() {
    assert_eq(compute_fee_bps_bankers(100, 50), 0)
    assert_eq(compute_fee_bps_bankers(300, 50), 2)
    assert_eq(compute_fee_bps_bankers(500, 50), 2)
    assert_eq(compute_fee_bps_bankers(700, 50), 4)

    match plan_ledger_transfer("tx-1001", "USD", 1000, 250) {
        Ok(tx) => {
            assert_eq(tx.gross_minor, 1000)
            assert_eq(tx.fee_minor, 25)
            assert_eq(tx.net_minor, 975)
            assert_eq(tx.fee_minor + tx.net_minor, tx.gross_minor)
            let encoded = LedgerTransfer_to_json(tx)
            assert(str_contains(encoded, "\"fee_minor\":25"))
            assert(str_contains(encoded, "\"net_minor\":975"))
        }
        Err(_e) => assert(false),
    }

    match plan_ledger_transfer("tx-bad", "US", 1000, 250) {
        Ok(_tx) => assert(false),
        Err(_e) => assert(true),
    }
}

pub fn test_json_serde_roundtrip() {
    let tx = LedgerTransfer {
        reference: "tx-roundtrip",
        currency: "THB",
        gross_minor: 50000,
        fee_bps: 150,
        fee_minor: 750,
        net_minor: 49250,
    }
    let json = LedgerTransfer_to_json(tx)
    match LedgerTransfer_from_json(json) {
        Ok(decoded) => {
            assert_str_eq(decoded.reference, "tx-roundtrip")
            assert_str_eq(decoded.currency, "THB")
            assert_eq(decoded.fee_minor, 750)
            assert_eq(decoded.net_minor, 49250)
        }
        Err(_e) => assert(false),
    }
}
