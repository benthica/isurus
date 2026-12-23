mod test_obs_log

import lib

pub fn test_log_entry_and_escaping() -> bool {
    let line = log_entry(1700000000123, "DEBUG", "api\"svc", "line1\nline2\\t\"ok\"\t!")
    if !json_is_valid(line) {
        return false
    }
    let ts_ok = match json_get_i64(line, "ts_ms") {
        Some(n) => n == 1700000000123,
        None => false,
    }
    let lvl_ok = match json_get_str(line, "level") {
        Some(s) => str_eq(s, "DEBUG"),
        None => false,
    }
    let svc_ok = match json_get_str(line, "service") {
        Some(s) => str_eq(s, "api\"svc"),
        None => false,
    }
    let msg_ok = match json_get_str(line, "msg") {
        Some(s) => str_eq(s, "line1\nline2\\t\"ok\"\t!"),
        None => false,
    }
    let expected = "{\"ts_ms\":1700000000123,\"level\":\"DEBUG\",\"service\":\"api\\\"svc\",\"msg\":\"line1\\nline2\\\\t\\\"ok\\\"\\t!\"}"
    return ts_ok && lvl_ok && svc_ok && msg_ok && str_eq(line, expected)
}

pub fn test_log_levels() -> bool {
    let i_line = log_info(10, "auth", "started")
    let w_line = log_warn(20, "auth", "slow")
    let e_line = log_error(30, "auth", "failed")
    if !json_is_valid(i_line) || !json_is_valid(w_line) || !json_is_valid(e_line) {
        return false
    }
    let i_ok = match json_get_str(i_line, "level") {
        Some(s) => str_eq(s, "INFO"),
        None => false,
    }
    let w_ok = match json_get_str(w_line, "level") {
        Some(s) => str_eq(s, "WARN"),
        None => false,
    }
    let e_ok = match json_get_str(e_line, "level") {
        Some(s) => str_eq(s, "ERROR"),
        None => false,
    }
    return i_ok && w_ok && e_ok
}

pub fn test_log_http_request() -> bool {
    let ok_line = log_http_request(100, "gateway", "GET", "/v1/items?a=\"1\"", 200, 12)
    let warn_line = log_http_request(101, "gateway", "POST", "/v1/items", 404, 5)
    let err_line = log_http_request(102, "gateway", "GET", "/v1/fail", 503, 250)
    if !json_is_valid(ok_line) || !json_is_valid(warn_line) || !json_is_valid(err_line) {
        return false
    }
    let ok_lvl = match json_get_str(ok_line, "level") {
        Some(s) => str_eq(s, "INFO"),
        None => false,
    }
    let ok_path = match json_get_str(ok_line, "path") {
        Some(s) => str_eq(s, "/v1/items?a=\"1\""),
        None => false,
    }
    let ok_status = match json_get_i64(ok_line, "status") {
        Some(n) => n == 200,
        None => false,
    }
    let ok_latency = match json_get_i64(ok_line, "latency_ms") {
        Some(n) => n == 12,
        None => false,
    }
    let warn_lvl = match json_get_str(warn_line, "level") {
        Some(s) => str_eq(s, "WARN"),
        None => false,
    }
    let err_lvl = match json_get_str(err_line, "level") {
        Some(s) => str_eq(s, "ERROR"),
        None => false,
    }
    return ok_lvl && ok_path && ok_status && ok_latency && warn_lvl && err_lvl
}

pub fn test_prom_help_type_and_escaping() -> bool {
    let hdr = prom_help_type("http_requests_total", "Total HTTP requests\\count\nby status", "counter")
    let expected = "# HELP http_requests_total Total HTTP requests\\\\count\\nby status\n# TYPE http_requests_total counter"
    return str_eq(hdr, expected)
}

pub fn test_prom_counter_and_gauge_lines() -> bool {
    let c_plain = prom_counter_line("http_requests_total", "", 42)
    let c_labeled = prom_counter_line("http_requests_total", "method=\"GET\",status=\"200\"", 7)
    let lbl = prom_label("path", "/a\"b\\c\nd")
    let g_plain = prom_gauge_line("active_conns", "", 0)
    let g_labeled = prom_gauge_line("active_conns", lbl, -3)
    return str_eq(c_plain, "http_requests_total 42")
        && str_eq(c_labeled, "http_requests_total{method=\"GET\",status=\"200\"} 7")
        && str_eq(lbl, "path=\"/a\\\"b\\\\c\\nd\"")
        && str_eq(g_plain, "active_conns 0")
        && str_eq(g_labeled, "active_conns{path=\"/a\\\"b\\\\c\\nd\"} -3")
}
