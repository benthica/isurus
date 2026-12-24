mod test_service
import service

pub fn test_health_endpoint() -> bool {
    let s0 = service_state_new("api-service-kit", "secret-123", 2, 1000)
    let res = handle_request("GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n", s0, 1000)
    return res.status == 200 && str_starts_with(res.response, "HTTP/1.1 200 OK") && str_contains(res.response, "\"status\":\"ok\"") && str_contains(res.response, "X-Content-Type-Options: nosniff") && json_is_valid(res.log_line)
}

pub fn test_metrics_endpoint() -> bool {
    let s0 = service_state_new("api-service-kit", "secret-123", 2, 1000)
    let r1 = handle_request("GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n", s0, 1000)
    let r2 = handle_request("GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n", r1.state, 1010)
    return r2.status == 200 && str_starts_with(r2.response, "HTTP/1.1 200 OK") && str_contains(r2.response, "# TYPE http_requests_total counter") && str_contains(r2.response, "http_requests_total{service=\"api-service-kit\"} 2")
}

pub fn test_openapi_endpoint() -> bool {
    let s0 = service_state_new("api-service-kit", "secret-123", 2, 1000)
    let res = handle_request("GET /openapi.json HTTP/1.1\r\nHost: localhost\r\n\r\n", s0, 1000)
    return res.status == 200 && str_starts_with(res.response, "HTTP/1.1 200 OK") && str_contains(res.response, "\"openapi\":\"3.1.0\"") && str_contains(res.response, "\"/v1/items\"") && json_is_valid(openapi_json("api-service-kit"))
}

pub fn test_items_unauthorized() -> bool {
    let s0 = service_state_new("api-service-kit", "secret-123", 2, 1000)
    let missing = handle_request("GET /v1/items HTTP/1.1\r\nHost: localhost\r\n\r\n", s0, 1000)
    let wrong = handle_request("GET /v1/items HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong-token\r\n\r\n", missing.state, 1010)
    return missing.status == 401 && str_starts_with(missing.response, "HTTP/1.1 401 Unauthorized") && wrong.status == 401 && str_contains(wrong.log_line, "\"level\":\"WARN\"")
}

pub fn test_items_authorized_and_rate_limit() -> bool {
    let s0 = service_state_new("api-service-kit", "secret-123", 2, 1000)
    let req = "GET /v1/items HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-123\r\n\r\n"
    let r1 = handle_request(req, s0, 5000)
    let r2 = handle_request(req, r1.state, 5200)
    let r3 = handle_request(req, r2.state, 5999)
    let r4 = handle_request(req, r3.state, 6000)
    return r1.status == 200 && str_contains(r1.response, "\"items\"") && r2.status == 200 && r3.status == 429 && str_contains(r3.response, "rate_limited") && r4.status == 200
}

pub fn test_items_traversal_blocked() -> bool {
    let s0 = service_state_new("api-service-kit", "secret-123", 2, 1000)
    let r1 = handle_request("GET /v1/items/../etc/passwd HTTP/1.1\r\nHost: localhost\r\n\r\n", s0, 1000)
    let r2 = handle_request("GET /v1/items/%2e%2e/secret HTTP/1.1\r\nHost: localhost\r\n\r\n", r1.state, 1010)
    return r1.status == 400 && str_starts_with(r1.response, "HTTP/1.1 400 Bad Request") && r2.status == 400 && str_contains(r2.response, "invalid_path")
}

pub fn test_unknown_route_404() -> bool {
    let s0 = service_state_new("api-service-kit", "secret-123", 2, 1000)
    let res = handle_request("GET /does-not-exist HTTP/1.1\r\nHost: localhost\r\n\r\n", s0, 1000)
    return res.status == 404 && str_starts_with(res.response, "HTTP/1.1 404 Not Found") && str_contains(res.response, "not_found")
}

pub fn test_env_config_validated_state() -> bool {
    match validate_config("127.0.0.1", "8080", "postgres://app:secret@localhost:5432/kit", "  trimmed-token  ", "INFO") {
        Ok(cfg) => {
            let st = service_state_from_config(cfg, "api-service-kit", 2, 1000)
            return str_eq(st.config.api_token, "trimmed-token") && str_eq(st.config.service_name, "api-service-kit") && st.rate_window.max_requests == 2 && st.rate_window.window_ms == 1000
        }
        Err(_) => return false,
    }
}
