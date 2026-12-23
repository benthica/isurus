mod test_http_problem

import lib

pub fn test_content_type_and_defaults() -> bool {
    let ct_ok = str_eq(content_type_problem_json(), "application/problem+json")
    let def_ok = str_eq(default_type_uri(), "about:blank")
    let p = problem_new("", "", 404, "", "")
    return ct_ok
        && def_ok
        && str_eq(p.type_uri, "about:blank")
        && str_eq(p.title, "Not Found")
        && p.status == 404
        && str_eq(p.detail, "")
        && str_eq(p.instance, "")
}

pub fn test_all_status_helpers() -> bool {
    let p400 = bad_request("missing field")
    let p401 = unauthorized("invalid token")
    let p403 = forbidden("access denied")
    let p404 = not_found("resource missing")
    let p409 = conflict("duplicate key")
    let p422 = unprocessable_entity("validation failed")
    let p429 = too_many_requests("rate limit exceeded")
    let p500 = internal_server_error("unexpected failure")
    let p503 = service_unavailable("maintenance")

    return p400.status == 400 && str_eq(p400.title, "Bad Request")
        && p401.status == 401 && str_eq(p401.title, "Unauthorized")
        && p403.status == 403 && str_eq(p403.title, "Forbidden")
        && p404.status == 404 && str_eq(p404.title, "Not Found")
        && p409.status == 409 && str_eq(p409.title, "Conflict")
        && p422.status == 422 && str_eq(p422.title, "Unprocessable Content")
        && p429.status == 429 && str_eq(p429.title, "Too Many Requests")
        && p500.status == 500 && str_eq(p500.title, "Internal Server Error")
        && p503.status == 503 && str_eq(p503.title, "Service Unavailable")
        && str_eq(status_title(418), "HTTP Error")
}

pub fn test_builder_chaining() -> bool {
    let p0 = not_found("user missing")
    let p1 = with_type_uri(p0, "https://example.com/probs/not-found")
    let p2 = with_detail(p1, "User 42 does not exist")
    let p3 = with_instance(p2, "/users/42")
    let p_reset = with_type_uri(p3, "")
    return str_eq(p3.type_uri, "https://example.com/probs/not-found")
        && str_eq(p3.title, "Not Found")
        && p3.status == 404
        && str_eq(p3.detail, "User 42 does not exist")
        && str_eq(p3.instance, "/users/42")
        && str_eq(p_reset.type_uri, "about:blank")
}

pub fn test_status_classification() -> bool {
    return is_client_error(400)
        && is_client_error(404)
        && is_client_error(499)
        && !is_client_error(399)
        && !is_client_error(500)
        && is_server_error(500)
        && is_server_error(503)
        && is_server_error(599)
        && !is_server_error(499)
        && !is_server_error(600)
}

pub fn test_escape_json_quotes_backslash_crlf_and_controls() -> bool {
    let q_ok = str_eq(escape_json("say \"hi\""), "say \\\"hi\\\"")
    let bs_ok = str_eq(escape_json("a\\b"), "a\\\\b")
    let crlf_ok = str_eq(escape_json("line1\r\nline2"), "line1\\r\\nline2")
    let tab_ok = str_eq(escape_json("a\tb"), "a\\tb")
    let ctrl_ok = str_eq(escape_json("x\x01y"), "x\\u0001y")
    let quoted_ok = str_eq(json_quote("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"")
    return q_ok && bs_ok && crlf_ok && tab_ok && ctrl_ok && quoted_ok
}

pub fn test_to_json_minimal_and_full() -> bool {
    let minimal = problem_new("about:blank", "Not Found", 404, "", "")
    let min_json = to_json(minimal)
    let expected_min = "{\"type\":\"about:blank\",\"title\":\"Not Found\",\"status\":404}"

    let full = problem_new(
        "https://example.com/probs/out-of-credit",
        "You do not have enough credit.",
        403,
        "Your balance is \"30\", need 50\nSee C:\\docs",
        "/account/12345/msgs/abc",
    )
    let full_json = to_json(full)
    let expected_full = "{\"type\":\"https://example.com/probs/out-of-credit\",\"title\":\"You do not have enough credit.\",\"status\":403,\"detail\":\"Your balance is \\\"30\\\", need 50\\nSee C:\\\\docs\",\"instance\":\"/account/12345/msgs/abc\"}"

    return str_eq(min_json, expected_min)
        && json_is_valid(min_json)
        && str_eq(full_json, expected_full)
        && json_is_valid(full_json)
}

pub fn test_to_json_control_char_validity() -> bool {
    let p = bad_request("bad\r\nheader\tvalue\x07!")
    let j = to_json(p)
    return json_is_valid(j)
        && str_contains(j, "\\r\\n")
        && str_contains(j, "\\t")
        && str_contains(j, "\\u0007")
}

pub fn test_to_http_response_format() -> bool {
    let p = not_found("item 7 missing")
    let resp = to_http_response(p)
    let body = to_json(p)
    let expected_len = i64_to_str(str_len(body))
    return str_contains(resp, "HTTP/1.1 404 Not Found\r\n")
        && str_contains(resp, "Content-Type: application/problem+json\r\n")
        && str_contains(resp, str_concat("Content-Length: ", expected_len))
        && str_contains(resp, str_concat("\r\n\r\n", body))
}
