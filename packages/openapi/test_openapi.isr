mod test_openapi

import lib

pub fn test_single_endpoint_openapi_31() -> bool {
    let endpoints = [
        openapi_endpoint("GET", "/health", "Health check", 200, "OK"),
    ]
    let doc = openapi_doc("Demo API", "1.0.0", endpoints)
    if !json_is_valid(doc) {
        return false
    }
    let expected = "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"Demo API\",\"version\":\"1.0.0\"},\"paths\":{\"/health\":{\"get\":{\"summary\":\"Health check\",\"responses\":{\"200\":{\"description\":\"OK\"}}}}}}"
    return str_eq(doc, expected)
}

pub fn test_escaping_title_summary_and_desc() -> bool {
    let endpoints = [
        openapi_endpoint("POST", "/items", "Create \"quoted\" item\\n", 201, "Created \"ok\""),
    ]
    let doc = openapi_doc("Orders \"v1\" API", "2.0.0", endpoints)
    if !json_is_valid(doc) {
        return false
    }
    let has_ver = str_contains(doc, "\"openapi\":\"3.1.0\"")
    let has_title = str_contains(doc, "\"title\":\"Orders \\\"v1\\\" API\"")
    let has_summary = str_contains(doc, "\"summary\":\"Create \\\"quoted\\\" item\\\\n\"")
    let has_desc = str_contains(doc, "\"description\":\"Created \\\"ok\\\"\"")
    let esc_ok = str_eq(openapi_escape_json("a\"b\\c\nd"), "a\\\"b\\\\c\\nd")
    return has_ver && has_title && has_summary && has_desc && esc_ok
}

pub fn test_multiple_endpoints_and_grouping() -> bool {
    let endpoints = [
        openapi_endpoint("GET", "/users", "List users", 200, "User list"),
        openapi_endpoint("POST", "/users", "Create user", 201, "User created"),
        openapi_endpoint("DELETE", "/users/{id}", "Delete user", 204, "No content"),
    ]
    let doc = openapi_doc("Users Service", "0.3.0", endpoints)
    if !json_is_valid(doc) {
        return false
    }
    let expected = "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"Users Service\",\"version\":\"0.3.0\"},\"paths\":{\"/users\":{\"get\":{\"summary\":\"List users\",\"responses\":{\"200\":{\"description\":\"User list\"}}},\"post\":{\"summary\":\"Create user\",\"responses\":{\"201\":{\"description\":\"User created\"}}}},\"/users/{id}\":{\"delete\":{\"summary\":\"Delete user\",\"responses\":{\"204\":{\"description\":\"No content\"}}}}}}"
    return str_eq(doc, expected)
}

pub fn test_empty_endpoints_and_info_struct() -> bool {
    let info = OpenApiInfo { title: "Empty API", version: "0.0.1" }
    let empty: vec[OpenApiEndpoint] = []
    let doc = openapi_doc_from_info(info, empty)
    if !json_is_valid(doc) {
        return false
    }
    let expected = "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"Empty API\",\"version\":\"0.0.1\"},\"paths\":{}}"
    return str_eq(doc, expected)
}
