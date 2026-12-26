mod test_openapi_spec
import lib

pub fn test_normalize_path_and_extract_params() -> bool {
    let p1 = normalize_openapi_path("/users/:id/posts/:post_id")
    let p2 = normalize_openapi_path("/health/")
    let p3 = normalize_openapi_path("")
    let params_colon = extract_path_params("/users/:id/posts/:post_id")
    let params_brace = extract_path_params("/orgs/{org_id}/repos/{repo}")
    let params_none = extract_path_params("/health")
    return str_eq(p1, "/users/{id}/posts/{post_id}") && str_eq(p2, "/health") && str_eq(p3, "/") && params_colon.len() == 2 && str_eq(params_colon[0], "id") && str_eq(params_colon[1], "post_id") && params_brace.len() == 2 && str_eq(params_brace[0], "org_id") && str_eq(params_brace[1], "repo") && params_none.len() == 0
}

pub fn test_encode_openapi_json_basic_and_bearer_auth() -> bool {
    let info = openapi_info("Orders API", "1.2.0", "Production orders service", "https://api.example.com")
    let routes = [openapi_route("GET", "/health", "Health check", "getHealth", "ops", false, false, 200, "OK"), openapi_route("GET", "/orders/:id", "Get order", "getOrder", "orders", true, true, 200, "Order found"), openapi_route("DELETE", "/orders/:id", "Delete order", "deleteOrder", "orders", true, false, 204, "Deleted")]
    let spec = encode_openapi_json(info, routes)
    return str_contains(spec, "\"openapi\":\"3.1.0\"") && str_contains(spec, "\"title\":\"Orders API\"") && str_contains(spec, "\"version\":\"1.2.0\"") && str_contains(spec, "\"description\":\"Production orders service\"") && str_contains(spec, "\"servers\":[{\"url\":\"https://api.example.com\"}]") && str_contains(spec, "\"/health\":{\"get\":") && str_contains(spec, "\"/orders/{id}\":{\"get\":") && str_contains(spec, ",\"delete\":") && str_contains(spec, "\"name\":\"id\",\"in\":\"path\",\"required\":true") && str_contains(spec, "\"security\":[{\"bearerAuth\":[]}]") && str_contains(spec, "\"401\":{\"description\":\"Unauthorized\"}") && str_contains(spec, "\"403\":{\"description\":\"Forbidden\"}") && str_contains(spec, "\"429\":{\"description\":\"Too Many Requests\"}") && str_contains(spec, "\"bearerAuth\":{\"type\":\"http\",\"scheme\":\"bearer\",\"bearerFormat\":\"JWT\"}")
}

pub fn test_encode_openapi_json_escapes_special_chars() -> bool {
    let info = openapi_info("API \"v1\" \\ test", "1.0.0", "Line1\nLine2", "")
    let routes = [openapi_route("POST", "/items/{item_id}", "Create \"item\"", "createItem", "items", false, true, 201, "Created\tok")]
    let spec = encode_openapi_json(info, routes)
    return str_contains(spec, "\"title\":\"API \\\"v1\\\" \\\\ test\"") && str_contains(spec, "\"description\":\"Line1\\nLine2\"") && str_contains(spec, "\"summary\":\"Create \\\"item\\\"\"") && str_contains(spec, "\"description\":\"Created\\tok\"") && !str_contains(spec, "\"servers\":") && !str_contains(spec, "\"401\":") && !str_contains(spec, "\"403\":") && str_contains(spec, "\"429\":{\"description\":\"Too Many Requests\"}")
}

pub fn test_encode_openapi_json_empty_routes() -> bool {
    let info = openapi_info("Empty", "0.1.0", "", "")
    let empty: vec[OpenApiRoute] = []
    let spec = encode_openapi_json(info, empty)
    return str_contains(spec, "\"openapi\":\"3.1.0\"") && str_contains(spec, "\"paths\":{}") && str_contains(spec, "\"components\":{\"securitySchemes\":{\"bearerAuth\":")
}
