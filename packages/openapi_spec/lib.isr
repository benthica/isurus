mod openapi_spec

// Pure zero-capability OpenAPI 3.1.0 JSON specification generator.
// Uses the built-in `json_quote` for safe escaping across all keys and values.
// Supports path parameters (:param and {param}), bearerAuth security scheme,
// and standard error responses (401, 403, 429).
pub struct OpenApiInfo {
    title: str,
    version: str,
    description: str,
    server_url: str,
}

pub struct OpenApiRoute {
    method: str,
    path: str,
    summary: str,
    operation_id: str,
    tag: str,
    requires_auth: bool,
    rate_limited: bool,
    success_status: i64,
    success_desc: str,
}

pub fn openapi_info(title: str, version: str, description: str, server_url: str) -> OpenApiInfo {
    return OpenApiInfo { title: title, version: version, description: description, server_url: server_url }
}

pub fn openapi_route(method: str, path: str, summary: str, operation_id: str, tag: str, requires_auth: bool, rate_limited: bool, success_status: i64, success_desc: str) -> OpenApiRoute {
    return OpenApiRoute { method: method, path: path, summary: summary, operation_id: operation_id, tag: tag, requires_auth: requires_auth, rate_limited: rate_limited, success_status: success_status, success_desc: success_desc }
}

fn oa_normalize_method(method: str) -> str {
    let m = str_trim(method)
    if str_eq(m, "GET") || str_eq(m, "get") {
        return "get"
    }
    if str_eq(m, "POST") || str_eq(m, "post") {
        return "post"
    }
    if str_eq(m, "PUT") || str_eq(m, "put") {
        return "put"
    }
    if str_eq(m, "PATCH") || str_eq(m, "patch") {
        return "patch"
    }
    if str_eq(m, "DELETE") || str_eq(m, "delete") {
        return "delete"
    }
    if str_eq(m, "HEAD") || str_eq(m, "head") {
        return "head"
    }
    if str_eq(m, "OPTIONS") || str_eq(m, "options") {
        return "options"
    }
    return m
}

// Normalizes ":param" router segments into "{param}" OpenAPI path templates.
pub fn normalize_openapi_path(path: str) -> str {
    if str_len(path) == 0 || str_eq(path, "/") {
        return "/"
    }
    let segs = str_split(path, "/")
    let mut out = ""
    let mut i = 0
    while i < segs.len() {
        let seg = segs[i]
        if str_len(seg) > 0 {
            out = str_concat(out, "/")
            if str_starts_with(seg, ":") && str_len(seg) > 1 {
                let name = str_slice(seg, 1, str_len(seg))
                out = str_concat(out, str_concat(str_concat("{", name), "}"))
            } else {
                out = str_concat(out, seg)
            }
        }
        i = i + 1
    }
    if str_len(out) == 0 {
        return "/"
    }
    return out
}

// Extracts path parameter names from ":param" or "{param}" segments in order.
pub fn extract_path_params(path: str) -> vec[str] {
    let mut params: vec[str] = []
    if str_len(path) == 0 {
        return params
    }
    let segs = str_split(path, "/")
    let mut i = 0
    while i < segs.len() {
        let seg = segs[i]
        if str_starts_with(seg, ":") && str_len(seg) > 1 {
            params.push(str_slice(seg, 1, str_len(seg)))
        } else if str_starts_with(seg, "{") && str_ends_with(seg, "}") && str_len(seg) > 2 {
            params.push(str_slice(seg, 1, str_len(seg) - 1))
        }
        i = i + 1
    }
    return params
}

fn oa_render_parameters(path: str) -> str {
    let params = extract_path_params(path)
    if params.len() == 0 {
        return ""
    }
    let mut out = ",\"parameters\":["
    let mut i = 0
    while i < params.len() {
        if i > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, "{\"name\":")
        out = str_concat(out, json_quote(params[i]))
        out = str_concat(out, ",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\"}}")
        i = i + 1
    }
    return str_concat(out, "]")
}

fn oa_render_responses(route: OpenApiRoute) -> str {
    let mut status = route.success_status
    if status < 100 || status > 599 {
        status = 200
    }
    let mut out = ",\"responses\":{"
    out = str_concat(out, json_quote(i64_to_str(status)))
    out = str_concat(out, ":{\"description\":")
    out = str_concat(out, json_quote(route.success_desc))
    out = str_concat(out, "}")
    if route.requires_auth {
        out = str_concat(out, ",\"401\":{\"description\":\"Unauthorized\"}")
        out = str_concat(out, ",\"403\":{\"description\":\"Forbidden\"}")
    }
    if route.rate_limited {
        out = str_concat(out, ",\"429\":{\"description\":\"Too Many Requests\"}")
    }
    return str_concat(out, "}")
}

fn oa_render_operation(route: OpenApiRoute) -> str {
    let mut out = str_concat(json_quote(oa_normalize_method(route.method)), ":{\"summary\":")
    out = str_concat(out, json_quote(route.summary))
    if str_len(route.operation_id) > 0 {
        out = str_concat(out, ",\"operationId\":")
        out = str_concat(out, json_quote(route.operation_id))
    }
    if str_len(route.tag) > 0 {
        out = str_concat(out, ",\"tags\":[")
        out = str_concat(out, json_quote(route.tag))
        out = str_concat(out, "]")
    }
    out = str_concat(out, oa_render_parameters(route.path))
    if route.requires_auth {
        out = str_concat(out, ",\"security\":[{\"bearerAuth\":[]}]")
    }
    out = str_concat(out, oa_render_responses(route))
    return str_concat(out, "}")
}

fn oa_path_seen_before(routes: vec[OpenApiRoute], idx: i64) -> bool {
    let target = normalize_openapi_path(routes[idx].path)
    let mut j = 0
    while j < idx {
        if str_eq(normalize_openapi_path(routes[j].path), target) {
            return true
        }
        j = j + 1
    }
    return false
}

fn oa_render_path_item(routes: vec[OpenApiRoute], norm_path: str) -> str {
    let mut out = str_concat(json_quote(norm_path), ":{")
    let mut first = true
    let mut i = 0
    while i < routes.len() {
        if str_eq(normalize_openapi_path(routes[i].path), norm_path) {
            if !first {
                out = str_concat(out, ",")
            }
            out = str_concat(out, oa_render_operation(routes[i]))
            first = false
        }
        i = i + 1
    }
    return str_concat(out, "}")
}

// Encodes a complete OpenAPI 3.1.0 JSON document with bearerAuth security scheme.
pub fn encode_openapi_json(info: OpenApiInfo, routes: vec[OpenApiRoute]) -> str {
    let mut out = "{\"openapi\":\"3.1.0\",\"info\":{\"title\":"
    out = str_concat(out, json_quote(info.title))
    out = str_concat(out, ",\"version\":")
    out = str_concat(out, json_quote(info.version))
    if str_len(info.description) > 0 {
        out = str_concat(out, ",\"description\":")
        out = str_concat(out, json_quote(info.description))
    }
    out = str_concat(out, "}")
    if str_len(info.server_url) > 0 {
        out = str_concat(out, ",\"servers\":[{\"url\":")
        out = str_concat(out, json_quote(info.server_url))
        out = str_concat(out, "}]")
    }
    out = str_concat(out, ",\"paths\":{")
    let mut first_path = true
    let mut i = 0
    while i < routes.len() {
        if !oa_path_seen_before(routes, i) {
            if !first_path {
                out = str_concat(out, ",")
            }
            let norm = normalize_openapi_path(routes[i].path)
            out = str_concat(out, oa_render_path_item(routes, norm))
            first_path = false
        }
        i = i + 1
    }
    out = str_concat(out, "}")
    out = str_concat(out, ",\"components\":{\"securitySchemes\":{\"bearerAuth\":{\"type\":\"http\",\"scheme\":\"bearer\",\"bearerFormat\":\"JWT\"}}}")
    return str_concat(out, "}")
}
