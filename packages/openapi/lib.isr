mod openapi

pub struct OpenApiInfo {
    title: str,
    version: str,
}

pub struct OpenApiEndpoint {
    method: str,
    path: str,
    summary: str,
    status_code: i64,
    response_desc: str,
}

pub fn openapi_endpoint(
    method: str,
    path: str,
    summary: str,
    status_code: i64,
    response_desc: str,
) -> OpenApiEndpoint {
    return OpenApiEndpoint {
        method: method,
        path: path,
        summary: summary,
        status_code: status_code,
        response_desc: response_desc,
    }
}

pub fn openapi_escape_json(s: str) -> str {
    return json_escape(s)
}

fn json_quoted(s: str) -> str {
    let esc = openapi_escape_json(s)
    return str_concat(str_concat("\"", esc), "\"")
}

fn normalize_method(method: str) -> str {
    let m = str_trim(method)
    if str_eq(m, "GET") {
        return "get"
    }
    if str_eq(m, "POST") {
        return "post"
    }
    if str_eq(m, "PUT") {
        return "put"
    }
    if str_eq(m, "DELETE") {
        return "delete"
    }
    if str_eq(m, "PATCH") {
        return "patch"
    }
    if str_eq(m, "HEAD") {
        return "head"
    }
    if str_eq(m, "OPTIONS") {
        return "options"
    }
    return m
}

fn path_seen_before(endpoints: vec[OpenApiEndpoint], idx: i64) -> bool {
    let target = endpoints[idx].path
    let mut j = 0
    while j < idx {
        if str_eq(endpoints[j].path, target) {
            return true
        }
        j = j + 1
    }
    return false
}

fn render_operation(ep: OpenApiEndpoint) -> str {
    let method_key = json_quoted(normalize_method(ep.method))
    let summary_val = json_quoted(ep.summary)
    let status_key = json_quoted(i64_to_str(ep.status_code))
    let desc_val = json_quoted(ep.response_desc)

    let p1 = str_concat(method_key, ":{\"summary\":")
    let p2 = str_concat(p1, summary_val)
    let p3 = str_concat(p2, ",\"responses\":{")
    let p4 = str_concat(p3, status_key)
    let p5 = str_concat(p4, ":{\"description\":")
    let p6 = str_concat(p5, desc_val)
    return str_concat(p6, "}}}")
}

fn render_path_item(endpoints: vec[OpenApiEndpoint], path: str) -> str {
    let mut out = str_concat(json_quoted(path), ":{")
    let mut first = true
    let mut i = 0
    while i < endpoints.len() {
        if str_eq(endpoints[i].path, path) {
            if !first {
                out = str_concat(out, ",")
            }
            out = str_concat(out, render_operation(endpoints[i]))
            first = false
        }
        i = i + 1
    }
    return str_concat(out, "}")
}

pub fn openapi_doc_from_info(info: OpenApiInfo, endpoints: vec[OpenApiEndpoint]) -> str {
    let title_val = json_quoted(info.title)
    let version_val = json_quoted(info.version)

    let mut out = "{\"openapi\":\"3.1.0\",\"info\":{\"title\":"
    out = str_concat(out, title_val)
    out = str_concat(out, ",\"version\":")
    out = str_concat(out, version_val)
    out = str_concat(out, "},\"paths\":{")

    let mut first_path = true
    let mut i = 0
    while i < endpoints.len() {
        if !path_seen_before(endpoints, i) {
            if !first_path {
                out = str_concat(out, ",")
            }
            out = str_concat(out, render_path_item(endpoints, endpoints[i].path))
            first_path = false
        }
        i = i + 1
    }

    return str_concat(out, "}}")
}

pub fn openapi_doc(title: str, version: str, endpoints: vec[OpenApiEndpoint]) -> str {
    let info = OpenApiInfo { title: title, version: version }
    return openapi_doc_from_info(info, endpoints)
}
