# openapi

Pure zero-capability (`allow = []`) Isurus package for generating lightweight OpenAPI `3.1.0` JSON documents from backend route metadata.

## API

- `struct OpenApiInfo { title: str, version: str }`
- `struct OpenApiEndpoint { method: str, path: str, summary: str, status_code: i64, response_desc: str }`
- `openapi_endpoint(method: str, path: str, summary: str, status_code: i64, response_desc: str) -> OpenApiEndpoint`
- `openapi_escape_json(s: str) -> str` — delegates directly to Isurus's built-in `json_escape`
- `openapi_doc(title: str, version: str, endpoints: vec[OpenApiEndpoint]) -> str` — emits a compact OpenAPI `"3.1.0"` JSON document with `info` and `paths` (grouping multiple HTTP methods under the same path object and lowercasing standard HTTP method names such as `GET` -> `get`)
- `openapi_doc_from_info(info: OpenApiInfo, endpoints: vec[OpenApiEndpoint]) -> str` — same as `openapi_doc` using an `OpenApiInfo` struct

## Serving `/openapi.json` with `http_router`

```isr
import openapi
import http_router

fn handle_health(req: HttpRequest) -> HttpResponse {
    return response_json(200, "{\"status\":\"ok\"}")
}

fn handle_openapi(req: HttpRequest) -> HttpResponse {
    let endpoints = [
        openapi_endpoint("GET", "/health", "Service health check", 200, "Service is healthy"),
        openapi_endpoint("GET", "/openapi.json", "OpenAPI 3.1 specification", 200, "OpenAPI JSON document"),
    ]
    let spec = openapi_doc("My Backend API", "1.0.0", endpoints)
    return response_json(200, spec)
}

pub fn dispatch(raw_req: str) -> str {
    let req = parse_request(raw_req)
    let routes = [
        Route { method: "GET", pattern: "/health", handler: handle_health },
        Route { method: "GET", pattern: "/openapi.json", handler: handle_openapi },
    ]
    return encode_response(route_dispatch(routes, req))
}
```

## Verification

```bash
isurus check packages/openapi/lib.isr
isurus audit packages/openapi/lib.isr
isurus test packages/openapi/test_openapi.isr
```

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
