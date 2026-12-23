mod test_defense_in_depth_kit

import lib

fn sample_cfg() -> DefenseConfig
    uses []
{
    let allow: vec[str] = ["203.0.113.0/24", "198.51.100.10/32"]
    let deny: vec[str] = ["203.0.113.99/32"]
    let req_scopes: vec[str] = ["webhooks:write", "graph:read"]
    return default_defense_config(allow, deny, req_scopes, "/events/")
}

fn valid_sha() -> str
    uses []
{
    return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}

fn sample_req() -> DefenseRequest
    uses []
{
    return DefenseRequest {
        event_id: "evt-001",
        ts_ms: 1700000000000,
        actor: "svc-edge",
        source_ip: "203.0.113.42",
        granted_scopes_raw: "webhooks:write graph:read",
        webhook_url: "https://hooks.example.com/notify",
        patch_op: simple_patch_op("replace", "/profile/display_name"),
        graphql_query: "query { viewer { id name } }",
        sbom_name: "defense_in_depth_kit",
        sbom_version: "0.1.0",
        sbom_sha256: valid_sha(),
        sbom_license: "MIT",
        sbom_caps: "[]",
        secret_token: "super-secret-bearer-token-xyz",
        resource: "/api/v1/webhooks",
    }
}

fn test_allow_happy_path_and_redacts_secret() -> bool
    uses []
{
    let d = evaluate_defense_gate(sample_cfg(), sample_req())
    return d.allowed
        && d.status == 200
        && str_eq(d.stage, "allow")
        && str_contains(d.audit_json, "\"outcome\":\"ALLOW\"")
        && str_contains(d.audit_json, "\"token\":\"[REDACTED]\"")
        && !str_contains(d.audit_json, "super-secret-bearer-token-xyz")
}

fn test_ip_denylist_precedence_returns_403() -> bool
    uses []
{
    let mut r = sample_req()
    r.source_ip = "203.0.113.99"
    let d = evaluate_defense_gate(sample_cfg(), r)
    return !d.allowed
        && d.status == 403
        && str_eq(d.stage, "ip_cidr")
        && str_eq(d.error_code, "denied_by_cidr")
        && str_contains(d.problem_json, "\"status\":403")
        && str_contains(d.problem_http, "application/problem+json")
        && str_contains(d.audit_json, "\"outcome\":\"DENY\"")
}

fn test_ip_not_in_allowlist_returns_403() -> bool
    uses []
{
    let mut r = sample_req()
    r.source_ip = "192.0.2.5"
    let d = evaluate_defense_gate(sample_cfg(), r)
    return !d.allowed
        && d.status == 403
        && str_eq(d.stage, "ip_cidr")
        && str_eq(d.error_code, "not_in_allowlist")
}

fn test_oauth_scope_missing_returns_403() -> bool
    uses []
{
    let mut r = sample_req()
    r.granted_scopes_raw = "graph:read"
    let d = evaluate_defense_gate(sample_cfg(), r)
    return !d.allowed
        && d.status == 403
        && str_eq(d.stage, "oauth_scope")
        && str_eq(d.error_code, "missing_required_scope")
        && str_contains(d.problem_json, "insufficient-scope")
}

fn test_oauth_prefix_wildcard_allows() -> bool
    uses []
{
    let mut r = sample_req()
    r.granted_scopes_raw = "webhooks:* graph:*"
    let d = evaluate_defense_gate(sample_cfg(), r)
    return d.allowed && d.status == 200
}

fn test_ssrf_metadata_url_returns_400() -> bool
    uses []
{
    let mut r = sample_req()
    r.webhook_url = "https://169.254.169.254/latest/meta-data/"
    let d = evaluate_defense_gate(sample_cfg(), r)
    return !d.allowed
        && d.status == 400
        && str_eq(d.stage, "url_ssrf_guard")
        && str_contains(d.problem_json, "ssrf-blocked")
}

fn test_json_patch_proto_pollution_returns_400() -> bool
    uses []
{
    let mut r = sample_req()
    r.patch_op = simple_patch_op("add", "/__proto__/isAdmin")
    let d = evaluate_defense_gate(sample_cfg(), r)
    return !d.allowed
        && d.status == 400
        && str_eq(d.stage, "json_patch_guard")
        && str_eq(d.error_code, "forbidden_segment")
        && str_contains(d.problem_json, "invalid-patch")
}

fn test_graphql_introspection_returns_400() -> bool
    uses []
{
    let mut r = sample_req()
    r.graphql_query = "{ __schema { types { name } } }"
    let d = evaluate_defense_gate(sample_cfg(), r)
    return !d.allowed
        && d.status == 400
        && str_eq(d.stage, "graphql_guard")
        && str_eq(d.error_code, "introspection_disallowed")
}

fn test_graphql_depth_exceeded_returns_400() -> bool
    uses []
{
    let mut r = sample_req()
    r.graphql_query = "{ a { b { c { d { e { f { g { h { i } } } } } } } } }"
    let d = evaluate_defense_gate(sample_cfg(), r)
    return !d.allowed
        && d.status == 400
        && str_eq(d.stage, "graphql_guard")
        && str_eq(d.error_code, "depth_exceeded")
}

fn test_sbom_bad_sha256_returns_400() -> bool
    uses []
{
    let mut r = sample_req()
    r.sbom_sha256 = "deadbeef"
    let d = evaluate_defense_gate(sample_cfg(), r)
    return !d.allowed
        && d.status == 400
        && str_eq(d.stage, "sbom_manifest")
        && str_eq(d.error_code, "sha256 digest must be exactly 64 hex characters")
}

fn test_sbom_disallowed_license_returns_400() -> bool
    uses []
{
    let mut r = sample_req()
    r.sbom_license = "Proprietary-Custom-99"
    let d = evaluate_defense_gate(sample_cfg(), r)
    return !d.allowed
        && d.status == 400
        && str_eq(d.stage, "sbom_manifest")
        && str_eq(d.error_code, "license ID is not in SPDX allowlist")
}

fn test_sbom_non_zero_cap_returns_400() -> bool
    uses []
{
    let mut r = sample_req()
    r.sbom_caps = "net.http"
    let d = evaluate_defense_gate(sample_cfg(), r)
    return !d.allowed
        && d.status == 400
        && str_eq(d.stage, "sbom_manifest")
        && str_eq(d.error_code, "sbom_not_zero_cap")
}
