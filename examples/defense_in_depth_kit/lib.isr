mod defense_in_depth_kit

import ip_cidr
import oauth_scope
import url_ssrf_guard
import json_patch_guard
import graphql_guard
import audit_event
import http_problem
import sbom_manifest

// Zero-capability (`allow = []`) defense-in-depth API gate composing:
//   ip_cidr (source IP allow/denylist -> 403)
//   -> oauth_scope (RFC 6749 scope validation & authz -> 403)
//   -> url_ssrf_guard (outbound webhook URL SSRF check -> 400)
//   -> json_patch_guard (RFC 6902 patch & RFC 6901 pointer safety -> 400)
//   -> graphql_guard (GraphQL depth / alias / field / introspection -> 400)
//   -> sbom_manifest (CycloneDX / SPDX-lite SBOM metadata validation -> 400)
//   -> audit_event (canonical redacted security audit event JSON)
//   -> http_problem (RFC 9457 application/problem+json).

pub struct DefenseConfig {
    ip_allowlist: vec[str],
    ip_denylist: vec[str],
    scope_policy: ScopePolicy,
    required_scopes: vec[str],
    ssrf_policy: SsrfPolicy,
    patch_max_depth: i64,
    graphql_policy: GuardPolicy,
    require_zero_cap_sbom: bool,
    instance_base: str,
}

pub struct DefenseRequest {
    event_id: str,
    ts_ms: i64,
    actor: str,
    source_ip: str,
    granted_scopes_raw: str,
    webhook_url: str,
    patch_op: PatchOp,
    graphql_query: str,
    sbom_name: str,
    sbom_version: str,
    sbom_sha256: str,
    sbom_license: str,
    sbom_caps: str,
    secret_token: str,
    resource: str,
}

pub struct DefenseDecision {
    allowed: bool,
    status: i64,
    stage: str,
    error_code: str,
    problem_json: str,
    problem_http: str,
    audit_json: str,
}

pub fn default_defense_config(
    ip_allowlist: vec[str],
    ip_denylist: vec[str],
    required_scopes: vec[str],
    instance_base: str,
) -> DefenseConfig
    uses []
{
    return DefenseConfig {
        ip_allowlist: ip_allowlist,
        ip_denylist: ip_denylist,
        scope_policy: policy_default(),
        required_scopes: required_scopes,
        ssrf_policy: ssrf_policy_https_only(),
        patch_max_depth: default_max_depth(),
        graphql_policy: default_policy(),
        require_zero_cap_sbom: true,
        instance_base: instance_base,
    }
}

fn build_audit_json(
    req: DefenseRequest,
    outcome: AuditOutcome,
    stage: str,
    error_code: str,
    status: i64,
) -> str
    uses []
{
    let mut ev = audit_event_new(
        req.event_id,
        req.actor,
        "defense_gate_check",
        req.resource,
        outcome,
        req.ts_ms,
    )
    ev = audit_add_str(ev, "stage", stage)
    ev = audit_add_i64(ev, "status", status)
    ev = audit_add_str(ev, "source_ip", req.source_ip)
    ev = audit_add_str(ev, "sbom_name", req.sbom_name)
    ev = audit_add_str(ev, "sbom_version", req.sbom_version)
    ev = audit_add_str(ev, "error_code", error_code)
    // Sensitive key: audit_event redacts value to "[REDACTED]" automatically.
    ev = audit_add_str(ev, "token", req.secret_token)
    return serialize_audit_event(ev)
}

fn deny_decision(
    cfg: DefenseConfig,
    req: DefenseRequest,
    status: i64,
    stage: str,
    type_uri: str,
    error_code: str,
    detail: str,
) -> DefenseDecision
    uses []
{
    let instance = str_concat(cfg.instance_base, req.event_id)
    let prob = problem_new(type_uri, "", status, detail, instance)
    let audit = build_audit_json(req, AuditOutcome.Deny, stage, error_code, status)
    return DefenseDecision {
        allowed: false,
        status: status,
        stage: stage,
        error_code: error_code,
        problem_json: to_json(prob),
        problem_http: to_http_response(prob),
        audit_json: audit,
    }
}

pub fn evaluate_defense_gate(cfg: DefenseConfig, req: DefenseRequest) -> DefenseDecision
    uses []
{
    // Stage 1: Source IP allow/denylist (`ip_cidr` -> 403)
    let ip_res = is_ip_allowed(req.source_ip, cfg.ip_allowlist, cfg.ip_denylist)
    if !ip_res.ok || !ip_res.allowed {
        return deny_decision(
            cfg,
            req,
            403,
            "ip_cidr",
            "https://errors.isurus.dev/ip-denied",
            ip_res.reason,
            str_concat("source IP rejected: ", ip_res.reason),
        )
    }

    // Stage 2: OAuth 2.0 scope check (`oauth_scope` -> 403)
    let parsed_scopes = parse_scopes(req.granted_scopes_raw, cfg.scope_policy)
    if !parsed_scopes.ok {
        return deny_decision(
            cfg,
            req,
            403,
            "oauth_scope",
            "https://errors.isurus.dev/insufficient-scope",
            parsed_scopes.err,
            str_concat("invalid OAuth scope string: ", parsed_scopes.err),
        )
    }
    let scope_res = authorize_all_scopes(
        parsed_scopes.scopes,
        cfg.required_scopes,
        cfg.scope_policy,
    )
    if !scope_res.allowed {
        return deny_decision(
            cfg,
            req,
            403,
            "oauth_scope",
            "https://errors.isurus.dev/insufficient-scope",
            scope_res.err,
            str_concat("OAuth scope denied: ", scope_res.err),
        )
    }

    // Stage 3: Webhook URL SSRF check (`url_ssrf_guard` -> 400)
    let url_res = validate_outbound_url_with_policy(req.webhook_url, cfg.ssrf_policy)
    if !url_res.ok {
        return deny_decision(
            cfg,
            req,
            400,
            "url_ssrf_guard",
            "https://errors.isurus.dev/ssrf-blocked",
            url_res.error,
            str_concat("webhook URL rejected: ", url_res.error),
        )
    }

    // Stage 4: JSON Patch safety check (`json_patch_guard` -> 400)
    let patch_res = validate_patch_op(req.patch_op, cfg.patch_max_depth)
    if !patch_res.ok {
        return deny_decision(
            cfg,
            req,
            400,
            "json_patch_guard",
            "https://errors.isurus.dev/invalid-patch",
            patch_res.err,
            str_concat("JSON Patch rejected: ", patch_res.err),
        )
    }

    // Stage 5: GraphQL depth/introspection check (`graphql_guard` -> 400)
    let gql_res = validate_query(req.graphql_query, cfg.graphql_policy)
    if !gql_res.ok {
        return deny_decision(
            cfg,
            req,
            400,
            "graphql_guard",
            "https://errors.isurus.dev/graphql-blocked",
            gql_res.err,
            str_concat("GraphQL query rejected: ", gql_res.err),
        )
    }

    // Stage 6: SBOM metadata check (`sbom_manifest` -> 400)
    let sbom_comp = component_new(
        req.sbom_name,
        req.sbom_version,
        req.sbom_sha256,
        req.sbom_license,
        req.sbom_caps,
        "",
    )
    let sbom_res = validate_component(sbom_comp)
    if !sbom_res.valid {
        return deny_decision(
            cfg,
            req,
            400,
            "sbom_manifest",
            "https://errors.isurus.dev/invalid-sbom",
            sbom_res.error,
            str_concat("SBOM metadata rejected: ", sbom_res.error),
        )
    }
    if cfg.require_zero_cap_sbom && !is_zero_cap(req.sbom_caps) {
        return deny_decision(
            cfg,
            req,
            400,
            "sbom_manifest",
            "https://errors.isurus.dev/invalid-sbom",
            "sbom_not_zero_cap",
            "SBOM metadata rejected: component declares non-empty capabilities",
        )
    }

    // Stage 7: Canonical redacted security audit event (`audit_event`)
    let audit = build_audit_json(req, AuditOutcome.Allow, "allow", "", 200)
    return DefenseDecision {
        allowed: true,
        status: 200,
        stage: "allow",
        error_code: "",
        problem_json: "",
        problem_http: "",
        audit_json: audit,
    }
}
