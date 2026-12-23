use crate::ast::Module;
use crate::diag::Diagnostic;
use std::collections::HashSet;

#[derive(Debug, Default, Clone)]
pub struct CapabilityPolicy {
    pub allow: Option<HashSet<String>>,
    pub deny: HashSet<String>,
    pub allow_ffi: Vec<String>,
    pub allow_hosts: Vec<String>,
    pub allow_paths: Vec<String>,
    pub allow_cmds: Vec<String>,
    pub allow_env: Vec<String>,
    pub ai_allow_models: Vec<String>,
    pub ai_local_only: bool,
}

impl CapabilityPolicy {
    pub fn from_csv(allow_csv: Option<&str>, deny_csv: Option<&str>) -> Self {
        let allow = allow_csv.map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        });
        let deny = deny_csv
            .map(|s| {
                s.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        Self {
            allow,
            deny,
            allow_ffi: Vec::new(),
            allow_hosts: Vec::new(),
            allow_paths: Vec::new(),
            allow_cmds: Vec::new(),
            allow_env: Vec::new(),
            ai_allow_models: Vec::new(),
            ai_local_only: false,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.allow.is_none()
            && self.deny.is_empty()
            && self.allow_ffi.is_empty()
            && self.ai_allow_models.is_empty()
    }
}

pub fn check_policy(file: &str, module: &Module, policy: &CapabilityPolicy) -> Vec<Diagnostic> {
    if policy.is_empty() {
        return Vec::new();
    }
    let mut diags = Vec::new();
    for f in &module.functions {
        for cap in &f.uses {
            let (base, _) = crate::checker::split_cap(cap);
            let denied_explicit = policy.deny.contains(cap) || policy.deny.contains(base);
            let denied_by_allowlist = policy
                .allow
                .as_ref()
                .map(|set| !set.iter().any(|a| crate::checker::cap_satisfies(a, cap)))
                .unwrap_or(false);
            if denied_explicit || denied_by_allowlist {
                let reason = if denied_explicit {
                    format!(
                        "capability '{}' in function '{}' is denied by compiler policy (--deny)",
                        cap, f.name
                    )
                } else {
                    format!(
                        "capability '{}' in function '{}' is not permitted by allowlist (--allow)",
                        cap, f.name
                    )
                };
                diags.push(
                    Diagnostic::new(
                        "E210_POLICY_DENIED_CAPABILITY",
                        file,
                        f.span.line,
                        f.span.col,
                        reason,
                    )
                    .with_patch(format!(
                        "remove '{}' from uses [...] and refactor '{}' to stay within policy",
                        cap, f.name
                    )),
                );
            }
            if !policy.ai_allow_models.is_empty() && matches!(base, "AI.Infer" | "AI.Embed") {
                if let Some(model) = crate::checker::split_cap(cap).1 {
                    if !policy.ai_allow_models.iter().any(|m| crate::checker::scope_matches(m, model)) {
                        diags.push(
                            Diagnostic::new(
                                "E227_AI_POLICY_EXCEEDED",
                                file,
                                f.span.line,
                                f.span.col,
                                format!(
                                    "AI model '{}' in '{}' is not permitted by [ai].allow_models ({})",
                                    model,
                                    f.name,
                                    policy.ai_allow_models.join(", ")
                                ),
                            )
                            .with_patch("use an allowed model or update [ai].allow_models in yant.toml"),
                        );
                    }
                }
            }
            if !policy.allow_ffi.is_empty() && base == "FFI" {
                let allowed = match crate::checker::split_cap(cap).1 {
                    Some(scope) => policy
                        .allow_ffi
                        .iter()
                        .any(|pat| crate::checker::scope_matches(pat, scope)),
                    None => policy.allow_ffi.iter().any(|pat| pat == "*"),
                };
                if !allowed {
                    diags.push(
                        Diagnostic::new(
                            "E210_POLICY_DENIED_CAPABILITY",
                            file,
                            f.span.line,
                            f.span.col,
                            format!(
                                "FFI capability '{}' in function '{}' is not permitted by [policy].allow_ffi ({})",
                                cap,
                                f.name,
                                policy.allow_ffi.join(", ")
                            ),
                        )
                        .with_patch(format!(
                            "use an allowed FFI scope or update [policy].allow_ffi in yant.toml"
                        )),
                    );
                }
            }
        }
    }
    diags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{lexer, parser};

    fn parse(src: &str) -> Module {
        let tokens = lexer::tokenize("test.yant", src).expect("lex");
        parser::parse_module("test.yant", &tokens).expect("parse")
    }

    #[test]
    fn scoped_ffi_allowlist_permits_match_and_rejects_mismatch() {
        let mut policy = CapabilityPolicy::default();
        policy.allow = Some(["FFI(\"sqlite3\")".to_string()].into_iter().collect());

        let ok_mod = parse(
            r#"
mod ok
extern fn sqlite3_open() -> i64 uses [FFI("sqlite3")]
fn main() -> unit uses [FFI("sqlite3")] {
    let _ = sqlite3_open()
}
"#,
        );
        assert!(check_policy("test.yant", &ok_mod, &policy).is_empty());

        let bad_scope = parse(
            r#"
mod bad_scope
extern fn tls_connect() -> i64 uses [FFI("tls")]
fn main() -> unit uses [FFI("tls")] {
    let _ = tls_connect()
}
"#,
        );
        let diags = check_policy("test.yant", &bad_scope, &policy);
        assert!(!diags.is_empty());
        assert!(diags.iter().all(|d| d.code == "E210_POLICY_DENIED_CAPABILITY"));

        let unscoped = parse(
            r#"
mod unscoped
fn main() -> unit uses [FFI] {}
"#,
        );
        let diags = check_policy("test.yant", &unscoped, &policy);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "E210_POLICY_DENIED_CAPABILITY");
    }

    #[test]
    fn unscoped_ffi_allowlist_remains_backward_compatible() {
        let mut policy = CapabilityPolicy::default();
        policy.allow = Some(["FFI".to_string()].into_iter().collect());

        let m = parse(
            r#"
mod compat
extern fn raw_c() -> i64 uses [FFI]
extern fn sqlite3_open() -> i64 uses [FFI("sqlite3")]
fn main() -> unit uses [FFI, FFI("sqlite3")] {
    let _ = raw_c()
    let _ = sqlite3_open()
}
"#,
        );
        assert!(check_policy("test.yant", &m, &policy).is_empty());
    }

    #[test]
    fn scoped_ffi_denylist_targets_single_id() {
        let mut policy = CapabilityPolicy::default();
        policy.deny = ["FFI(\"tls\")".to_string()].into_iter().collect();

        let ok_mod = parse(r#"mod ok
fn main() -> unit uses [FFI("sqlite3")] {}"#);
        assert!(check_policy("test.yant", &ok_mod, &policy).is_empty());

        let bad_mod = parse(r#"mod bad
fn main() -> unit uses [FFI("tls")] {}"#);
        let diags = check_policy("test.yant", &bad_mod, &policy);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "E210_POLICY_DENIED_CAPABILITY");
    }

    #[test]
    fn allow_ffi_restricts_scoped_and_unscoped_ffi() {
        let mut policy = CapabilityPolicy::default();
        policy.allow_ffi = vec!["sqlite3".to_string(), "zstd".to_string()];

        let ok_mod = parse(
            r#"
mod ok
extern fn sqlite3_open() -> i64 uses [FFI("sqlite3")]
extern fn zstd_version() -> i64 uses [FFI("zstd")]
fn main() -> unit uses [FFI("sqlite3"), FFI("zstd")] {
    let _ = sqlite3_open()
    let _ = zstd_version()
}
"#,
        );
        assert!(check_policy("test.yant", &ok_mod, &policy).is_empty());

        let bad_tls = parse(
            r#"
mod bad_tls
extern fn tls_connect() -> i64 uses [FFI("tls")]
fn main() -> unit uses [FFI("tls")] {
    let _ = tls_connect()
}
"#,
        );
        let diags = check_policy("test.yant", &bad_tls, &policy);
        assert!(!diags.is_empty());
        assert!(diags.iter().all(|d| d.code == "E210_POLICY_DENIED_CAPABILITY"));

        let bad_unscoped = parse(r#"mod bad_unscoped
fn main() -> unit uses [FFI] {}"#);
        let diags = check_policy("test.yant", &bad_unscoped, &policy);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "E210_POLICY_DENIED_CAPABILITY");
    }
}
