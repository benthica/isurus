use crate::ast::Module;
use crate::diag::Diagnostic;
use std::collections::HashSet;

#[derive(Debug, Default, Clone)]
pub struct CapabilityPolicy {
    pub allow: Option<HashSet<String>>,
    pub deny: HashSet<String>,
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
            allow_hosts: Vec::new(),
            allow_paths: Vec::new(),
            allow_cmds: Vec::new(),
            allow_env: Vec::new(),
            ai_allow_models: Vec::new(),
            ai_local_only: false,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.allow.is_none() && self.deny.is_empty() && self.ai_allow_models.is_empty()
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
                .map(|set| !set.contains(cap) && !set.contains(base))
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
        }
    }
    diags
}
