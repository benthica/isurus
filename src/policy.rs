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
        }
    }

    pub fn is_empty(&self) -> bool {
        self.allow.is_none() && self.deny.is_empty()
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
        }
    }
    diags
}
