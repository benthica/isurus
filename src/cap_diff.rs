use std::collections::BTreeSet;

use crate::diag::json_escape;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub unchanged: Vec<String>,
    pub escalated: Vec<String>,
}

impl CapDiff {
    pub fn has_escalation(&self) -> bool {
        !self.escalated.is_empty()
    }

    pub fn render_human(&self) -> String {
        let fmt_list = |items: &[String]| -> String {
            if items.is_empty() {
                "(none)".to_string()
            } else {
                items.join(", ")
            }
        };
        let status = if self.has_escalation() {
            "ESCALATION DETECTED"
        } else {
            "ok"
        };
        format!(
            "capability diff:\n  added ({}): {}\n  removed ({}): {}\n  unchanged ({}): {}\n  escalated ({}): {}\nstatus: {}\n",
            self.added.len(),
            fmt_list(&self.added),
            self.removed.len(),
            fmt_list(&self.removed),
            self.unchanged.len(),
            fmt_list(&self.unchanged),
            self.escalated.len(),
            fmt_list(&self.escalated),
            status
        )
    }

    pub fn render_json(&self) -> String {
        let fmt_json_arr = |items: &[String]| -> String {
            let escaped: Vec<String> = items
                .iter()
                .map(|s| format!("\"{}\"", json_escape(s)))
                .collect();
            format!("[{}]", escaped.join(","))
        };
        format!(
            "{{\"added\":{},\"removed\":{},\"unchanged\":{},\"escalated\":{},\"has_escalation\":{}}}\n",
            fmt_json_arr(&self.added),
            fmt_json_arr(&self.removed),
            fmt_json_arr(&self.unchanged),
            fmt_json_arr(&self.escalated),
            self.has_escalation()
        )
    }

    /// Concise single-line capability change summary for package update logs.
    #[allow(dead_code)]
    pub fn render_human_compact(&self) -> String {
        if self.added.is_empty() && self.removed.is_empty() {
            return "capabilities unchanged".to_string();
        }
        let mut parts = Vec::new();
        for c in &self.added {
            if self.escalated.contains(c) {
                parts.push(format!("!{}", c));
            } else {
                parts.push(format!("+{}", c));
            }
        }
        for c in &self.removed {
            parts.push(format!("-{}", c));
        }
        parts.join(", ")
    }

    /// Renders an actionable multi-line warning block when escalated capabilities
    /// are detected, or an empty string when no escalation occurred.
    #[allow(dead_code)]
    pub fn render_warning(
        &self,
        dep_name: &str,
        old_ver: Option<&str>,
        new_ver: Option<&str>,
    ) -> String {
        if !self.has_escalation() {
            return String::new();
        }
        let transition = match (old_ver, new_ver) {
            (Some(o), Some(n)) if o != n => format!(" ({} -> {})", o, n),
            (None, Some(n)) => format!(" (new {})", n),
            (Some(o), None) => format!(" (was {})", o),
            _ => String::new(),
        };
        format!(
            "WARNING [cap-diff]: capability escalation in '{}'{}\n  escalated ({}): {}\n  action: review before upgrading, constrain via [dep_caps], or pass --fail-on-escalation to block.\n",
            dep_name,
            transition,
            self.escalated.len(),
            self.escalated.join(", ")
        )
    }
}

/// Parses a comma-separated list of capabilities, trimming whitespace,
/// ignoring empty entries, and preserving commas inside quoted scopes.
pub fn parse_caps_csv(csv: &str) -> Vec<String> {
    let mut caps = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut prev_backslash = false;

    for ch in csv.chars() {
        if prev_backslash {
            current.push(ch);
            prev_backslash = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => {
                current.push(ch);
                prev_backslash = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            ',' if !in_quotes => {
                let trimmed = current.trim();
                if !trimmed.is_empty() {
                    caps.push(trimmed.to_string());
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        caps.push(trimmed.to_string());
    }
    caps
}

/// Returns true if a capability represents a high-risk / escalated scope:
/// wildcard (`*`), `Net.*`, `FS.Write` (or `FS.*`), `FFI(*)`, `Proc`, `Crypto`,
/// `Deception.*`, or `AI.*`.
pub fn is_escalated_capability(cap: &str) -> bool {
    let c = cap.trim();
    if c.is_empty() {
        return false;
    }
    c == "*"
        || c == "Net"
        || c.starts_with("Net.")
        || c.starts_with("Net(")
        || c == "FS.*"
        || c == "FS.Write"
        || c.starts_with("FS.Write.")
        || c.starts_with("FS.Write(")
        || c == "FFI"
        || c.starts_with("FFI(")
        || c.starts_with("FFI.")
        || c == "Proc"
        || c.starts_with("Proc.")
        || c.starts_with("Proc(")
        || c == "Crypto"
        || c.starts_with("Crypto.")
        || c.starts_with("Crypto(")
        || c == "Deception"
        || c.starts_with("Deception.")
        || c.starts_with("Deception(")
        || c == "AI"
        || c.starts_with("AI.")
        || c.starts_with("AI(")
}

/// Computes the deterministic capability diff between `old_caps` and `new_caps`.
pub fn diff_caps(old_caps: &[String], new_caps: &[String]) -> CapDiff {
    let old_set: BTreeSet<String> = old_caps
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();
    let new_set: BTreeSet<String> = new_caps
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();

    let added: Vec<String> = new_set.difference(&old_set).cloned().collect();
    let removed: Vec<String> = old_set.difference(&new_set).cloned().collect();
    let unchanged: Vec<String> = old_set.intersection(&new_set).cloned().collect();
    let escalated: Vec<String> = added
        .iter()
        .filter(|c| is_escalated_capability(c))
        .cloned()
        .collect();

    CapDiff {
        added,
        removed,
        unchanged,
        escalated,
    }
}

/// Convenience wrapper for diffing two comma-separated capability strings.
pub fn diff_caps_csv(old_csv: &str, new_csv: &str) -> CapDiff {
    let old_caps = parse_caps_csv(old_csv);
    let new_caps = parse_caps_csv(new_csv);
    diff_caps(&old_caps, &new_caps)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_sets() {
        let d = diff_caps_csv("IO, FS.Read, Time, IO", "Time, FS.Read, IO");
        assert!(!d.has_escalation());
        assert!(d.added.is_empty());
        assert!(d.removed.is_empty());
        assert!(d.escalated.is_empty());
        assert_eq!(d.unchanged, vec!["FS.Read", "IO", "Time"]);
    }

    #[test]
    fn removed_caps() {
        let d = diff_caps_csv("IO, Net.Connect, FS.Write", "IO");
        assert!(!d.has_escalation());
        assert!(d.added.is_empty());
        assert_eq!(d.removed, vec!["FS.Write", "Net.Connect"]);
        assert_eq!(d.unchanged, vec!["IO"]);
        assert!(d.escalated.is_empty());
    }

    #[test]
    fn benign_vs_escalated_additions() {
        let d = diff_caps_csv(
            "IO",
            "IO, Log, FS.Read, Time, Net.Connect, FS.Write, Proc, Crypto, Deception.Trap, AI.Infer",
        );
        assert!(d.has_escalation());
        assert_eq!(d.unchanged, vec!["IO"]);
        assert_eq!(
            d.added,
            vec![
                "AI.Infer",
                "Crypto",
                "Deception.Trap",
                "FS.Read",
                "FS.Write",
                "Log",
                "Net.Connect",
                "Proc",
                "Time",
            ]
        );
        assert_eq!(
            d.escalated,
            vec![
                "AI.Infer",
                "Crypto",
                "Deception.Trap",
                "FS.Write",
                "Net.Connect",
                "Proc",
            ]
        );
    }

    #[test]
    fn wildcard_and_ffi_scopes() {
        let d = diff_caps_csv("FS.Read", "FS.Read, *, FS.*, Net.*, FFI(*), FFI(\"libc,libm\")");
        assert!(d.has_escalation());
        assert_eq!(
            d.escalated,
            vec!["*", "FFI(\"libc,libm\")", "FFI(*)", "FS.*", "Net.*"]
        );
        assert!(!is_escalated_capability("FS.Read"));
        assert!(!is_escalated_capability("IO"));
        assert!(is_escalated_capability("FFI(\"sqlite3\")"));
        assert!(is_escalated_capability("FS.Write(\"/tmp\")"));
        assert!(is_escalated_capability("Proc.Exec"));
        assert!(is_escalated_capability("Crypto.Sign"));
        assert!(is_escalated_capability("Deception.Honeypot"));
        assert!(is_escalated_capability("AI.Call"));
    }

    #[test]
    fn json_output_escapes_strings() {
        let d = diff_caps_csv("IO", "IO, FFI(\"sqlite3\"), Net.Connect");
        let json = d.render_json();
        assert_eq!(
            json,
            "{\"added\":[\"FFI(\\\"sqlite3\\\")\",\"Net.Connect\"],\"removed\":[],\"unchanged\":[\"IO\"],\"escalated\":[\"FFI(\\\"sqlite3\\\")\",\"Net.Connect\"],\"has_escalation\":true}\n"
        );
    }

    #[test]
    fn human_output_summary() {
        let d = diff_caps_csv("IO", "IO, Log");
        let human = d.render_human();
        assert!(human.contains("added (1): Log"));
        assert!(human.contains("removed (0): (none)"));
        assert!(human.contains("unchanged (1): IO"));
        assert!(human.contains("escalated (0): (none)"));
        assert!(human.contains("status: ok"));

        let esc = diff_caps_csv("IO", "IO, Net.Connect");
        let esc_human = esc.render_human();
        assert!(esc_human.contains("escalated (1): Net.Connect"));
        assert!(esc_human.contains("status: ESCALATION DETECTED"));
    }

    #[test]
    fn warning_and_compact_formatting() {
        let same = diff_caps_csv("IO, FS.Read", "FS.Read, IO");
        assert_eq!(same.render_human_compact(), "capabilities unchanged");
        assert_eq!(same.render_warning("foo", Some("1.0.0"), Some("1.0.1")), "");

        let benign = diff_caps_csv("IO, Env", "IO, Log");
        assert_eq!(benign.render_human_compact(), "+Log, -Env");
        assert_eq!(benign.render_warning("foo", Some("1.0.0"), Some("1.1.0")), "");

        let esc = diff_caps_csv("IO", "IO, Log, Net.Connect");
        assert_eq!(esc.render_human_compact(), "+Log, !Net.Connect");
        let warn = esc.render_warning("sonar", Some("0.2.0"), Some("0.3.0"));
        assert!(warn.contains("WARNING [cap-diff]: capability escalation in 'sonar' (0.2.0 -> 0.3.0)"));
        assert!(warn.contains("escalated (1): Net.Connect"));
        assert!(warn.contains("--fail-on-escalation"));

        let new_dep = esc.render_warning("new_pkg", None, Some("0.1.0"));
        assert!(new_dep.contains("in 'new_pkg' (new 0.1.0)"));
    }
}
