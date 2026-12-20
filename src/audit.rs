use crate::ast::Module;
use std::collections::BTreeSet;

pub fn render_audit(module: &Module) -> String {
    let mut out = String::new();
    let mut all_caps = BTreeSet::new();
    for f in &module.functions {
        for c in &f.uses {
            all_caps.insert(c.as_str());
        }
    }

    out.push_str(&format!("AUDIT mod {}\n", module.name));
    if all_caps.is_empty() {
        out.push_str("  capabilities: [none — pure module]\n\n");
    } else {
        let caps: Vec<&str> = all_caps.into_iter().collect();
        out.push_str(&format!("  capabilities: [{}]\n\n", caps.join(", ")));
    }

    for f in &module.functions {
        let vis = if f.is_pub { "pub fn" } else { "fn" };
        let params: Vec<String> = f
            .params
            .iter()
            .map(|p| format!("{}: {}", p.name, p.ty.display()))
            .collect();
        out.push_str(&format!(
            "{} {}({}) -> {}\n",
            vis,
            f.name,
            params.join(", "),
            f.ret_ty.display()
        ));
        if !f.uses.is_empty() {
            out.push_str(&format!("    uses [{}]\n", f.uses.join(", ")));
        }
        for pre in &f.pre {
            out.push_str(&format!("    pre  {}\n", pre.raw));
        }
        for post in &f.post {
            out.push_str(&format!("    post ({}) => {}\n", post.result_name, post.raw));
        }
        out.push('\n');
    }

    out
}
