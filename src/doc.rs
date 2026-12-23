use crate::ast::*;
use crate::parser::expr_to_string;

/// Generate Markdown API documentation for a parsed Isurus module.
///
/// Comments are not retained in the AST by the lexer/parser, so contiguous
/// `//` / `///` comment blocks immediately preceding an item's source line
/// are extracted directly from `src`.
pub fn generate_markdown(module: &Module, src: &str) -> String {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = String::new();

    // Module header
    out.push_str(&format!("# Module `{}`\n", module.name));
    if let Some(mod_doc) = extract_module_doc(&lines) {
        out.push('\n');
        out.push_str(&mod_doc);
        out.push('\n');
    }

    // Imports
    if !module.imports.is_empty() {
        out.push_str("\n## Imports\n\n");
        for imp in &module.imports {
            out.push_str(&format!("- `{}`\n", imp.name));
        }
    }

    // Structs
    if !module.structs.is_empty() {
        out.push_str("\n## Structs\n");
        for s in &module.structs {
            out.push('\n');
            out.push_str(&format!("### `{}`\n", s.name));
            let mut markers = Vec::new();
            markers.push(if s.is_pub { "`pub`" } else { "`private`" });
            if s.is_linear {
                markers.push("`linear`");
            }
            out.push_str(&format!("\n_Markers:_ {}\n", markers.join(", ")));

            if let Some(doc) = extract_doc_comment(&lines, s.span.line) {
                out.push('\n');
                out.push_str(&doc);
                out.push('\n');
            }

            out.push_str("\n```isurus\n");
            let vis = if s.is_pub { "pub " } else { "" };
            let lin = if s.is_linear { "linear " } else { "" };
            if s.fields.is_empty() {
                out.push_str(&format!("{}{}struct {} {{}}\n", vis, lin, s.name));
            } else {
                out.push_str(&format!("{}{}struct {} {{\n", vis, lin, s.name));
                for f in &s.fields {
                    out.push_str(&format!("    {}: {},\n", f.name, f.ty.display()));
                }
                out.push_str("}\n");
            }
            out.push_str("```\n");

            if !s.fields.is_empty() {
                out.push_str("\n**Fields:**\n\n");
                for f in &s.fields {
                    out.push_str(&format!("- `{}: {}`\n", f.name, f.ty.display()));
                }
            }
        }
    }

    // Enums
    if !module.enums.is_empty() {
        out.push_str("\n## Enums\n");
        for e in &module.enums {
            out.push('\n');
            out.push_str(&format!("### `{}`\n", e.name));
            let vis_tag = if e.is_pub { "`pub`" } else { "`private`" };
            out.push_str(&format!("\n_Markers:_ {}\n", vis_tag));

            if let Some(doc) = extract_doc_comment(&lines, e.span.line) {
                out.push('\n');
                out.push_str(&doc);
                out.push('\n');
            }

            out.push_str("\n```isurus\n");
            let vis = if e.is_pub { "pub " } else { "" };
            if e.variants.is_empty() {
                out.push_str(&format!("{}enum {} {{}}\n", vis, e.name));
            } else {
                out.push_str(&format!("{}enum {} {{\n", vis, e.name));
                for v in &e.variants {
                    match &v.payload {
                        Some(ty) => out.push_str(&format!("    {}({}),\n", v.name, ty.display())),
                        None => out.push_str(&format!("    {},\n", v.name)),
                    }
                }
                out.push_str("}\n");
            }
            out.push_str("```\n");

            if !e.variants.is_empty() {
                out.push_str("\n**Variants:**\n\n");
                for v in &e.variants {
                    match &v.payload {
                        Some(ty) => out.push_str(&format!("- `{}({})`\n", v.name, ty.display())),
                        None => out.push_str(&format!("- `{}`\n", v.name)),
                    }
                }
            }
        }
    }

    // Traits
    if !module.traits.is_empty() {
        out.push_str("\n## Traits\n");
        for t in &module.traits {
            out.push('\n');
            out.push_str(&format!("### `{}`\n", t.name));
            let vis_tag = if t.is_pub { "`pub`" } else { "`private`" };
            out.push_str(&format!("\n_Markers:_ {}\n", vis_tag));

            if let Some(doc) = extract_doc_comment(&lines, t.span.line) {
                out.push('\n');
                out.push_str(&doc);
                out.push('\n');
            }

            if !t.methods.is_empty() {
                out.push_str("\n**Methods:**\n\n");
                for m in &t.methods {
                    let eff = if m.uses.is_empty() {
                        "pure".to_string()
                    } else {
                        format!("uses [{}]", m.uses.join(", "))
                    };
                    out.push_str(&format!("- `{}` ({})\n", format_fn_signature(m), eff));
                }
            }
        }
    }

    // Implementations
    if !module.impls.is_empty() {
        out.push_str("\n## Implementations\n");
        for im in &module.impls {
            out.push('\n');
            out.push_str(&format!(
                "### `{}` for `{}`\n",
                im.trait_name,
                im.target_ty.display()
            ));
            if !im.methods.is_empty() {
                out.push_str("\n**Methods:**\n\n");
                for m in &im.methods {
                    let eff = if m.uses.is_empty() {
                        "pure".to_string()
                    } else {
                        format!("uses [{}]", m.uses.join(", "))
                    };
                    out.push_str(&format!("- `{}` ({})\n", format_fn_signature(m), eff));
                }
            }
        }
    }

    // Functions
    if !module.functions.is_empty() {
        out.push_str("\n## Functions\n");
        for f in &module.functions {
            out.push('\n');
            out.push_str(&format!("### `{}`\n", f.name));

            let mut markers = Vec::new();
            markers.push(if f.is_pub {
                "`pub`".to_string()
            } else {
                "`private`".to_string()
            });
            if f.is_extern {
                markers.push("`extern`".to_string());
            }
            if f.uses.is_empty() {
                markers.push("`pure`".to_string());
            } else {
                let caps: Vec<String> = f.uses.iter().map(|c| format!("`{}`", c)).collect();
                markers.push(format!("uses: {}", caps.join(", ")));
            }
            out.push_str(&format!("\n_Markers:_ {}\n", markers.join(", ")));

            if let Some(doc) = extract_doc_comment(&lines, f.span.line) {
                out.push('\n');
                out.push_str(&doc);
                out.push('\n');
            }

            out.push_str(&format!("\n```isurus\n{}\n```\n", format_fn_signature(f)));

            if !f.pre.is_empty() || !f.post.is_empty() {
                out.push_str("\n**Contracts:**\n\n");
                for pre in &f.pre {
                    out.push_str(&format!("- `pre {}`\n", expr_to_string(&pre.expr)));
                }
                for post in &f.post {
                    out.push_str(&format!(
                        "- `post ({}) => {}`\n",
                        post.result_name,
                        expr_to_string(&post.expr)
                    ));
                }
            }
        }
    }

    out
}

fn format_fn_signature(f: &FnDecl) -> String {
    let vis = if f.is_pub { "pub " } else { "" };
    let ext = if f.is_extern { "extern " } else { "" };
    let tp = if f.type_params.is_empty() {
        String::new()
    } else {
        format!("[{}]", f.type_params.join(", "))
    };
    let params: Vec<String> = f
        .params
        .iter()
        .map(|p| format!("{}: {}", p.name, p.ty.display()))
        .collect();
    let ret = if f.ret_ty == Type::Unit {
        String::new()
    } else {
        format!(" -> {}", f.ret_ty.display())
    };
    let uses = if f.uses.is_empty() {
        String::new()
    } else {
        format!(" uses [{}]", f.uses.join(", "))
    };
    format!(
        "{}{}fn {}{}({}){}{}",
        vis,
        ext,
        f.name,
        tp,
        params.join(", "),
        ret,
        uses
    )
}

fn strip_comment_prefix(trimmed: &str) -> Option<&str> {
    if let Some(rest) = trimmed.strip_prefix("///") {
        Some(rest.strip_prefix(' ').unwrap_or(rest))
    } else if let Some(rest) = trimmed.strip_prefix("//") {
        Some(rest.strip_prefix(' ').unwrap_or(rest))
    } else {
        None
    }
}

fn extract_module_doc(lines: &[&str]) -> Option<String> {
    let mod_idx = lines.iter().position(|l| {
        let t = l.trim();
        t == "mod" || t.starts_with("mod ")
    })?;
    extract_doc_comment(lines, mod_idx + 1)
}

fn extract_doc_comment(lines: &[&str], item_line_1based: usize) -> Option<String> {
    if item_line_1based <= 1 {
        return None;
    }
    let mut idx = item_line_1based - 2;
    let mut collected = Vec::new();
    loop {
        let Some(line) = lines.get(idx) else {
            break;
        };
        let trimmed = line.trim();
        if let Some(text) = strip_comment_prefix(trimmed) {
            collected.push(text);
        } else {
            break;
        }
        if idx == 0 {
            break;
        }
        idx -= 1;
    }
    if collected.is_empty() {
        return None;
    }
    collected.reverse();
    Some(collected.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer;
    use crate::parser;

    fn doc_for(src: &str) -> String {
        let tokens = lexer::tokenize("test.isr", src).expect("lex ok");
        let module = parser::parse_module("test.isr", &tokens).expect("parse ok");
        generate_markdown(&module, src)
    }

    #[test]
    fn generates_module_structs_enums_and_functions() {
        let src = r#"// Core geometry types and helpers.
mod geom
import math

/// A 2D point.
pub struct Point {
    x: i64,
    y: i64,
}

// Result of classifying a point.
pub enum Quad {
    Origin,
    Offset(i64),
}

/// Pure distance-squared helper.
pub fn dist_sq(p: Point) -> i64
    pre p.x >= 0
    post (r) => r >= 0
{
    return p.x * p.x + p.y * p.y
}

fn log_point(p: Point) uses [IO] {
    print("ok")
}
"#;
        let md = doc_for(src);
        assert!(md.contains("# Module `geom`"));
        assert!(md.contains("Core geometry types and helpers."));
        assert!(md.contains("## Imports\n\n- `math`"));
        assert!(md.contains("## Structs"));
        assert!(md.contains("### `Point`"));
        assert!(md.contains("A 2D point."));
        assert!(md.contains("- `x: i64`"));
        assert!(md.contains("- `y: i64`"));
        assert!(md.contains("## Enums"));
        assert!(md.contains("### `Quad`"));
        assert!(md.contains("Result of classifying a point."));
        assert!(md.contains("- `Origin`"));
        assert!(md.contains("- `Offset(i64)`"));
        assert!(md.contains("## Functions"));
        assert!(md.contains("### `dist_sq`"));
        assert!(md.contains("`pub`, `pure`"));
        assert!(md.contains("Pure distance-squared helper."));
        assert!(md.contains("pub fn dist_sq(p: Point) -> i64"));
        assert!(md.contains("- `pre p.x >= 0`"));
        assert!(md.contains("- `post (r) => r >= 0`"));
        assert!(md.contains("### `log_point`"));
        assert!(md.contains("`private`, uses: `IO`"));
        assert!(md.contains("fn log_point(p: Point) uses [IO]"));
    }

    #[test]
    fn handles_linear_struct_and_type_params_and_blank_line_breaks_comment() {
        let src = r#"mod caps

// Detached comment should not attach.

pub linear struct Handle {
    fd: i64,
}

pub fn id[T](x: T) -> T {
    return x
}
"#;
        let md = doc_for(src);
        assert!(!md.contains("Detached comment should not attach."));
        assert!(md.contains("`pub`, `linear`"));
        assert!(md.contains("pub linear struct Handle {"));
        assert!(md.contains("pub fn id[T](x: T) -> T"));
    }

    #[test]
    fn handles_empty_structs_and_enums() {
        let src = r#"mod empty

struct Marker {}

enum Empty {}
"#;
        let md = doc_for(src);
        assert!(md.contains("struct Marker {}"));
        assert!(md.contains("enum Empty {}"));
        assert!(!md.contains("**Fields:**"));
        assert!(!md.contains("**Variants:**"));
    }
}
