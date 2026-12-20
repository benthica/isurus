use crate::ast::*;
use crate::checker::TypeInfo;
use crate::codegen_c;
use crate::diag::json_escape;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

fn is_fuzzable_param(ty: &Type) -> bool {
    matches!(ty, Type::I64 | Type::Bool | Type::Str)
}

fn is_fuzzable_fn(f: &FnDecl) -> bool {
    f.name != "main"
        && f.uses.is_empty()
        && (!f.pre.is_empty() || !f.post.is_empty())
        && !f.params.is_empty()
        && f.params.iter().all(|p| is_fuzzable_param(&p.ty))
}

/// Emits a self-contained C99 fuzz harness that tests every pure contracted function
/// with edge-case + PRNG inputs, filtering by `pre` and catching `post` failures via setjmp/longjmp.
pub fn emit_fuzz_c(module: &Module, type_info: &TypeInfo, iters: usize) -> (String, usize) {
    // Strip `main` from emitted module so the fuzz harness provides its own `int main(void)`
    let mut stripped = module.clone();
    stripped.functions.retain(|f| f.name != "main");
    let mut base_c = codegen_c::emit_c(&stripped, type_info);

    // Intercept ur_contract_fail via setjmp/longjmp in fuzz mode
    let fuzz_hook = r#"
#include <setjmp.h>
static jmp_buf __ur_fuzz_jmp;
static const char* __ur_fuzz_fail_kind = NULL;
static const char* __ur_fuzz_fail_fn = NULL;
static const char* __ur_fuzz_fail_expr = NULL;
static int __ur_fuzz_fail_line = 0;

static void ur_fuzz_contract_fail(const char* kind, const char* fn_name, const char* expr, int line) {
    __ur_fuzz_fail_kind = kind;
    __ur_fuzz_fail_fn = fn_name;
    __ur_fuzz_fail_expr = expr;
    __ur_fuzz_fail_line = line;
    longjmp(__ur_fuzz_jmp, 1);
}
#define ur_contract_fail ur_fuzz_contract_fail
"#;

    base_c = base_c.replacen(
        "#include \"ur_rt.h\"\n",
        &format!("#include \"ur_rt.h\"\n{}\n", fuzz_hook),
        1,
    );

    let targets: Vec<&FnDecl> = module.functions.iter().filter(|f| is_fuzzable_fn(f)).collect();

    let mut harness = String::new();
    harness.push_str(r#"
static uint64_t __ur_rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t __ur_rng_next(void) {
    uint64_t x = __ur_rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    __ur_rng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static int64_t __ur_fuzz_i64(int iter) {
    static const int64_t edges[] = {
        0, 1, -1, 2, -2, 10, -10, 42, -42, 100, -100,
        1024, 8080, 65535, 65536, -65536, 1000000, -1000000
    };
    int n_edges = (int)(sizeof(edges) / sizeof(edges[0]));
    if (iter < n_edges) return edges[iter];
    int64_t r = (int64_t)(__ur_rng_next() % 200001ULL) - 100000LL;
    return r;
}

static bool __ur_fuzz_bool(int iter) {
    if (iter == 0) return false;
    if (iter == 1) return true;
    return (__ur_rng_next() & 1ULL) != 0;
}

static ur_str __ur_fuzz_str(int iter) {
    static const ur_str corpus[] = { "", "a", "ur", "hello", "12345", "long-test-string-value" };
    int n = (int)(sizeof(corpus) / sizeof(corpus[0]));
    if (iter < n) return corpus[iter];
    return corpus[__ur_rng_next() % (uint64_t)n];
}

int main(void) {
    int total_passed = 0;
    int total_skipped_pre = 0;
    int total_failed = 0;
"#);

    for f in &targets {
        harness.push_str(&format!("    /* Fuzz target: {} */\n", f.name));
        harness.push_str(&format!(
            "    for (int __i = 0; __i < {}; __i++) {{\n",
            iters
        ));
        let mut arg_names = Vec::new();
        for (idx, p) in f.params.iter().enumerate() {
            let aname = format!("__a{}", idx);
            match p.ty {
                Type::I64 => harness.push_str(&format!(
                    "        int64_t {} = __ur_fuzz_i64(__i + {});\n",
                    aname, idx
                )),
                Type::Bool => harness.push_str(&format!(
                    "        bool {} = __ur_fuzz_bool(__i + {});\n",
                    aname, idx
                )),
                Type::Str => harness.push_str(&format!(
                    "        ur_str {} = __ur_fuzz_str(__i + {});\n",
                    aname, idx
                )),
                _ => {}
            }
            arg_names.push(aname);
        }
        harness.push_str("        if (setjmp(__ur_fuzz_jmp) == 0) {\n");
        harness.push_str(&format!(
            "            (void)ur_fn_{}({});\n",
            f.name,
            arg_names.join(", ")
        ));
        harness.push_str("            total_passed++;\n");
        harness.push_str("        } else {\n");
        harness.push_str("            if (__ur_fuzz_fail_kind && strcmp(__ur_fuzz_fail_kind, \"pre\") == 0) {\n");
        harness.push_str("                total_skipped_pre++;\n");
        harness.push_str("            } else {\n");
        harness.push_str("                total_failed++;\n");
        harness.push_str(&format!(
            "                printf(\"COUNTEREXAMPLE|{}|%s|%d|\", __ur_fuzz_fail_expr ? __ur_fuzz_fail_expr : \"\", __ur_fuzz_fail_line);\n",
            f.name
        ));
        for (idx, p) in f.params.iter().enumerate() {
            let sep = if idx + 1 < f.params.len() { ", " } else { "" };
            match p.ty {
                Type::I64 => harness.push_str(&format!(
                    "                printf(\"{}=%lld{}\", (long long)__a{});\n",
                    p.name, sep, idx
                )),
                Type::Bool => harness.push_str(&format!(
                    "                printf(\"{}=%s{}\", __a{} ? \"true\" : \"false\");\n",
                    p.name, sep, idx
                )),
                Type::Str => harness.push_str(&format!(
                    "                printf(\"{}=\\\"%s\\\"{}\", __a{});\n",
                    p.name, sep, idx
                )),
                _ => {}
            }
        }
        harness.push_str("                printf(\"\\n\");\n");
        harness.push_str("                break;\n");
        harness.push_str("            }\n");
        harness.push_str("        }\n");
        harness.push_str("    }\n");
    }

    harness.push_str(
        "    printf(\"SUMMARY|%d|%d|%d\\n\", total_passed, total_skipped_pre, total_failed);\n",
    );
    harness.push_str("    return total_failed > 0 ? 1 : 0;\n");
    harness.push_str("}\n");

    base_c.push_str(&harness);
    (base_c, targets.len())
}

pub struct FuzzReport {
    pub ok: bool,
    pub targets: usize,
    pub passed: usize,
    pub skipped_pre: usize,
    pub failed: usize,
    pub counterexamples: Vec<(String, String, usize, String)>, // (fn, expr, line, args)
}

impl FuzzReport {
    pub fn format_human(&self) -> String {
        let mut out = format!(
            "FUZZ: targets={}, passed={}, skipped_pre={}, failed={}\n",
            self.targets, self.passed, self.skipped_pre, self.failed
        );
        for (fname, expr, line, args) in &self.counterexamples {
            out.push_str(&format!(
                "  [FAIL] {}({}) violated post-contract '{}' (line {})\n",
                fname, args, expr, line
            ));
        }
        out
    }

    pub fn to_json(&self) -> String {
        let ces: Vec<String> = self
            .counterexamples
            .iter()
            .map(|(fname, expr, line, args)| {
                format!(
                    "{{\"function\":\"{}\",\"args\":\"{}\",\"violated_post\":\"{}\",\"line\":{}}}",
                    json_escape(fname),
                    json_escape(args),
                    json_escape(expr),
                    line
                )
            })
            .collect();
        format!(
            "{{\"ok\":{},\"targets\":{},\"passed\":{},\"skipped_pre\":{},\"failed\":{},\"counterexamples\":[{}]}}",
            self.ok,
            self.targets,
            self.passed,
            self.skipped_pre,
            self.failed,
            ces.join(",")
        )
    }
}

pub fn run_fuzz(
    module: &Module,
    type_info: &TypeInfo,
    iters: usize,
    rt_dir: &Path,
) -> Result<FuzzReport, String> {
    let (c_code, target_count) = emit_fuzz_c(module, type_info, iters);
    let pid = std::process::id();
    let tmp_c = env::temp_dir().join(format!("ur_fuzz_{}.c", pid));
    let tmp_bin = env::temp_dir().join(format!("ur_fuzz_{}", pid));

    fs::write(&tmp_c, &c_code).map_err(|e| format!("failed to write fuzz C file: {}", e))?;
    let compile = Command::new("cc")
        .arg("-std=c99")
        .arg("-O2")
        .arg("-pthread")
        .arg("-I")
        .arg(rt_dir)
        .arg(&tmp_c)
        .arg("-o")
        .arg(&tmp_bin)
        .output()
        .map_err(|e| format!("failed to invoke cc: {}", e))?;
    let _ = fs::remove_file(&tmp_c);

    if !compile.status.success() {
        let _ = fs::remove_file(&tmp_bin);
        return Err(format!(
            "fuzz C compile error:\n{}",
            String::from_utf8_lossy(&compile.stderr)
        ));
    }

    let run = Command::new(&tmp_bin)
        .output()
        .map_err(|e| format!("failed to execute fuzz binary: {}", e))?;
    let _ = fs::remove_file(&tmp_bin);

    let stdout = String::from_utf8_lossy(&run.stdout);
    let mut passed = 0;
    let mut skipped_pre = 0;
    let mut failed = 0;
    let mut counterexamples = Vec::new();

    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("COUNTEREXAMPLE|") {
            let parts: Vec<&str> = rest.splitn(4, '|').collect();
            if parts.len() == 4 {
                counterexamples.push((
                    parts[0].to_string(),
                    parts[1].to_string(),
                    parts[2].parse().unwrap_or(0),
                    parts[3].to_string(),
                ));
            }
        } else if let Some(rest) = line.strip_prefix("SUMMARY|") {
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() == 3 {
                passed = parts[0].parse().unwrap_or(0);
                skipped_pre = parts[1].parse().unwrap_or(0);
                failed = parts[2].parse().unwrap_or(0);
            }
        }
    }

    Ok(FuzzReport {
        ok: failed == 0,
        targets: target_count,
        passed,
        skipped_pre,
        failed,
        counterexamples,
    })
}
