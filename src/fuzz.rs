use crate::ast::*;
use crate::checker::TypeInfo;
use crate::codegen_c;
use crate::diag::json_escape;
use std::env;
use std::fs;
use std::process::Command;

fn is_fuzzable_param(ty: &Type) -> bool {
    matches!(
        ty,
        Type::I64 | Type::U8 | Type::U32 | Type::U64 | Type::Bool | Type::Str
    )
}

fn c_param_type(ty: &Type) -> &'static str {
    match ty {
        Type::I64 => "int64_t",
        Type::U8 => "uint8_t",
        Type::U32 => "uint32_t",
        Type::U64 => "uint64_t",
        Type::Bool => "bool",
        Type::Str => "isurus_str",
        _ => "int64_t",
    }
}

fn is_fuzzable_fn(f: &FnDecl) -> bool {
    f.name != "main"
        && f.uses.is_empty()
        && (!f.pre.is_empty() || !f.post.is_empty())
        && !f.params.is_empty()
        && f.params.iter().all(|p| is_fuzzable_param(&p.ty))
}

/// Emits a self-contained C99 fuzz harness that tests every pure contracted function
/// with edge-case + PRNG inputs, filtering by `pre`, catching `post` failures via setjmp/longjmp,
/// and shrinking counterexamples via multi-pass delta-debugging / binary search.
pub fn emit_fuzz_c(module: &Module, type_info: &TypeInfo, iters: usize) -> (String, usize) {
    // Strip `main` from emitted module so the fuzz harness provides its own `int main(void)`
    let mut stripped = module.clone();
    stripped.functions.retain(|f| f.name != "main");

    // Intercept isurus_contract_fail via setjmp/longjmp in fuzz mode
    let fuzz_hook = r#"
#include <setjmp.h>
static jmp_buf __isurus_fuzz_jmp;
static const char* __isurus_fuzz_fail_kind = NULL;
static const char* __isurus_fuzz_fail_fn = NULL;
static const char* __isurus_fuzz_fail_expr = NULL;
static int __isurus_fuzz_fail_line = 0;

static void isurus_fuzz_contract_fail(const char* kind, const char* fn_name, const char* expr, int line) {
    __isurus_fuzz_fail_kind = kind;
    __isurus_fuzz_fail_fn = fn_name;
    __isurus_fuzz_fail_expr = expr;
    __isurus_fuzz_fail_line = line;
    longjmp(__isurus_fuzz_jmp, 1);
}
#define isurus_contract_fail isurus_fuzz_contract_fail
"#;

    let mut base_c = codegen_c::emit_with_hook(&stripped, type_info, fuzz_hook);

    let targets: Vec<&FnDecl> = module.functions.iter().filter(|f| is_fuzzable_fn(f)).collect();

    let mut harness = String::new();
    harness.push_str(r#"
static uint64_t __isurus_rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t __isurus_rng_next(void) {
    uint64_t x = __isurus_rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    __isurus_rng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static int64_t __isurus_fuzz_i64(int iter) {
    static const int64_t edges[] = {
        0, 1, -1, 2, -2, 10, -10, 42, -42, 100, -100,
        1024, 8080, 65535, 65536, -65536, 1000000, -1000000
    };
    int n_edges = (int)(sizeof(edges) / sizeof(edges[0]));
    if (iter < n_edges) return edges[iter];
    int64_t r = (int64_t)(__isurus_rng_next() % 200001ULL) - 100000LL;
    return r;
}

static uint64_t __isurus_fuzz_u64(int iter) {
    static const uint64_t edges[] = {
        0ULL, 1ULL, 2ULL, 10ULL, 42ULL, 100ULL, 255ULL,
        1024ULL, 65535ULL, 65536ULL, 1000000ULL
    };
    int n_edges = (int)(sizeof(edges) / sizeof(edges[0]));
    if (iter < n_edges) return edges[iter];
    return __isurus_rng_next() % 200001ULL;
}

static uint32_t __isurus_fuzz_u32(int iter) {
    return (uint32_t)__isurus_fuzz_u64(iter);
}

static uint8_t __isurus_fuzz_u8(int iter) {
    static const uint8_t edges[] = { 0, 1, 2, 10, 42, 100, 127, 128, 255 };
    int n_edges = (int)(sizeof(edges) / sizeof(edges[0]));
    if (iter < n_edges) return edges[iter];
    return (uint8_t)(__isurus_rng_next() & 0xffULL);
}

static bool __isurus_fuzz_bool(int iter) {
    if (iter == 0) return false;
    if (iter == 1) return true;
    return (__isurus_rng_next() & 1ULL) != 0;
}

static isurus_str __isurus_fuzz_str(int iter) {
    static const isurus_str corpus[] = { "", "a", "isurus", "hello", "12345", "long-test-string-value" };
    int n = (int)(sizeof(corpus) / sizeof(corpus[0]));
    if (iter < n) return corpus[iter];
    return corpus[__isurus_rng_next() % (uint64_t)n];
}
"#);

    for (t_idx, f) in targets.iter().enumerate() {
        let params_sig: Vec<String> = f
            .params
            .iter()
            .enumerate()
            .map(|(i, p)| format!("{} __p{}", c_param_type(&p.ty), i))
            .collect();
        let call_args: Vec<String> = (0..f.params.len()).map(|i| format!("__p{}", i)).collect();
        harness.push_str(&format!(
            "static int __isurus_fuzz_try_{}({}) {{\n",
            t_idx,
            params_sig.join(", ")
        ));
        harness.push_str("    __isurus_fuzz_fail_kind = NULL;\n");
        harness.push_str("    if (setjmp(__isurus_fuzz_jmp) == 0) {\n");
        harness.push_str(&format!(
            "        (void)isurus_fn_{}({});\n",
            f.name,
            call_args.join(", ")
        ));
        harness.push_str("        return 0;\n");
        harness.push_str("    }\n");
        harness.push_str("    return (__isurus_fuzz_fail_kind && strcmp(__isurus_fuzz_fail_kind, \"post\") == 0) ? 1 : 0;\n");
        harness.push_str("}\n");
    }

    harness.push_str(
        "\nint main(void) {\n    int total_passed = 0;\n    int total_skipped_pre = 0;\n    int total_failed = 0;\n",
    );

    for (t_idx, f) in targets.iter().enumerate() {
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
                    "        int64_t {} = __isurus_fuzz_i64(__i + {});\n",
                    aname, idx
                )),
                Type::U8 => harness.push_str(&format!(
                    "        uint8_t {} = __isurus_fuzz_u8(__i + {});\n",
                    aname, idx
                )),
                Type::U32 => harness.push_str(&format!(
                    "        uint32_t {} = __isurus_fuzz_u32(__i + {});\n",
                    aname, idx
                )),
                Type::U64 => harness.push_str(&format!(
                    "        uint64_t {} = __isurus_fuzz_u64(__i + {});\n",
                    aname, idx
                )),
                Type::Bool => harness.push_str(&format!(
                    "        bool {} = __isurus_fuzz_bool(__i + {});\n",
                    aname, idx
                )),
                Type::Str => harness.push_str(&format!(
                    "        isurus_str {} = __isurus_fuzz_str(__i + {});\n",
                    aname, idx
                )),
                _ => {}
            }
            arg_names.push(aname);
        }
        let args_csv = arg_names.join(", ");
        harness.push_str("        if (setjmp(__isurus_fuzz_jmp) == 0) {\n");
        harness.push_str(&format!(
            "            (void)isurus_fn_{}({});\n",
            f.name, args_csv
        ));
        harness.push_str("            total_passed++;\n");
        harness.push_str("        } else {\n");
        harness.push_str("            if (__isurus_fuzz_fail_kind && strcmp(__isurus_fuzz_fail_kind, \"pre\") == 0) {\n");
        harness.push_str("                total_skipped_pre++;\n");
        harness.push_str("            } else {\n");
        harness.push_str("                total_failed++;\n");
        harness.push_str("                const char* __fail_expr = __isurus_fuzz_fail_expr ? __isurus_fuzz_fail_expr : \"\";\n");
        harness.push_str("                int __fail_line = __isurus_fuzz_fail_line;\n");
        harness.push_str("                int __shrink_steps = 0;\n");

        harness.push_str("                for (int __pass = 0; __pass < 4; __pass++) {\n");
        harness.push_str("                    int __changed = 0;\n");
        for (idx, p) in f.params.iter().enumerate() {
            let aname = format!("__a{}", idx);
            let try_call = |cand: &str| -> String {
                let mut call_ps = arg_names.clone();
                call_ps[idx] = cand.to_string();
                format!("__isurus_fuzz_try_{}({})", t_idx, call_ps.join(", "))
            };
            match p.ty {
                Type::I64 => {
                    let try_zero = try_call("0");
                    let try_neg = try_call(&format!("-{}", aname));
                    let try_mid = try_call("__mid");
                    let try_nudge = try_call("__nudge");
                    harness.push_str(&format!(
                        r#"                    if ({aname} != 0 && {try_zero}) {{
                        {aname} = 0; __shrink_steps++; __changed = 1;
                    }} else {{
                        if ({aname} < 0 && {aname} != INT64_MIN && {try_neg}) {{
                            {aname} = -{aname}; __shrink_steps++; __changed = 1;
                        }}
                        int64_t __lo = 0, __hi = {aname};
                        for (int __s = 0; __s < 32 && __lo != __hi; __s++) {{
                            int64_t __mid = __lo + (__hi - __lo) / 2;
                            if (__mid == __hi) break;
                            if ({try_mid}) {{
                                {aname} = __mid; __hi = __mid; __shrink_steps++; __changed = 1;
                            }} else {{
                                __lo = __mid;
                            }}
                        }}
                        if ({aname} != 0) {{
                            int64_t __nudge = {aname} > 0 ? {aname} - 1 : {aname} + 1;
                            if ({try_nudge}) {{
                                {aname} = __nudge; __shrink_steps++; __changed = 1;
                            }}
                        }}
                    }}
"#
                    ));
                }
                Type::U8 | Type::U32 | Type::U64 => {
                    let ct = c_param_type(&p.ty);
                    let try_zero = try_call("0");
                    let try_mid = try_call(&format!("({})__mid", ct));
                    let try_nudge = try_call(&format!("({})({} - 1)", ct, aname));
                    harness.push_str(&format!(
                        r#"                    if ({aname} != 0 && {try_zero}) {{
                        {aname} = 0; __shrink_steps++; __changed = 1;
                    }} else if ({aname} > 0) {{
                        uint64_t __lo = 0, __hi = (uint64_t){aname};
                        for (int __s = 0; __s < 32 && __lo < __hi; __s++) {{
                            uint64_t __mid = __lo + (__hi - __lo) / 2;
                            if (__mid == __hi) break;
                            if ({try_mid}) {{
                                {aname} = ({ct})__mid; __hi = __mid; __shrink_steps++; __changed = 1;
                            }} else {{
                                __lo = __mid + 1;
                            }}
                        }}
                        if ({aname} > 0 && {try_nudge}) {{
                            {aname} = ({ct})({aname} - 1); __shrink_steps++; __changed = 1;
                        }}
                    }}
"#
                    ));
                }
                Type::Bool => {
                    let try_false = try_call("false");
                    harness.push_str(&format!(
                        "                    if ({aname} && {try_false}) {{ {aname} = false; __shrink_steps++; __changed = 1; }}\n"
                    ));
                }
                Type::Str => {
                    let try_empty = try_call("\"\"");
                    let try_buf = try_call("__sbuf");
                    harness.push_str(&format!(
                        r#"                    if ({aname}[0] != '\0') {{
                        static char __best_s_{idx}[256];
                        char __sbuf[256];
                        size_t __slen = strlen({aname});
                        if (__slen > 255) __slen = 255;
                        memcpy(__sbuf, {aname}, __slen);
                        __sbuf[__slen] = '\0';
                        if ({try_empty}) {{
                            __best_s_{idx}[0] = '\0';
                            {aname} = __best_s_{idx};
                            __shrink_steps++; __changed = 1;
                        }} else {{
                            while (__slen > 1) {{
                                size_t __half = __slen / 2;
                                char __saved = __sbuf[__half];
                                __sbuf[__half] = '\0';
                                if ({try_buf}) {{
                                    __slen = __half; __shrink_steps++; __changed = 1;
                                    continue;
                                }}
                                __sbuf[__half] = __saved;
                                __sbuf[__slen - 1] = '\0';
                                if ({try_buf}) {{
                                    __slen--; __shrink_steps++; __changed = 1;
                                    continue;
                                }}
                                __sbuf[__slen - 1] = __saved;
                                break;
                            }}
                            memcpy(__best_s_{idx}, __sbuf, __slen + 1);
                            {aname} = __best_s_{idx};
                        }}
                    }}
"#
                    ));
                }
                _ => {}
            }
        }
        harness.push_str("                    if (!__changed) break;\n");
        harness.push_str("                }\n");

        harness.push_str(&format!(
            "                printf(\"COUNTEREXAMPLE|{}|%s|%d|%d|\", __fail_expr, __fail_line, __shrink_steps);\n",
            f.name
        ));
        for (idx, p) in f.params.iter().enumerate() {
            let sep = if idx + 1 < f.params.len() { ", " } else { "" };
            match p.ty {
                Type::I64 => harness.push_str(&format!(
                    "                printf(\"{}=%lld{}\", (long long)__a{});\n",
                    p.name, sep, idx
                )),
                Type::U8 | Type::U32 | Type::U64 => harness.push_str(&format!(
                    "                printf(\"{}=%llu{}\", (unsigned long long)__a{});\n",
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
    pub counterexamples: Vec<(String, String, usize, String)>,
    pub shrink_steps: Vec<usize>,
}

impl FuzzReport {
    pub fn format_human(&self) -> String {
        let mut out = format!(
            "FUZZ: targets={}, passed={}, skipped_pre={}, failed={}\n",
            self.targets, self.passed, self.skipped_pre, self.failed
        );
        for (i, (fname, expr, line, args)) in self.counterexamples.iter().enumerate() {
            let steps = self.shrink_steps.get(i).copied().unwrap_or(0);
            if steps > 0 {
                out.push_str(&format!(
                    "  [FAIL] {}({}) violated post-contract '{}' (line {}, shrunk in {} steps)\n",
                    fname, args, expr, line, steps
                ));
            } else {
                out.push_str(&format!(
                    "  [FAIL] {}({}) violated post-contract '{}' (line {})\n",
                    fname, args, expr, line
                ));
            }
        }
        out
    }

    pub fn to_json(&self) -> String {
        let ces: Vec<String> = self
            .counterexamples
            .iter()
            .enumerate()
            .map(|(i, (fname, expr, line, args))| {
                let steps = self.shrink_steps.get(i).copied().unwrap_or(0);
                format!(
                    "{{\"function\":\"{}\",\"args\":\"{}\",\"violated_post\":\"{}\",\"line\":{},\"shrink_steps\":{}}}",
                    json_escape(fname),
                    json_escape(args),
                    json_escape(expr),
                    line,
                    steps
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
) -> Result<FuzzReport, String> {
    let (c_code, target_count) = emit_fuzz_c(module, type_info, iters);
    let pid = std::process::id();
    let tmp_c = env::temp_dir().join(format!("isurus_fuzz_{}.c", pid));
    let tmp_bin = crate::cc::exe_path(&env::temp_dir().join(format!("isurus_fuzz_{}", pid)));

    fs::write(&tmp_c, &c_code).map_err(|e| format!("failed to write fuzz C file: {}", e))?;
    let compile = crate::cc::compile_c(&tmp_c, &tmp_bin, crate::cc::OptLevel::O2);
    let _ = fs::remove_file(&tmp_c);

    if let Err(err) = compile {
        let _ = fs::remove_file(&tmp_bin);
        return Err(format!("fuzz C compile error:\n{}", err));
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
    let mut shrink_steps = Vec::new();

    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("COUNTEREXAMPLE|") {
            let parts: Vec<&str> = rest.splitn(5, '|').collect();
            if parts.len() == 5 {
                counterexamples.push((
                    parts[0].to_string(),
                    parts[1].to_string(),
                    parts[2].parse().unwrap_or(0),
                    parts[4].to_string(),
                ));
                shrink_steps.push(parts[3].parse().unwrap_or(0));
            } else {
                let parts4: Vec<&str> = rest.splitn(4, '|').collect();
                if parts4.len() == 4 {
                    counterexamples.push((
                        parts4[0].to_string(),
                        parts4[1].to_string(),
                        parts4[2].parse().unwrap_or(0),
                        parts4[3].to_string(),
                    ));
                    shrink_steps.push(0);
                }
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
        shrink_steps,
    })
}
