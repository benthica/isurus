use crate::ast::*;
use crate::checker::TypeInfo;
use crate::codegen_c;
use crate::diag::json_escape;
use std::env;
use std::fs;
use std::process::Command;

/// Deterministic default seed used when `--seed` is not supplied. Keeping it
/// fixed means `isurus fuzz` and `isurus test` property suites are reproducible
/// across machines and operating systems.
pub const DEFAULT_FUZZ_SEED: u64 = 0x9e3779b97f4a7c15;

/// Returns the effective seed (never zero) and its portable replay token.
pub fn effective_seed(seed: u64) -> u64 {
    if seed == 0 {
        DEFAULT_FUZZ_SEED
    } else {
        seed
    }
}

pub fn format_replay_token(seed: u64) -> String {
    format!("isr1_{:016x}", effective_seed(seed))
}

/// Parses `--seed` values: decimal, `0x` hex, or an `isr1_<hex>` replay token.
pub fn parse_seed_arg(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty --seed value".to_string());
    }
    let parsed = if let Some(hex) = s.strip_prefix("isr1_") {
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid replay token '{}'", s))?
    } else if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex seed '{}'", s))?
    } else {
        s.parse::<u64>()
            .map_err(|_| format!("invalid seed '{}': expected a u64, 0x hex, or isr1_ token", s))?
    };
    Ok(effective_seed(parsed))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HarnessMode {
    /// Every pure function with a `pre`/`post` contract and fuzzable params.
    Contracts,
    /// Functions named `prop_*` or `test_prop_*` with contracts and fuzzable params.
    Properties,
}

fn is_fuzzable_param(ty: &Type) -> bool {
    matches!(
        ty,
        Type::I64
            | Type::U8
            | Type::U32
            | Type::U64
            | Type::F32
            | Type::F64
            | Type::Bool
            | Type::Str
    )
}

fn c_param_type(ty: &Type) -> &'static str {
    match ty {
        Type::I64 => "int64_t",
        Type::U8 => "uint8_t",
        Type::U32 => "uint32_t",
        Type::U64 => "uint64_t",
        Type::F32 => "float",
        Type::F64 => "double",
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

pub fn is_property_fn(f: &FnDecl) -> bool {
    (f.name.starts_with("prop_") || f.name.starts_with("test_prop_")) && is_fuzzable_fn(f)
}

fn is_target_fn(f: &FnDecl, mode: HarnessMode) -> bool {
    match mode {
        HarnessMode::Contracts => is_fuzzable_fn(f),
        HarnessMode::Properties => is_property_fn(f),
    }
}

/// Emits a self-contained C99 fuzz harness that tests every pure contracted function
/// with edge-case + PRNG inputs, filtering by `pre` and catching `post` failures via setjmp/longjmp.
#[allow(dead_code)]
pub fn emit_fuzz_c(module: &Module, type_info: &TypeInfo, iters: usize) -> (String, usize) {
    let (c, targets) = emit_harness_c(
        module,
        type_info,
        iters,
        DEFAULT_FUZZ_SEED,
        HarnessMode::Contracts,
    );
    (c, targets.len())
}

pub fn emit_harness_c(
    module: &Module,
    type_info: &TypeInfo,
    iters: usize,
    seed: u64,
    mode: HarnessMode,
) -> (String, Vec<String>) {
    let seed = effective_seed(seed);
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

    let targets: Vec<&FnDecl> = module
        .functions
        .iter()
        .filter(|f| is_target_fn(f, mode))
        .collect();

    let mut harness = String::new();
    harness.push_str(&format!(
        r#"
#define ISURUS_FUZZ_SEED 0x{:016x}ULL
static uint64_t __isurus_rng_state = 0x{:016x}ULL;
"#,
        seed, seed
    ));
    harness.push_str(r#"static uint64_t __isurus_rng_next(void) {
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
        1024, 8080, 65535, 65536, -65536, 1000000, -1000000,
        (int64_t)INT32_MAX, (int64_t)INT32_MIN, INT64_MAX, INT64_MIN
    };
    int n_edges = (int)(sizeof(edges) / sizeof(edges[0]));
    if (iter < n_edges) return edges[iter];
    int64_t r = (int64_t)(__isurus_rng_next() % 200001ULL) - 100000LL;
    return r;
}

static uint8_t __isurus_fuzz_u8(int iter) {
    static const uint8_t edges[] = { 0, 1, 2, 10, 42, 100, 127, 128, 255 };
    int n_edges = (int)(sizeof(edges) / sizeof(edges[0]));
    if (iter < n_edges) return edges[iter];
    return (uint8_t)(__isurus_rng_next() & 0xFFULL);
}

static uint32_t __isurus_fuzz_u32(int iter) {
    static const uint32_t edges[] = { 0, 1, 2, 10, 42, 100, 1024, 65535, 65536, 1000000, UINT32_MAX };
    int n_edges = (int)(sizeof(edges) / sizeof(edges[0]));
    if (iter < n_edges) return edges[iter];
    return (uint32_t)(__isurus_rng_next() % 1000001ULL);
}

static uint64_t __isurus_fuzz_u64(int iter) {
    static const uint64_t edges[] = { 0, 1, 2, 10, 42, 100, 1024, 65535, 65536, 1000000, (uint64_t)UINT32_MAX, UINT64_MAX };
    int n_edges = (int)(sizeof(edges) / sizeof(edges[0]));
    if (iter < n_edges) return edges[iter];
    return __isurus_rng_next() % 1000001ULL;
}

static double __isurus_fuzz_f64(int iter) {
    static const double edges[] = {
        0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 2.0, -2.0, 10.0, -10.0,
        100.0, -100.0, 1024.0, -1024.0, 1e300, -1e300,
        (1.0 / 0.0), (-1.0 / 0.0), (0.0 / 0.0)
    };
    int n_edges = (int)(sizeof(edges) / sizeof(edges[0]));
    if (iter < n_edges) return edges[iter];
    return ((double)(int64_t)(__isurus_rng_next() % 200001ULL) - 100000.0) / 100.0;
}

static float __isurus_fuzz_f32(int iter) {
    return (float)__isurus_fuzz_f64(iter);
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

    for f in &targets {
        let sig_params: Vec<String> = f
            .params
            .iter()
            .enumerate()
            .map(|(idx, p)| format!("{} __p{}", c_param_type(&p.ty), idx))
            .collect();
        let call_args: Vec<String> = (0..f.params.len()).map(|idx| format!("__p{}", idx)).collect();
        harness.push_str(&format!(
            "static int __isurus_probe_{}({}, const char** out_expr, int* out_line) {{\n",
            f.name,
            sig_params.join(", ")
        ));
        harness.push_str("    if (setjmp(__isurus_fuzz_jmp) == 0) {\n");
        harness.push_str(&format!(
            "        (void)isurus_fn_{}({});\n",
            f.name,
            call_args.join(", ")
        ));
        harness.push_str("        return 0;\n");
        harness.push_str("    } else {\n");
        harness.push_str("        if (__isurus_fuzz_fail_kind && strcmp(__isurus_fuzz_fail_kind, \"pre\") == 0) {\n");
        harness.push_str("            return 1;\n");
        harness.push_str("        }\n");
        harness.push_str("        if (out_expr) *out_expr = __isurus_fuzz_fail_expr ? __isurus_fuzz_fail_expr : \"\";\n");
        harness.push_str("        if (out_line) *out_line = __isurus_fuzz_fail_line;\n");
        harness.push_str("        return 2;\n");
        harness.push_str("    }\n");
        harness.push_str("}\n\n");
    }

    harness.push_str(r#"int main(void) {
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
                Type::F32 => harness.push_str(&format!(
                    "        float {} = __isurus_fuzz_f32(__i + {});\n",
                    aname, idx
                )),
                Type::F64 => harness.push_str(&format!(
                    "        double {} = __isurus_fuzz_f64(__i + {});\n",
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
        let arg_list = arg_names.join(", ");
        harness.push_str("        const char* __fail_expr = \"\";\n");
        harness.push_str("        int __fail_line = 0;\n");
        harness.push_str(&format!(
            "        int __probe_res = __isurus_probe_{}({}, &__fail_expr, &__fail_line);\n",
            f.name, arg_list
        ));
        harness.push_str("        if (__probe_res == 0) {\n");
        harness.push_str("            total_passed++;\n");
        harness.push_str("        } else if (__probe_res == 1) {\n");
        harness.push_str("            total_skipped_pre++;\n");
        harness.push_str("        } else {\n");
        harness.push_str("            total_failed++;\n");
        harness.push_str("            int __shrink_steps = 0;\n");
        harness.push_str("            int __shrink_budget = 64;\n");

        // Allocate owned buffers for Str params so we can mutate & free after printing
        for (idx, p) in f.params.iter().enumerate() {
            if matches!(p.ty, Type::Str) {
                harness.push_str(&format!("            char* __sbuf_{} = NULL;\n", idx));
            }
        }

        // Shrink each parameter in order
        for (idx, p) in f.params.iter().enumerate() {
            let aname = format!("__a{}", idx);
            match p.ty {
                Type::I64 => {
                    harness.push_str(&format!(
                        "            if ({aname} != 0 && __shrink_budget > 0) {{\n\
                         \x20               int64_t __orig = {aname};\n\
                         \x20               bool __done_q = false;\n\
                         \x20               int64_t __qs[3] = {{ 0, 1, -1 }};\n\
                         \x20               for (int __qi = 0; __qi < 3 && __shrink_budget > 0; __qi++) {{\n\
                         \x20                   int64_t __c = __qs[__qi];\n\
                         \x20                   if (__c == {aname}) continue;\n\
                         \x20                   if ((__c < 0 && __orig > 0) || (__c > 0 && __orig < 0)) continue;\n\
                         \x20                   {aname} = __c;\n\
                         \x20                   __shrink_budget--;\n\
                         \x20                   if (__isurus_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                       __shrink_steps++;\n\
                         \x20                       __done_q = true;\n\
                         \x20                       break;\n\
                         \x20                   }} else {{\n\
                         \x20                       {aname} = __orig;\n\
                         \x20                   }}\n\
                         \x20               }}\n\
                         \x20               if (!__done_q && {aname} != 0) {{\n\
                         \x20                   int64_t __lo = 0;\n\
                         \x20                   int64_t __hi = {aname};\n\
                         \x20                   while (__shrink_budget > 0) {{\n\
                         \x20                       int64_t __mid = __lo / 2 + __hi / 2 + ((__lo % 2 + __hi % 2) / 2);\n\
                         \x20                       if (__mid == __lo || __mid == __hi) break;\n\
                         \x20                       {aname} = __mid;\n\
                         \x20                       __shrink_budget--;\n\
                         \x20                       if (__isurus_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                           __hi = __mid;\n\
                         \x20                           __shrink_steps++;\n\
                         \x20                       }} else {{\n\
                         \x20                           {aname} = __hi;\n\
                         \x20                           __lo = __mid;\n\
                         \x20                       }}\n\
                         \x20                   }}\n\
                         \x20               }}\n\
                         \x20           }}\n",
                        aname = aname,
                        fn = f.name,
                        args = arg_list
                    ));
                }
                Type::U8 | Type::U32 | Type::U64 => {
                    let cty = c_param_type(&p.ty);
                    harness.push_str(&format!(
                        "            if ({aname} != 0 && __shrink_budget > 0) {{\n\
                         \x20               uint64_t __orig = (uint64_t){aname};\n\
                         \x20               bool __done_q = false;\n\
                         \x20               uint64_t __qs[2] = {{ 0, 1 }};\n\
                         \x20               for (int __qi = 0; __qi < 2 && __shrink_budget > 0; __qi++) {{\n\
                         \x20                   uint64_t __c = __qs[__qi];\n\
                         \x20                   if (__c >= __orig) continue;\n\
                         \x20                   {aname} = ({cty})__c;\n\
                         \x20                   __shrink_budget--;\n\
                         \x20                   if (__isurus_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                       __shrink_steps++;\n\
                         \x20                       __done_q = true;\n\
                         \x20                       break;\n\
                         \x20                   }} else {{\n\
                         \x20                       {aname} = ({cty})__orig;\n\
                         \x20                   }}\n\
                         \x20               }}\n\
                         \x20               if (!__done_q && {aname} != 0) {{\n\
                         \x20                   uint64_t __lo = 0;\n\
                         \x20                   uint64_t __hi = (uint64_t){aname};\n\
                         \x20                   while (__shrink_budget > 0) {{\n\
                         \x20                       uint64_t __mid = __lo + (__hi - __lo) / 2;\n\
                         \x20                       if (__mid == __lo || __mid == __hi) break;\n\
                         \x20                       {aname} = ({cty})__mid;\n\
                         \x20                       __shrink_budget--;\n\
                         \x20                       if (__isurus_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                           __hi = __mid;\n\
                         \x20                           __shrink_steps++;\n\
                         \x20                       }} else {{\n\
                         \x20                           {aname} = ({cty})__hi;\n\
                         \x20                           __lo = __mid;\n\
                         \x20                       }}\n\
                         \x20                   }}\n\
                         \x20               }}\n\
                         \x20           }}\n",
                        aname = aname,
                        cty = cty,
                        fn = f.name,
                        args = arg_list
                    ));
                }
                Type::F32 | Type::F64 => {
                    let cty = c_param_type(&p.ty);
                    harness.push_str(&format!(
                        "            if (({aname} == {aname}) && {aname} != ({cty})0.0 && __shrink_budget > 0) {{\n\
                         \x20               {cty} __orig = {aname};\n\
                         \x20               bool __done_q = false;\n\
                         \x20               double __qs[3] = {{ 0.0, 1.0, -1.0 }};\n\
                         \x20               for (int __qi = 0; __qi < 3 && __shrink_budget > 0; __qi++) {{\n\
                         \x20                   {cty} __c = ({cty})__qs[__qi];\n\
                         \x20                   if (__c == {aname}) continue;\n\
                         \x20                   {aname} = __c;\n\
                         \x20                   __shrink_budget--;\n\
                         \x20                   if (__isurus_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                       __shrink_steps++;\n\
                         \x20                       __done_q = true;\n\
                         \x20                       break;\n\
                         \x20                   }} else {{\n\
                         \x20                       {aname} = __orig;\n\
                         \x20                   }}\n\
                         \x20               }}\n\
                         \x20               if (!__done_q) {{\n\
                         \x20                   for (int __hi = 0; __hi < 16 && __shrink_budget > 0; __hi++) {{\n\
                         \x20                       {cty} __prev = {aname};\n\
                         \x20                       {cty} __half = ({cty})((double)__prev / 2.0);\n\
                         \x20                       if (__half == __prev) break;\n\
                         \x20                       {aname} = __half;\n\
                         \x20                       __shrink_budget--;\n\
                         \x20                       if (__isurus_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                           __shrink_steps++;\n\
                         \x20                       }} else {{\n\
                         \x20                           {aname} = __prev;\n\
                         \x20                           break;\n\
                         \x20                       }}\n\
                         \x20                   }}\n\
                         \x20               }}\n\
                         \x20           }}\n",
                        aname = aname,
                        cty = cty,
                        fn = f.name,
                        args = arg_list
                    ));
                }
                Type::Bool => {
                    harness.push_str(&format!(
                        "            if ({aname} && __shrink_budget > 0) {{\n\
                         \x20               {aname} = false;\n\
                         \x20               __shrink_budget--;\n\
                         \x20               if (__isurus_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                   __shrink_steps++;\n\
                         \x20               }} else {{\n\
                         \x20                   {aname} = true;\n\
                         \x20               }}\n\
                         \x20           }}\n",
                        aname = aname,
                        fn = f.name,
                        args = arg_list
                    ));
                }
                Type::Str => {
                    harness.push_str(&format!(
                        "            if ({aname}[0] != '\\0' && __shrink_budget > 0) {{\n\
                         \x20               size_t __slen = strlen({aname});\n\
                         \x20               __sbuf_{idx} = (char*)malloc(__slen + 1);\n\
                         \x20               if (__sbuf_{idx}) {{\n\
                         \x20                   memcpy(__sbuf_{idx}, {aname}, __slen + 1);\n\
                         \x20                   char* __ptrs_{idx}[128];\n\
                         \x20                   int __ptrs_n_{idx} = 0;\n\
                         \x20                   isurus_str __orig_s = {aname};\n\
                         \x20                   {aname} = \"\";\n\
                         \x20                   __shrink_budget--;\n\
                         \x20                   if (__isurus_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                       __shrink_steps++;\n\
                         \x20                   }} else {{\n\
                         \x20                       {aname} = __sbuf_{idx};\n\
                         \x20                       size_t __lo = 0;\n\
                         \x20                       size_t __hi = __slen;\n\
                         \x20                       while (__hi - __lo > 1 && __shrink_budget > 0) {{\n\
                         \x20                           size_t __mid = __lo + (__hi - __lo) / 2;\n\
                         \x20                           char* __cand = (char*)malloc(__mid + 1);\n\
                         \x20                           if (!__cand) break;\n\
                         \x20                           memcpy(__cand, __sbuf_{idx}, __mid);\n\
                         \x20                           __cand[__mid] = '\\0';\n\
                         \x20                           {aname} = __cand;\n\
                         \x20                           __shrink_budget--;\n\
                         \x20                           if (__isurus_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                               if (__ptrs_n_{idx} < 128) __ptrs_{idx}[__ptrs_n_{idx}++] = __sbuf_{idx};\n\
                         \x20                               __sbuf_{idx} = __cand;\n\
                         \x20                               __hi = __mid;\n\
                         \x20                               __shrink_steps++;\n\
                         \x20                           }} else {{\n\
                         \x20                               if (__ptrs_n_{idx} < 128) __ptrs_{idx}[__ptrs_n_{idx}++] = __cand;\n\
                         \x20                               {aname} = __sbuf_{idx};\n\
                         \x20                               __lo = __mid;\n\
                         \x20                           }}\n\
                         \x20                       }}\n\
                         \x20                       for (size_t __k = 0; __k < __hi && __shrink_budget > 0; __k++) {{\n\
                         \x20                           if (__sbuf_{idx}[__k] != 'a') {{\n\
                         \x20                               char* __cand = (char*)malloc(__hi + 1);\n\
                         \x20                               if (!__cand) break;\n\
                         \x20                               memcpy(__cand, __sbuf_{idx}, __hi + 1);\n\
                         \x20                               __cand[__k] = 'a';\n\
                         \x20                               {aname} = __cand;\n\
                         \x20                               __shrink_budget--;\n\
                         \x20                               if (__isurus_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                                   if (__ptrs_n_{idx} < 128) __ptrs_{idx}[__ptrs_n_{idx}++] = __sbuf_{idx};\n\
                         \x20                                   __sbuf_{idx} = __cand;\n\
                         \x20                                   __shrink_steps++;\n\
                         \x20                               }} else {{\n\
                         \x20                                   if (__ptrs_n_{idx} < 128) __ptrs_{idx}[__ptrs_n_{idx}++] = __cand;\n\
                         \x20                                   {aname} = __sbuf_{idx};\n\
                         \x20                               }}\n\
                         \x20                           }}\n\
                         \x20                       }}\n\
                         \x20                   }}\n\
                         \x20                   for (int __pi = 0; __pi < __ptrs_n_{idx}; __pi++) free(__ptrs_{idx}[__pi]);\n\
                         \x20                   (void)__orig_s;\n\
                         \x20               }}\n\
                         \x20           }}\n",
                        idx = idx,
                        aname = aname,
                        fn = f.name,
                        args = arg_list
                    ));
                }
                _ => {}
            }
        }

        harness.push_str(&format!(
            "            printf(\"COUNTEREXAMPLE|{}|%s|%d|\", __fail_expr, __fail_line);\n",
            f.name
        ));
        for (idx, p) in f.params.iter().enumerate() {
            let sep = if idx + 1 < f.params.len() { ", " } else { "" };
            match p.ty {
                Type::I64 => harness.push_str(&format!(
                    "            printf(\"{}=%lld{}\", (long long)__a{});\n",
                    p.name, sep, idx
                )),
                Type::U8 | Type::U32 => harness.push_str(&format!(
                    "            printf(\"{}=%u{}\", (unsigned int)__a{});\n",
                    p.name, sep, idx
                )),
                Type::U64 => harness.push_str(&format!(
                    "            printf(\"{}=%llu{}\", (unsigned long long)__a{});\n",
                    p.name, sep, idx
                )),
                Type::F32 | Type::F64 => harness.push_str(&format!(
                    "            printf(\"{}=%.6g{}\", (double)__a{});\n",
                    p.name, sep, idx
                )),
                Type::Bool => harness.push_str(&format!(
                    "            printf(\"{}=%s{}\", __a{} ? \"true\" : \"false\");\n",
                    p.name, sep, idx
                )),
                Type::Str => harness.push_str(&format!(
                    "            printf(\"{}=\\\"%s\\\"{}\", __a{});\n",
                    p.name, sep, idx
                )),
                _ => {}
            }
        }
        harness.push_str("            printf(\"\\n\");\n");
        harness.push_str("            printf(\"FAILED_ITER|%d\\n\", __i);\n");
        harness.push_str("            printf(\"SHRINK_STEPS|%d\\n\", __shrink_steps);\n");
        for (idx, p) in f.params.iter().enumerate() {
            if matches!(p.ty, Type::Str) {
                harness.push_str(&format!("            free(__sbuf_{});\n", idx));
            }
        }
        harness.push_str("            break;\n");
        harness.push_str("        }\n");
        harness.push_str("    }\n");
    }

    harness.push_str(
        "    printf(\"SUMMARY|%d|%d|%d\\n\", total_passed, total_skipped_pre, total_failed);\n",
    );
    harness.push_str("    return total_failed > 0 ? 1 : 0;\n");
    harness.push_str("}\n");

    base_c.push_str(&harness);
    let names = targets.iter().map(|f| f.name.clone()).collect();
    (base_c, names)
}

pub struct FuzzReport {
    pub ok: bool,
    pub targets: usize,
    pub passed: usize,
    pub skipped_pre: usize,
    pub failed: usize,
    pub counterexamples: Vec<(String, String, usize, String)>, // (fn, expr, line, args)
    pub shrink_steps: Vec<usize>,
    pub failed_iters: Vec<usize>,
    pub seed: u64,
    pub replay_token: String,
}

impl FuzzReport {
    pub fn format_human(&self) -> String {
        let mut out = format!(
            "FUZZ: targets={}, passed={}, skipped_pre={}, failed={}, seed={}\n",
            self.targets, self.passed, self.skipped_pre, self.failed, self.replay_token
        );
        for (idx, (fname, expr, line, args)) in self.counterexamples.iter().enumerate() {
            let steps = self.shrink_steps.get(idx).copied().unwrap_or(0);
            let iter = self.failed_iters.get(idx).copied().unwrap_or(0);
            if steps > 0 {
                out.push_str(&format!(
                    "  [FAIL] {}({}) violated post-contract '{}' (line {}, iteration {}, shrunk in {} steps)\n",
                    fname, args, expr, line, iter, steps
                ));
            } else {
                out.push_str(&format!(
                    "  [FAIL] {}({}) violated post-contract '{}' (line {}, iteration {})\n",
                    fname, args, expr, line, iter
                ));
            }
        }
        if !self.ok {
            out.push_str(&format!(
                "  replay: isurus fuzz --seed {} <file.isr>\n",
                self.replay_token
            ));
        }
        out
    }

    pub fn to_json(&self) -> String {
        let ces: Vec<String> = self
            .counterexamples
            .iter()
            .enumerate()
            .map(|(idx, (fname, expr, line, args))| {
                let steps = self.shrink_steps.get(idx).copied().unwrap_or(0);
                let iter = self.failed_iters.get(idx).copied().unwrap_or(0);
                format!(
                    "{{\"function\":\"{}\",\"args\":\"{}\",\"violated_post\":\"{}\",\"line\":{},\"iteration\":{},\"shrunk_steps\":{},\"replay_token\":\"{}\"}}",
                    json_escape(fname),
                    json_escape(args),
                    json_escape(expr),
                    line,
                    iter,
                    steps,
                    self.replay_token
                )
            })
            .collect();
        format!(
            "{{\"ok\":{},\"targets\":{},\"passed\":{},\"skipped_pre\":{},\"failed\":{},\"seed_u64\":{},\"seed\":\"{}\",\"replay_token\":\"{}\",\"counterexamples\":[{}]}}",
            self.ok,
            self.targets,
            self.passed,
            self.skipped_pre,
            self.failed,
            self.seed,
            self.replay_token,
            self.replay_token,
            ces.join(",")
        )
    }
}

/// Runs either the contract fuzz targets or the `prop_*` property targets and
/// returns the report plus the names of every target that was exercised.
pub fn run_harness(
    module: &Module,
    type_info: &TypeInfo,
    iters: usize,
    seed: u64,
    mode: HarnessMode,
) -> Result<(FuzzReport, Vec<String>), String> {
    let seed = effective_seed(seed);
    let replay_token = format_replay_token(seed);
    let (c_code, target_names) = emit_harness_c(module, type_info, iters, seed, mode);
    let target_count = target_names.len();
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
    let mut failed_iters = Vec::new();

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
                shrink_steps.push(0);
                failed_iters.push(0);
            }
        } else if let Some(rest) = line.strip_prefix("FAILED_ITER|") {
            if let Some(last) = failed_iters.last_mut() {
                *last = rest.trim().parse().unwrap_or(0);
            }
        } else if let Some(rest) = line.strip_prefix("SHRINK_STEPS|") {
            if let Some(last) = shrink_steps.last_mut() {
                *last = rest.trim().parse().unwrap_or(0);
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

    let report = FuzzReport {
        ok: failed == 0,
        targets: target_count,
        passed,
        skipped_pre,
        failed,
        counterexamples,
        shrink_steps,
        failed_iters,
        seed,
        replay_token,
    };
    Ok((report, target_names))
}

#[allow(dead_code)]
pub fn run_fuzz(
    module: &Module,
    type_info: &TypeInfo,
    iters: usize,
) -> Result<FuzzReport, String> {
    run_fuzz_with_seed(module, type_info, iters, DEFAULT_FUZZ_SEED)
}

pub fn run_fuzz_with_seed(
    module: &Module,
    type_info: &TypeInfo,
    iters: usize,
    seed: u64,
) -> Result<FuzzReport, String> {
    let (report, _) = run_harness(module, type_info, iters, seed, HarnessMode::Contracts)?;
    Ok(report)
}

pub fn run_property_harness(
    module: &Module,
    type_info: &TypeInfo,
    iters: usize,
    seed: u64,
) -> Result<(FuzzReport, Vec<String>), String> {
    run_harness(module, type_info, iters, seed, HarnessMode::Properties)
}
