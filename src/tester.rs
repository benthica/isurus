use crate::ast::*;
use crate::checker::TypeInfo;
use crate::codegen_c;
use crate::diag::json_escape;
use crate::fuzz;
use std::env;
use std::fs;
use std::process::Command;

/// Default number of seeded inputs for each `prop_*` property function.
pub const DEFAULT_PROPERTY_SEEDS: usize = 64;

#[derive(Debug, Clone)]
pub struct TestCaseResult {
    pub name: String,
    pub passed: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TestReport {
    pub ok: bool,
    pub passed: usize,
    pub failed: usize,
    pub cases: Vec<TestCaseResult>,
}

impl TestReport {
    pub fn format_human(&self) -> String {
        let mut out = String::new();
        for c in &self.cases {
            if c.passed {
                out.push_str(&format!("  [PASS] {}\n", c.name));
            } else {
                out.push_str(&format!(
                    "  [FAIL] {}: {}\n",
                    c.name,
                    c.error.as_deref().unwrap_or("assertion failed")
                ));
            }
        }
        out.push_str(&format!(
            "TEST: total={}, passed={}, failed={}\n",
            self.cases.len(),
            self.passed,
            self.failed
        ));
        out
    }

    pub fn to_json(&self) -> String {
        let mut items = Vec::new();
        for c in &self.cases {
            match &c.error {
                Some(e) => items.push(format!(
                    "{{\"name\":\"{}\",\"passed\":false,\"error\":\"{}\"}}",
                    json_escape(&c.name),
                    json_escape(e)
                )),
                None => items.push(format!(
                    "{{\"name\":\"{}\",\"passed\":true}}",
                    json_escape(&c.name)
                )),
            }
        }
        format!(
            "{{\"ok\":{},\"total\":{},\"passed\":{},\"failed\":{},\"tests\":[{}]}}",
            self.ok,
            self.cases.len(),
            self.passed,
            self.failed,
            items.join(",")
        )
    }
}

fn is_test_fn(f: &FnDecl) -> bool {
    f.name.starts_with("test_") && f.params.is_empty()
}

#[allow(dead_code)]
pub fn run_tests(
    module: &Module,
    type_info: &TypeInfo,
) -> Result<TestReport, String> {
    run_tests_with_options(
        module,
        type_info,
        DEFAULT_PROPERTY_SEEDS,
        fuzz::DEFAULT_FUZZ_SEED,
    )
}

/// Runs `test_*` unit tests and `prop_*` seeded property tests in one report.
/// Each `prop_*` function is exercised with `prop_seeds` deterministic inputs
/// derived from `seed`; failures are shrunk and carry an `isr1_` replay token.
pub fn run_tests_with_options(
    module: &Module,
    type_info: &TypeInfo,
    prop_seeds: usize,
    seed: u64,
) -> Result<TestReport, String> {
    run_tests_with_options_and_links(
        module,
        type_info,
        prop_seeds,
        seed,
        &crate::cc::NativeLinkOptions::default(),
    )
}

/// Same as [`run_tests_with_options`], forwarding CLI native linker options
/// (`--link-lib`, `--link-search`, `--include-dir`, `--c-source`, `--static`)
/// to the generated test harness compiler invocation.
pub fn run_tests_with_options_and_links(
    module: &Module,
    type_info: &TypeInfo,
    prop_seeds: usize,
    seed: u64,
    link_opts: &crate::cc::NativeLinkOptions,
) -> Result<TestReport, String> {
    let mut report = run_unit_tests(module, type_info, link_opts)?;
    let has_properties = module.functions.iter().any(fuzz::is_property_fn);
    if !has_properties {
        return Ok(report);
    }
    let (prop_report, target_names) =
        fuzz::run_property_harness(module, type_info, prop_seeds, seed)?;
    for name in target_names {
        if let Some(idx) = prop_report
            .counterexamples
            .iter()
            .position(|(fname, _, _, _)| fname == &name)
        {
            let (_, expr, line, args) = &prop_report.counterexamples[idx];
            let steps = prop_report.shrink_steps.get(idx).copied().unwrap_or(0);
            let iter = prop_report.failed_iters.get(idx).copied().unwrap_or(0);
            report.ok = false;
            report.failed += 1;
            report.cases.push(TestCaseResult {
                name,
                passed: false,
                error: Some(format!(
                    "property counterexample ({} seeds, iteration {}, line {}, shrunk in {} steps): violated post '{}' on ({}); replay: isurus test --seed {}",
                    prop_seeds, iter, line, steps, expr, args, prop_report.replay_token
                )),
            });
        } else {
            report.passed += 1;
            report.cases.push(TestCaseResult {
                name: format!("{} ({} seeds)", name, prop_seeds),
                passed: true,
                error: None,
            });
        }
    }
    Ok(report)
}

fn run_unit_tests(
    module: &Module,
    type_info: &TypeInfo,
    link_opts: &crate::cc::NativeLinkOptions,
) -> Result<TestReport, String> {
    let tests: Vec<&FnDecl> = module.functions.iter().filter(|f| is_test_fn(f)).collect();
    if tests.is_empty() {
        return Ok(TestReport {
            ok: true,
            passed: 0,
            failed: 0,
            cases: Vec::new(),
        });
    }

    let mut stripped = module.clone();
    stripped.functions.retain(|f| f.name != "main");

    let test_hook = r#"
#include <setjmp.h>
static jmp_buf __ur_test_jmp;
static char __ur_test_err[512];

static void isurus_test_assert_fail(const char* msg) {
    snprintf(__ur_test_err, sizeof(__ur_test_err), "%s", msg ? msg : "assertion failed");
    longjmp(__ur_test_jmp, 1);
}
static inline void isurus_test_contract_fail(const char* kind, const char* fn_name, const char* expr, int line) {
    snprintf(__ur_test_err, sizeof(__ur_test_err), "contract [%s] in %s (line %d): %s", kind, fn_name, line, expr);
    longjmp(__ur_test_jmp, 1);
}
#define isurus_contract_fail isurus_test_contract_fail
"#;

    let has_mocks = codegen_c::module_has_mock(&stripped);
    let mut base_c = codegen_c::emit_with_hook(&stripped, type_info, test_hook);

    let mut runner = String::from("\nint main(void) {\n    isurus_assert_fail_hook = isurus_test_assert_fail;\n");
    for t in &tests {
        let reset_call = if has_mocks { "    isurus_reset_mocks();\n" } else { "" };
        if matches!(t.ret_ty, Type::Bool) {
            runner.push_str(&format!(
                "{}    __ur_test_err[0] = '\\0';\n    if (setjmp(__ur_test_jmp) == 0) {{\n        if (isurus_fn_{}()) {{\n            printf(\"ISURUS_TEST_PASS|{}\\n\");\n        }} else {{\n            printf(\"ISURUS_TEST_FAIL|{}|returned false\\n\");\n        }}\n    }} else {{\n        printf(\"ISURUS_TEST_FAIL|{}|%s\\n\", __ur_test_err);\n    }}\n    fflush(stdout);\n",
                reset_call, t.name, t.name, t.name, t.name
            ));
        } else {
            runner.push_str(&format!(
                "{}    __ur_test_err[0] = '\\0';\n    if (setjmp(__ur_test_jmp) == 0) {{\n        isurus_fn_{}();\n        printf(\"ISURUS_TEST_PASS|{}\\n\");\n    }} else {{\n        printf(\"ISURUS_TEST_FAIL|{}|%s\\n\", __ur_test_err);\n    }}\n    fflush(stdout);\n",
                reset_call, t.name, t.name, t.name
            ));
        }
    }
    runner.push_str("    return 0;\n}\n");
    base_c.push_str(&runner);

    let pid = std::process::id();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_c = env::temp_dir().join(format!("isurus_test_{}_{}.c", pid, ts));
    let tmp_bin = crate::cc::exe_path(&env::temp_dir().join(format!("isurus_test_{}_{}", pid, ts)));

    fs::write(&tmp_c, &base_c).map_err(|e| format!("failed to write test harness: {}", e))?;

    let cc = crate::cc::compile_c_target_with_rt_and_links(
        &tmp_c,
        &tmp_bin,
        crate::cc::OptLevel::O1,
        None,
        None,
        link_opts,
    );
    let _ = fs::remove_file(&tmp_c);
    if let Err(err) = cc {
        let _ = fs::remove_file(&tmp_bin);
        return Err(format!("test harness C compilation failed:\n{}", err));
    }

    let run = Command::new(&tmp_bin)
        .output()
        .map_err(|e| format!("failed to execute test harness: {}", e))?;
    let _ = fs::remove_file(&tmp_bin);

    let stdout = String::from_utf8_lossy(&run.stdout);
    let mut cases = Vec::new();
    let mut passed = 0;
    let mut failed = 0;

    for line in stdout.lines() {
        if let Some(name) = line.strip_prefix("ISURUS_TEST_PASS|") {
            passed += 1;
            cases.push(TestCaseResult {
                name: name.to_string(),
                passed: true,
                error: None,
            });
        } else if let Some(rest) = line.strip_prefix("ISURUS_TEST_FAIL|") {
            failed += 1;
            let mut parts = rest.splitn(2, '|');
            let name = parts.next().unwrap_or("unknown").to_string();
            let err = parts.next().unwrap_or("assertion failed").to_string();
            cases.push(TestCaseResult {
                name,
                passed: false,
                error: Some(err),
            });
        }
    }

    // A trap or crash ends the process before the running test can report.
    if let Some(stopped) = tests.get(cases.len()) {
        let stderr = String::from_utf8_lossy(&run.stderr);
        let reason = stderr.lines().find(|l| !l.trim().is_empty()).unwrap_or("no message");
        failed += 1;
        cases.push(TestCaseResult {
            name: stopped.name.clone(),
            passed: false,
            error: Some(format!(
                "test process stopped ({}): {}; {} later test(s) did not run",
                run.status,
                reason.trim(),
                tests.len() - cases.len() - 1
            )),
        });
    }

    Ok(TestReport {
        ok: failed == 0 && run.status.success(),
        passed,
        failed,
        cases,
    })
}
