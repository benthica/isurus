use crate::ast::*;
use crate::checker::TypeInfo;
use crate::codegen_c;
use crate::diag::json_escape;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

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

pub fn run_tests(
    module: &Module,
    type_info: &TypeInfo,
    rt_dir: &Path,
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
    let mut base_c = codegen_c::emit_c(&stripped, type_info);

    let test_hook = r#"
#include <setjmp.h>
static jmp_buf __ur_test_jmp;
static char __ur_test_err[512];

static void ur_test_assert_fail(const char* msg) {
    snprintf(__ur_test_err, sizeof(__ur_test_err), "%s", msg ? msg : "assertion failed");
    longjmp(__ur_test_jmp, 1);
}
static void ur_test_contract_fail(const char* kind, const char* fn_name, const char* expr, int line) {
    snprintf(__ur_test_err, sizeof(__ur_test_err), "contract [%s] in %s (line %d): %s", kind, fn_name, line, expr);
    longjmp(__ur_test_jmp, 1);
}
#define ur_contract_fail ur_test_contract_fail
"#;

    base_c = base_c.replacen(
        "#include \"ur_rt.h\"\n",
        &format!("#include \"ur_rt.h\"\n{}\n", test_hook),
        1,
    );

    let mut runner = String::from("\nint main(void) {\n    ur_assert_fail_hook = ur_test_assert_fail;\n");
    for t in &tests {
        runner.push_str(&format!(
            "    __ur_test_err[0] = '\\0';\n    if (setjmp(__ur_test_jmp) == 0) {{\n        ur_fn_{}();\n        printf(\"UR_TEST_PASS|{}\\n\");\n    }} else {{\n        printf(\"UR_TEST_FAIL|{}|%s\\n\", __ur_test_err);\n    }}\n    fflush(stdout);\n",
            t.name, t.name, t.name
        ));
    }
    runner.push_str("    return 0;\n}\n");
    base_c.push_str(&runner);

    let pid = std::process::id();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_c = env::temp_dir().join(format!("ur_test_{}_{}.c", pid, ts));
    let tmp_bin = env::temp_dir().join(format!("ur_test_{}_{}", pid, ts));

    fs::write(&tmp_c, &base_c).map_err(|e| format!("failed to write test harness: {}", e))?;

    let cc = Command::new("cc")
        .arg("-std=c99")
        .arg("-O1")
        .arg("-pthread")
        .arg("-I")
        .arg(rt_dir)
        .arg(&tmp_c)
        .arg("-o")
        .arg(&tmp_bin)
        .output()
        .map_err(|e| format!("failed to invoke cc: {}", e))?;

    let _ = fs::remove_file(&tmp_c);
    if !cc.status.success() {
        let _ = fs::remove_file(&tmp_bin);
        return Err(format!(
            "test harness C compilation failed:\n{}",
            String::from_utf8_lossy(&cc.stderr)
        ));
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
        if let Some(name) = line.strip_prefix("UR_TEST_PASS|") {
            passed += 1;
            cases.push(TestCaseResult {
                name: name.to_string(),
                passed: true,
                error: None,
            });
        } else if let Some(rest) = line.strip_prefix("UR_TEST_FAIL|") {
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

    Ok(TestReport {
        ok: failed == 0 && run.status.success(),
        passed,
        failed,
        cases,
    })
}
