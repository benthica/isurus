mod exec;
mod ir_types;
mod jit;
mod rt;

use std::env;
use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

use exec::run_module;
use ir_types::{validate_module, YdirModule, UNSUPPORTED_EXIT_CODE};
use jit::{jit_run_module, JitError};

struct CliArgs {
    input_path: Option<String>,
    run: bool,
    force_eval: bool,
    entry: String,
}

fn parse_args(raw: Vec<String>) -> Result<CliArgs, String> {
    let mut input_path: Option<String> = None;
    let mut run = false;
    let mut force_eval = false;
    let mut entry = "main".to_string();

    let mut iter = raw.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--run" => run = true,
            "--eval" => force_eval = true,
            "--entry" => {
                let name = iter
                    .next()
                    .ok_or_else(|| "--entry requires a function name".to_string())?;
                entry = name;
            }
            _ => {
                if let Some(rest) = arg.strip_prefix("--entry=") {
                    if rest.is_empty() {
                        return Err("--entry requires a non-empty function name".to_string());
                    }
                    entry = rest.to_string();
                } else if arg == "-" || !arg.starts_with('-') {
                    if input_path.is_some() {
                        return Err(format!("unexpected extra argument '{arg}'"));
                    }
                    input_path = Some(arg);
                } else {
                    return Err(format!("unknown flag '{arg}'"));
                }
            }
        }
    }

    Ok(CliArgs {
        input_path,
        run,
        force_eval,
        entry,
    })
}

fn read_input(path: Option<&str>) -> Result<String, String> {
    if let Some(p) = path {
        if p != "-" {
            return fs::read_to_string(p).map_err(|e| format!("failed to read '{p}': {e}"));
        }
    }
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("failed to read stdin: {e}"))?;
    Ok(buf)
}

fn process_ydir_json(input: &str) -> Result<YdirModule, (u8, String)> {
    let module: YdirModule = serde_json::from_str(input)
        .map_err(|e| (UNSUPPORTED_EXIT_CODE as u8, format!("invalid YDIR JSON: {e}")))?;
    if let Err(reason) = validate_module(&module) {
        return Err((UNSUPPORTED_EXIT_CODE as u8, format!("fallback to C99: {reason}")));
    }
    Ok(module)
}

fn main() -> ExitCode {
    let cli = match parse_args(env::args().skip(1).collect()) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("isurus-cranelift: {msg}");
            return ExitCode::from(1);
        }
    };

    let input = match read_input(cli.input_path.as_deref()) {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("isurus-cranelift: {msg}");
            return ExitCode::from(1);
        }
    };

    let module = match process_ydir_json(&input) {
        Ok(m) => m,
        Err((code, msg)) => {
            eprintln!("isurus-cranelift: {msg}");
            return ExitCode::from(code);
        }
    };

    if cli.run {
        if !cli.force_eval {
            match jit_run_module(&module, &cli.entry) {
                Ok(_val) => return ExitCode::SUCCESS,
                Err(JitError::Unsupported(reason)) => {
                    if env::var("ISURUS_JIT_VERIFY").as_deref() == Ok("strict") {
                        eprintln!("isurus-cranelift: native JIT unavailable ({reason})");
                        return ExitCode::from(UNSUPPORTED_EXIT_CODE as u8);
                    }
                    eprintln!("isurus-cranelift: jit fallback to eval ({reason})");
                }
                Err(JitError::Compile(reason)) => {
                    eprintln!("isurus-cranelift: {reason}");
                    return ExitCode::from(UNSUPPORTED_EXIT_CODE as u8);
                }
            }
        }
        if env::var_os("ISURUS_JIT_VERIFY").is_some() {
            eprintln!("isurus-cranelift: executing YDIR evaluator");
        }
        match run_module(&module, &cli.entry) {
            Ok(_val) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("isurus-cranelift: {err}");
                ExitCode::from(err.exit_code())
            }
        }
    } else {
        eprintln!(
            "isurus-cranelift: validated YDIR v{} module '{}' ({} fn(s)); pass --run to execute",
            module.ydir_version,
            module.module,
            module.functions.len()
        );
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir_types::{YdirExpr, YdirStmt, YDIR_VERSION};

    #[test]
    fn accepts_valid_ydir_v1_scalar_module() {
        let json = r#"{
            "ydir_version": 1,
            "module": "scalar_demo",
            "functions": [
                {
                    "name": "add",
                    "is_pub": false,
                    "params": [
                        {"name": "a", "ty": "i64"},
                        {"name": "b", "ty": "i64"}
                    ],
                    "ret_ty": "i64",
                    "uses": [],
                    "body": [
                        {
                            "op": "return",
                            "value": {
                                "kind": "binary",
                                "op": "+",
                                "left": {"kind": "ident", "name": "a"},
                                "right": {"kind": "ident", "name": "b"}
                            }
                        }
                    ]
                },
                {
                    "name": "main",
                    "is_pub": true,
                    "params": [],
                    "ret_ty": "i64",
                    "uses": [],
                    "body": [
                        {"op": "let", "name": "i", "mutable": true, "ty": "i64", "value": {"kind": "int", "value": 0}},
                        {"op": "let", "name": "pi", "mutable": false, "ty": "f64", "value": {"kind": "float", "value": "3.14"}},
                        {"op": "assign", "name": "i", "value": {"kind": "call", "callee": "add", "args": [{"kind": "ident", "name": "i"}, {"kind": "int", "value": 1}]}},
                        {"op": "while", "cond": {"kind": "bool", "value": false}, "body": [{"op": "continue"}, {"op": "break"}]},
                        {"op": "if", "cond": {"kind": "bool", "value": true}, "then": [{"op": "return", "value": {"kind": "ident", "name": "i"}}], "else": [{"op": "return", "value": null}]}
                    ]
                }
            ]
        }"#;

        let module = process_ydir_json(json).expect("expected valid YDIR v1 module");
        assert_eq!(module.ydir_version, YDIR_VERSION);
        assert_eq!(module.module, "scalar_demo");
        assert_eq!(module.functions.len(), 2);
        assert!(matches!(
            module.functions[1].body[1],
            YdirStmt::Let {
                value: YdirExpr::Float { ref value },
                ..
            } if value == "3.14"
        ));
    }

    #[test]
    fn rejects_wrong_ydir_version_with_exit_75() {
        let json = r#"{"ydir_version":2,"module":"bad","functions":[]}"#;
        let (code, msg) = process_ydir_json(json).expect_err("expected version mismatch");
        assert_eq!(code, UNSUPPORTED_EXIT_CODE as u8);
        assert!(msg.contains("ydir_version"));
    }

    #[test]
    fn rejects_legacy_version_key_with_exit_75() {
        let json = r#"{"version":1,"module":"bad","functions":[]}"#;
        let (code, msg) = process_ydir_json(json).expect_err("expected missing ydir_version");
        assert_eq!(code, UNSUPPORTED_EXIT_CODE as u8);
        assert!(msg.contains("ydir_version"));
    }

    #[test]
    fn rejects_ffi_and_unsupported_ops_with_exit_75() {
        let ffi_json = r#"{
            "ydir_version": 1,
            "module": "ffi_demo",
            "functions": [
                {"name": "call_c", "is_pub": false, "params": [], "ret_ty": "i64", "uses": ["FFI"], "body": []}
            ]
        }"#;
        let (code, msg) = process_ydir_json(ffi_json).expect_err("expected FFI fallback");
        assert_eq!(code, UNSUPPORTED_EXIT_CODE as u8);
        assert!(msg.contains("FFI"));

        let secret_json = r#"{
            "ydir_version": 1,
            "module": "sec_demo",
            "functions": [
                {"name": "wrap", "is_pub": false, "params": [{"name": "k", "ty": "secret[i64]"}], "ret_ty": "i64", "uses": [], "body": []}
            ]
        }"#;
        let (code, msg) = process_ydir_json(secret_json).expect_err("expected secret fallback");
        assert_eq!(code, UNSUPPORTED_EXIT_CODE as u8);
        assert!(msg.contains("secret[i64]"));

        let op_json = r#"{
            "ydir_version": 1,
            "module": "op_demo",
            "functions": [
                {"name": "main", "is_pub": true, "params": [], "ret_ty": "i64", "uses": [], "body": [{"op": "spawn"}]}
            ]
        }"#;
        let (code, msg) = process_ydir_json(op_json).expect_err("expected unsupported op fallback");
        assert_eq!(code, UNSUPPORTED_EXIT_CODE as u8);
        assert!(msg.contains("unsupported statement op"));
    }

    #[test]
    fn exec_arithmetic_and_unary_and_logical() {
        let json = r#"{
            "ydir_version": 1,
            "module": "arith_demo",
            "functions": [
                {
                    "name": "main",
                    "is_pub": true,
                    "params": [],
                    "ret_ty": "i64",
                    "uses": [],
                    "body": [
                        {"op": "let", "name": "a", "mutable": false, "ty": "i64", "value": {"kind": "binary", "op": "+", "left": {"kind": "int", "value": 10}, "right": {"kind": "binary", "op": "*", "left": {"kind": "int", "value": 3}, "right": {"kind": "int", "value": 4}}}},
                        {"op": "let", "name": "b", "mutable": false, "ty": "i64", "value": {"kind": "unary", "op": "-", "expr": {"kind": "int", "value": 5}}},
                        {"op": "let", "name": "ok", "mutable": false, "ty": "bool", "value": {"kind": "binary", "op": "&&", "left": {"kind": "bool", "value": false}, "right": {"kind": "binary", "op": "==", "left": {"kind": "binary", "op": "/", "left": {"kind": "int", "value": 1}, "right": {"kind": "int", "value": 0}}, "right": {"kind": "int", "value": 0}}}},
                        {"op": "expr", "value": {"kind": "call", "callee": "assert_eq", "args": [{"kind": "ident", "name": "ok"}, {"kind": "bool", "value": false}]}},
                        {"op": "let", "name": "pi", "mutable": false, "ty": "f64", "value": {"kind": "binary", "op": "+", "left": {"kind": "float", "value": "1.5"}, "right": {"kind": "float", "value": "2.25"}}},
                        {"op": "expr", "value": {"kind": "call", "callee": "assert_eq", "args": [{"kind": "ident", "name": "pi"}, {"kind": "float", "value": "3.75"}]}},
                        {"op": "let", "name": "u", "mutable": false, "ty": "u8", "value": {"kind": "int", "value": 200}},
                        {"op": "expr", "value": {"kind": "call", "callee": "assert_eq", "args": [{"kind": "ident", "name": "u"}, {"kind": "int", "value": 200}]}},
                        {"op": "return", "value": {"kind": "binary", "op": "+", "left": {"kind": "ident", "name": "a"}, "right": {"kind": "ident", "name": "b"}}}
                    ]
                }
            ]
        }"#;
        let module = process_ydir_json(json).expect("valid module");
        let mut out = Vec::new();
        let val = exec::run_module_with_writer(&module, "main", &mut out).expect("exec ok");
        assert_eq!(val, exec::Value::I64(17));
        assert!(out.is_empty());
    }

    #[test]
    fn exec_recursive_fib() {
        let json = r#"{
            "ydir_version": 1,
            "module": "fib_demo",
            "functions": [
                {
                    "name": "fib",
                    "is_pub": false,
                    "params": [{"name": "n", "ty": "i64"}],
                    "ret_ty": "i64",
                    "uses": [],
                    "body": [
                        {
                            "op": "if",
                            "cond": {"kind": "binary", "op": "<=", "left": {"kind": "ident", "name": "n"}, "right": {"kind": "int", "value": 1}},
                            "then": [{"op": "return", "value": {"kind": "ident", "name": "n"}}],
                            "else": []
                        },
                        {
                            "op": "return",
                            "value": {
                                "kind": "binary",
                                "op": "+",
                                "left": {"kind": "call", "callee": "fib", "args": [{"kind": "binary", "op": "-", "left": {"kind": "ident", "name": "n"}, "right": {"kind": "int", "value": 1}}]},
                                "right": {"kind": "call", "callee": "fib", "args": [{"kind": "binary", "op": "-", "left": {"kind": "ident", "name": "n"}, "right": {"kind": "int", "value": 2}}]}
                            }
                        }
                    ]
                },
                {
                    "name": "main",
                    "is_pub": true,
                    "params": [],
                    "ret_ty": "i64",
                    "uses": [],
                    "body": [
                        {"op": "let", "name": "r", "mutable": false, "ty": "i64", "value": {"kind": "call", "callee": "fib", "args": [{"kind": "int", "value": 10}]}},
                        {"op": "expr", "value": {"kind": "call", "callee": "print_i64", "args": [{"kind": "ident", "name": "r"}]}},
                        {"op": "return", "value": {"kind": "ident", "name": "r"}}
                    ]
                }
            ]
        }"#;
        let module = process_ydir_json(json).expect("valid module");
        let mut out = Vec::new();
        let val = exec::run_module_with_writer(&module, "main", &mut out).expect("exec ok");
        assert_eq!(val, exec::Value::I64(55));
        assert_eq!(String::from_utf8(out).unwrap(), "55\n");
    }

    #[test]
    fn exec_while_continue_break_and_if_else() {
        let json = r#"{
            "ydir_version": 1,
            "module": "loop_demo",
            "functions": [
                {
                    "name": "main",
                    "is_pub": true,
                    "params": [],
                    "ret_ty": "i64",
                    "uses": [],
                    "body": [
                        {"op": "let", "name": "i", "mutable": true, "ty": "i64", "value": {"kind": "int", "value": 0}},
                        {"op": "let", "name": "sum", "mutable": true, "ty": "i64", "value": {"kind": "int", "value": 0}},
                        {
                            "op": "while",
                            "cond": {"kind": "binary", "op": "<", "left": {"kind": "ident", "name": "i"}, "right": {"kind": "int", "value": 10}},
                            "body": [
                                {"op": "assign", "name": "i", "value": {"kind": "binary", "op": "+", "left": {"kind": "ident", "name": "i"}, "right": {"kind": "int", "value": 1}}},
                                {
                                    "op": "if",
                                    "cond": {"kind": "binary", "op": "==", "left": {"kind": "binary", "op": "%", "left": {"kind": "ident", "name": "i"}, "right": {"kind": "int", "value": 2}}, "right": {"kind": "int", "value": 0}},
                                    "then": [{"op": "continue"}],
                                    "else": []
                                },
                                {
                                    "op": "if",
                                    "cond": {"kind": "binary", "op": ">", "left": {"kind": "ident", "name": "i"}, "right": {"kind": "int", "value": 7}},
                                    "then": [{"op": "break"}],
                                    "else": [{"op": "assign", "name": "sum", "value": {"kind": "binary", "op": "+", "left": {"kind": "ident", "name": "sum"}, "right": {"kind": "ident", "name": "i"}}}]
                                }
                            ]
                        },
                        {"op": "return", "value": {"kind": "ident", "name": "sum"}}
                    ]
                }
            ]
        }"#;
        let module = process_ydir_json(json).expect("valid module");
        let mut out = Vec::new();
        let val = exec::run_module_with_writer(&module, "main", &mut out).expect("exec ok");
        // Odds <= 7: 1 + 3 + 5 + 7 = 16
        assert_eq!(val, exec::Value::I64(16));
    }

    #[test]
    fn exec_string_printing() {
        let json = r#"{
            "ydir_version": 1,
            "module": "str_demo",
            "functions": [
                {
                    "name": "main",
                    "is_pub": true,
                    "params": [],
                    "ret_ty": "unit",
                    "uses": [],
                    "body": [
                        {"op": "let", "name": "msg", "mutable": false, "ty": "str", "value": {"kind": "binary", "op": "+", "left": {"kind": "str", "value": "hello, "}, "right": {"kind": "str", "value": "ydir"}}},
                        {"op": "expr", "value": {"kind": "call", "callee": "print", "args": [{"kind": "ident", "name": "msg"}]}},
                        {"op": "return", "value": null}
                    ]
                }
            ]
        }"#;
        let module = process_ydir_json(json).expect("valid module");
        let mut out = Vec::new();
        let val = exec::run_module_with_writer(&module, "main", &mut out).expect("exec ok");
        assert_eq!(val, exec::Value::Unit);
        assert_eq!(String::from_utf8(out).unwrap(), "hello, ydir\n");
    }

    #[test]
    fn exec_unsupported_call_and_op_return_exit_75() {
        let call_json = r#"{
            "ydir_version": 1,
            "module": "unsup_call",
            "functions": [
                {
                    "name": "main",
                    "is_pub": true,
                    "params": [],
                    "ret_ty": "unit",
                    "uses": [],
                    "body": [
                        {"op": "expr", "value": {"kind": "call", "callee": "mystery_builtin", "args": []}}
                    ]
                }
            ]
        }"#;
        let module = process_ydir_json(call_json).expect("valid schema");
        let mut out = Vec::new();
        let err = exec::run_module_with_writer(&module, "main", &mut out)
            .expect_err("expected exit-75 fallback");
        assert_eq!(err.exit_code(), UNSUPPORTED_EXIT_CODE as u8);
        assert!(err.to_string().contains("mystery_builtin"));

        let binop_json = r#"{
            "ydir_version": 1,
            "module": "unsup_op",
            "functions": [
                {
                    "name": "main",
                    "is_pub": true,
                    "params": [],
                    "ret_ty": "i64",
                    "uses": [],
                    "body": [
                        {"op": "return", "value": {"kind": "binary", "op": "**", "left": {"kind": "int", "value": 2}, "right": {"kind": "int", "value": 3}}}
                    ]
                }
            ]
        }"#;
        let module = process_ydir_json(binop_json).expect("valid schema");
        let err = exec::run_module_with_writer(&module, "main", &mut out)
            .expect_err("expected exit-75 fallback");
        assert_eq!(err.exit_code(), UNSUPPORTED_EXIT_CODE as u8);
        assert!(err.to_string().contains("unsupported binary op"));
    }

    #[test]
    fn parse_cli_args_supports_run_and_entry() {
        let default_args = parse_args(vec!["sample.json".to_string()]).expect("ok");
        assert!(!default_args.run);
        assert_eq!(default_args.entry, "main");
        assert_eq!(default_args.input_path.as_deref(), Some("sample.json"));

        let run_args = parse_args(vec![
            "--run".to_string(),
            "--entry".to_string(),
            "compute".to_string(),
            "-".to_string(),
        ])
        .expect("ok");
        assert!(run_args.run);
        assert_eq!(run_args.entry, "compute");
        assert_eq!(run_args.input_path.as_deref(), Some("-"));
    }

    #[test]
    fn exec_arith_trap_exits_106() {
        let cases = [
            // i64 add overflow
            format!(
                r#"{{"ydir_version":1,"module":"t","functions":[{{"name":"main","is_pub":true,"params":[],"ret_ty":"i64","uses":[],"body":[{{"op":"return","value":{{"kind":"binary","op":"+","left":{{"kind":"int","value":{}}},"right":{{"kind":"int","value":1}}}}}}]}}]}}"#,
                i64::MAX
            ),
            // i64 sub overflow
            format!(
                r#"{{"ydir_version":1,"module":"t","functions":[{{"name":"main","is_pub":true,"params":[],"ret_ty":"i64","uses":[],"body":[{{"op":"return","value":{{"kind":"binary","op":"-","left":{{"kind":"int","value":{}}},"right":{{"kind":"int","value":1}}}}}}]}}]}}"#,
                i64::MIN
            ),
            // i64 mul overflow
            format!(
                r#"{{"ydir_version":1,"module":"t","functions":[{{"name":"main","is_pub":true,"params":[],"ret_ty":"i64","uses":[],"body":[{{"op":"return","value":{{"kind":"binary","op":"*","left":{{"kind":"int","value":{}}},"right":{{"kind":"int","value":2}}}}}}]}}]}}"#,
                i64::MAX
            ),
            // i64 unary neg overflow
            format!(
                r#"{{"ydir_version":1,"module":"t","functions":[{{"name":"main","is_pub":true,"params":[],"ret_ty":"i64","uses":[],"body":[{{"op":"return","value":{{"kind":"unary","op":"-","expr":{{"kind":"int","value":{}}}}}}}]}}]}}"#,
                i64::MIN
            ),
            // div by zero
            r#"{"ydir_version":1,"module":"t","functions":[{"name":"main","is_pub":true,"params":[],"ret_ty":"i64","uses":[],"body":[{"op":"return","value":{"kind":"binary","op":"/","left":{"kind":"int","value":1},"right":{"kind":"int","value":0}}}]}]}"#.to_string(),
            // mod by zero
            r#"{"ydir_version":1,"module":"t","functions":[{"name":"main","is_pub":true,"params":[],"ret_ty":"i64","uses":[],"body":[{"op":"return","value":{"kind":"binary","op":"%","left":{"kind":"int","value":1},"right":{"kind":"int","value":0}}}]}]}"#.to_string(),
            // i64::MIN / -1
            format!(
                r#"{{"ydir_version":1,"module":"t","functions":[{{"name":"main","is_pub":true,"params":[],"ret_ty":"i64","uses":[],"body":[{{"op":"return","value":{{"kind":"binary","op":"/","left":{{"kind":"int","value":{}}},"right":{{"kind":"int","value":-1}}}}}}]}}]}}"#,
                i64::MIN
            ),
            // i64::MIN % -1
            format!(
                r#"{{"ydir_version":1,"module":"t","functions":[{{"name":"main","is_pub":true,"params":[],"ret_ty":"i64","uses":[],"body":[{{"op":"return","value":{{"kind":"binary","op":"%","left":{{"kind":"int","value":{}}},"right":{{"kind":"int","value":-1}}}}}}]}}]}}"#,
                i64::MIN
            ),
        ];

        for json in &cases {
            let module = process_ydir_json(json).expect("valid schema");
            let mut out = Vec::new();
            let err = exec::run_module_with_writer(&module, "main", &mut out)
                .expect_err("expected arith trap");
            assert_eq!(
                err.exit_code(),
                rt::ARITH_TRAP_EXIT_CODE as u8,
                "expected exit 106 for {json}, got {err}"
            );
            assert!(matches!(err, exec::ExecError::ArithTrap(_)));
        }
    }

    #[test]
    fn exec_print_and_assert_builtins() {
        let json = r#"{
            "ydir_version": 1,
            "module": "print_assert_demo",
            "functions": [
                {
                    "name": "main",
                    "is_pub": true,
                    "params": [],
                    "ret_ty": "unit",
                    "uses": [],
                    "body": [
                        {"op": "expr", "value": {"kind": "call", "callee": "print_bool", "args": [{"kind": "bool", "value": true}]}},
                        {"op": "expr", "value": {"kind": "call", "callee": "print_bool", "args": [{"kind": "bool", "value": false}]}},
                        {"op": "expr", "value": {"kind": "call", "callee": "print_f64", "args": [{"kind": "float", "value": "3.5"}]}},
                        {"op": "let", "name": "f", "mutable": false, "ty": "f32", "value": {"kind": "float", "value": "1.25"}},
                        {"op": "expr", "value": {"kind": "call", "callee": "print_f32", "args": [{"kind": "ident", "name": "f"}]}},
                        {"op": "let", "name": "a", "mutable": false, "ty": "u8", "value": {"kind": "int", "value": 7}},
                        {"op": "let", "name": "b", "mutable": false, "ty": "u32", "value": {"kind": "int", "value": 42}},
                        {"op": "let", "name": "c", "mutable": false, "ty": "u64", "value": {"kind": "uint", "value": 99}},
                        {"op": "expr", "value": {"kind": "call", "callee": "print_u8", "args": [{"kind": "ident", "name": "a"}]}},
                        {"op": "expr", "value": {"kind": "call", "callee": "print_u32", "args": [{"kind": "ident", "name": "b"}]}},
                        {"op": "expr", "value": {"kind": "call", "callee": "print_u64", "args": [{"kind": "ident", "name": "c"}]}},
                        {"op": "expr", "value": {"kind": "call", "callee": "assert", "args": [{"kind": "bool", "value": true}]}},
                        {"op": "expr", "value": {"kind": "call", "callee": "assert_str_eq", "args": [{"kind": "str", "value": "ok"}, {"kind": "str", "value": "ok"}]}},
                        {"op": "return", "value": null}
                    ]
                }
            ]
        }"#;
        let module = process_ydir_json(json).expect("valid module");
        let mut out = Vec::new();
        let val = exec::run_module_with_writer(&module, "main", &mut out).expect("exec ok");
        assert_eq!(val, exec::Value::Unit);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "true\nfalse\n3.5\n1.25\n7\n42\n99\n"
        );

        let fail_assert = r#"{"ydir_version":1,"module":"t","functions":[{"name":"main","is_pub":true,"params":[],"ret_ty":"unit","uses":[],"body":[{"op":"expr","value":{"kind":"call","callee":"assert","args":[{"kind":"bool","value":false}]}}]}]}"#;
        let err = exec::run_module_with_writer(
            &process_ydir_json(fail_assert).unwrap(),
            "main",
            &mut Vec::new(),
        )
        .expect_err("expected assertion failure");
        assert!(matches!(err, exec::ExecError::AssertionFailed(_)));

        let fail_str_eq = r#"{"ydir_version":1,"module":"t","functions":[{"name":"main","is_pub":true,"params":[],"ret_ty":"unit","uses":[],"body":[{"op":"expr","value":{"kind":"call","callee":"assert_str_eq","args":[{"kind":"str","value":"a"},{"kind":"str","value":"b"}]}}]}]}"#;
        let err = exec::run_module_with_writer(
            &process_ydir_json(fail_str_eq).unwrap(),
            "main",
            &mut Vec::new(),
        )
        .expect_err("expected assert_str_eq failure");
        assert!(matches!(err, exec::ExecError::AssertionFailed(_)));
    }

    #[test]
    fn exec_string_and_conversion_and_wrapping_builtins() {
        let json = format!(
            r#"{{
            "ydir_version": 1,
            "module": "builtins_demo",
            "functions": [
                {{
                    "name": "main",
                    "is_pub": true,
                    "params": [],
                    "ret_ty": "i64",
                    "uses": [],
                    "body": [
                        {{"op": "let", "name": "s", "mutable": false, "ty": "str", "value": {{"kind": "call", "callee": "str_trim", "args": [{{"kind": "str", "value": "  hello isurus\r\n"}}]}}}},
                        {{"op": "expr", "value": {{"kind": "call", "callee": "assert_str_eq", "args": [{{"kind": "ident", "name": "s"}}, {{"kind": "str", "value": "hello isurus"}}]}}}},
                        {{"op": "expr", "value": {{"kind": "call", "callee": "assert_eq", "args": [{{"kind": "call", "callee": "str_len", "args": [{{"kind": "ident", "name": "s"}}]}}, {{"kind": "int", "value": 12}}]}}}},
                        {{"op": "expr", "value": {{"kind": "call", "callee": "assert", "args": [{{"kind": "call", "callee": "str_eq", "args": [{{"kind": "call", "callee": "str_concat", "args": [{{"kind": "str", "value": "a"}}, {{"kind": "str", "value": "b"}}]}}, {{"kind": "str", "value": "ab"}}]}} ]}}}},
                        {{"op": "expr", "value": {{"kind": "call", "callee": "assert", "args": [{{"kind": "call", "callee": "str_contains", "args": [{{"kind": "ident", "name": "s"}}, {{"kind": "str", "value": "isurus"}}]}} ]}}}},
                        {{"op": "expr", "value": {{"kind": "call", "callee": "assert", "args": [{{"kind": "call", "callee": "str_starts_with", "args": [{{"kind": "ident", "name": "s"}}, {{"kind": "str", "value": "hello"}}]}} ]}}}},
                        {{"op": "expr", "value": {{"kind": "call", "callee": "assert", "args": [{{"kind": "call", "callee": "str_ends_with", "args": [{{"kind": "ident", "name": "s"}}, {{"kind": "str", "value": "isurus"}}]}} ]}}}},
                        {{"op": "expr", "value": {{"kind": "call", "callee": "assert_str_eq", "args": [{{"kind": "call", "callee": "i64_to_str", "args": [{{"kind": "int", "value": -42}}]}}, {{"kind": "str", "value": "-42"}}]}}}},
                        {{"op": "expr", "value": {{"kind": "call", "callee": "assert_eq", "args": [{{"kind": "call", "callee": "f64_to_i64", "args": [{{"kind": "call", "callee": "f64_abs", "args": [{{"kind": "call", "callee": "i64_to_f64", "args": [{{"kind": "int", "value": -9}}]}}]}}]}}, {{"kind": "int", "value": 9}}]}}}},
                        {{"op": "expr", "value": {{"kind": "call", "callee": "assert_eq", "args": [{{"kind": "call", "callee": "f32_to_i64", "args": [{{"kind": "call", "callee": "f32_abs", "args": [{{"kind": "call", "callee": "i64_to_f32", "args": [{{"kind": "int", "value": -7}}]}}]}}]}}, {{"kind": "int", "value": 7}}]}}}},
                        {{"op": "expr", "value": {{"kind": "call", "callee": "assert_eq", "args": [{{"kind": "call", "callee": "f64_to_i64", "args": [{{"kind": "call", "callee": "f32_to_f64", "args": [{{"kind": "call", "callee": "f64_to_f32", "args": [{{"kind": "float", "value": "12.0"}}]}}]}}]}}, {{"kind": "int", "value": 12}}]}}}},
                        {{"op": "expr", "value": {{"kind": "call", "callee": "assert_eq", "args": [{{"kind": "call", "callee": "u8_to_i64", "args": [{{"kind": "int", "value": 200}}]}}, {{"kind": "int", "value": 200}}]}}}},
                        {{"op": "expr", "value": {{"kind": "call", "callee": "assert_eq", "args": [{{"kind": "call", "callee": "u32_to_i64", "args": [{{"kind": "int", "value": 1000}}]}}, {{"kind": "int", "value": 1000}}]}}}},
                        {{"op": "expr", "value": {{"kind": "call", "callee": "assert_eq", "args": [{{"kind": "call", "callee": "u64_to_i64", "args": [{{"kind": "call", "callee": "i64_to_u64", "args": [{{"kind": "int", "value": -5}}]}}]}}, {{"kind": "int", "value": -5}}]}}}},
                        {{"op": "expr", "value": {{"kind": "call", "callee": "assert_eq", "args": [{{"kind": "call", "callee": "wrapping_add", "args": [{{"kind": "int", "value": {max}}},{{"kind": "int", "value": 1}}]}}, {{"kind": "int", "value": {min}}}]}}}},
                        {{"op": "expr", "value": {{"kind": "call", "callee": "assert_eq", "args": [{{"kind": "call", "callee": "wrapping_sub", "args": [{{"kind": "int", "value": {min}}},{{"kind": "int", "value": 1}}]}}, {{"kind": "int", "value": {max}}}]}}}},
                        {{"op": "expr", "value": {{"kind": "call", "callee": "assert_eq", "args": [{{"kind": "call", "callee": "wrapping_mul", "args": [{{"kind": "int", "value": {max}}},{{"kind": "int", "value": 2}}]}}, {{"kind": "int", "value": -2}}]}}}},
                        {{"op": "expr", "value": {{"kind": "call", "callee": "assert_eq", "args": [{{"kind": "call", "callee": "wrapping_neg", "args": [{{"kind": "int", "value": {min}}}]}}, {{"kind": "int", "value": {min}}}]}}}},
                        {{"op": "return", "value": {{"kind": "int", "value": 0}}}}
                    ]
                }}
            ]
        }}"#,
            max = i64::MAX,
            min = i64::MIN
        );
        let module = process_ydir_json(&json).expect("valid module");
        let mut out = Vec::new();
        let val = exec::run_module_with_writer(&module, "main", &mut out).expect("exec ok");
        assert_eq!(val, exec::Value::I64(0));
    }

    #[test]
    fn exec_unsigned_literal_unification_and_exit_106_traps() {
        let ok_json = r#"{
            "ydir_version": 1,
            "module": "unsigned_ops",
            "functions": [
                {
                    "name": "main",
                    "is_pub": true,
                    "params": [],
                    "ret_ty": "u8",
                    "uses": [],
                    "body": [
                        {"op": "let", "name": "x", "mutable": true, "ty": "u8", "value": {"kind": "int", "value": 10}},
                        {"op": "assign", "name": "x", "value": {"kind": "binary", "op": "+", "left": {"kind": "ident", "name": "x"}, "right": {"kind": "int", "value": 5}}},
                        {"op": "assign", "name": "x", "value": {"kind": "binary", "op": "<<", "left": {"kind": "ident", "name": "x"}, "right": {"kind": "int", "value": 1}}},
                        {"op": "expr", "value": {"kind": "call", "callee": "assert", "args": [{"kind": "binary", "op": "<", "left": {"kind": "ident", "name": "x"}, "right": {"kind": "int", "value": 255}}]}},
                        {"op": "return", "value": {"kind": "ident", "name": "x"}}
                    ]
                }
            ]
        }"#;
        let module = process_ydir_json(ok_json).expect("valid module");
        let val =
            exec::run_module_with_writer(&module, "main", &mut Vec::new()).expect("exec ok");
        assert_eq!(val, exec::Value::U8(30));

        let trap_cases = [
            // u8 add overflow via literal unification -> exit 106
            r#"{"ydir_version":1,"module":"t","functions":[{"name":"main","is_pub":true,"params":[],"ret_ty":"u8","uses":[],"body":[{"op":"let","name":"x","mutable":false,"ty":"u8","value":{"kind":"int","value":250}},{"op":"return","value":{"kind":"binary","op":"+","left":{"kind":"ident","name":"x"},"right":{"kind":"int","value":10}}}]}]}"#,
            // u32 div by zero -> exit 106
            r#"{"ydir_version":1,"module":"t","functions":[{"name":"main","is_pub":true,"params":[],"ret_ty":"u32","uses":[],"body":[{"op":"let","name":"x","mutable":false,"ty":"u32","value":{"kind":"int","value":10}},{"op":"return","value":{"kind":"binary","op":"/","left":{"kind":"ident","name":"x"},"right":{"kind":"int","value":0}}}]}]}"#,
            // u64 sub underflow -> exit 106
            r#"{"ydir_version":1,"module":"t","functions":[{"name":"main","is_pub":true,"params":[],"ret_ty":"u64","uses":[],"body":[{"op":"let","name":"x","mutable":false,"ty":"u64","value":{"kind":"uint","value":0}},{"op":"return","value":{"kind":"binary","op":"-","left":{"kind":"ident","name":"x"},"right":{"kind":"int","value":1}}}]}]}"#,
        ];
        for json in &trap_cases {
            let m = process_ydir_json(json).expect("valid schema");
            let err = exec::run_module_with_writer(&m, "main", &mut Vec::new())
                .expect_err("expected exit 106 arith trap");
            assert_eq!(err.exit_code(), rt::ARITH_TRAP_EXIT_CODE as u8);
            assert!(matches!(err, exec::ExecError::ArithTrap(_)));
        }
    }

    #[test]
    fn executes_struct_enum_match_vec_map_opt_res_try() {
        let json = r#"{
            "ydir_version": 1,
            "module": "agg_v29",
            "functions": [
                {
                    "name": "safe_div",
                    "is_pub": false,
                    "params": [{"name": "a", "ty": "i64"}, {"name": "b", "ty": "i64"}],
                    "ret_ty": "res[i64,str]",
                    "uses": [],
                    "body": [
                        {
                            "op": "if",
                            "cond": {"kind": "binary", "op": "==", "left": {"kind": "ident", "name": "b"}, "right": {"kind": "int", "value": 0}},
                            "then": [{"op": "return", "value": {"kind": "res_err", "value": {"kind": "str", "value": "div0"}}}],
                            "else": []
                        },
                        {"op": "return", "value": {"kind": "res_ok", "value": {"kind": "binary", "op": "/", "left": {"kind": "ident", "name": "a"}, "right": {"kind": "ident", "name": "b"}}}}
                    ]
                },
                {
                    "name": "ratio",
                    "is_pub": false,
                    "params": [{"name": "a", "ty": "i64"}, {"name": "b", "ty": "i64"}],
                    "ret_ty": "res[i64,str]",
                    "uses": [],
                    "body": [
                        {"op": "let", "name": "q", "mutable": false, "ty": "i64", "value": {"kind": "try", "expr": {"kind": "call", "callee": "safe_div", "args": [{"kind": "ident", "name": "a"}, {"kind": "ident", "name": "b"}]}}},
                        {"op": "return", "value": {"kind": "res_ok", "value": {"kind": "binary", "op": "*", "left": {"kind": "ident", "name": "q"}, "right": {"kind": "int", "value": 10}}}}
                    ]
                },
                {
                    "name": "main",
                    "is_pub": true,
                    "params": [],
                    "ret_ty": "i64",
                    "uses": [],
                    "body": [
                        {"op": "let", "name": "p", "mutable": true, "ty": "Point", "value": {"kind": "struct_lit", "name": "Point", "fields": [{"name": "x", "value": {"kind": "int", "value": 3}}, {"name": "y", "value": {"kind": "int", "value": 4}}]}},
                        {"op": "field_assign", "object": "p", "fields": ["x"], "value": {"kind": "int", "value": 10}},
                        {"op": "let", "name": "v", "mutable": true, "ty": "vec[i64]", "value": {"kind": "vec_lit", "elems": [{"kind": "int", "value": 1}, {"kind": "int", "value": 2}]}},
                        {"op": "expr", "value": {"kind": "method_call", "receiver": {"kind": "ident", "name": "v"}, "method": "push", "args": [{"kind": "int", "value": 3}]}},
                        {"op": "let", "name": "sum", "mutable": true, "ty": "i64", "value": {"kind": "int", "value": 0}},
                        {"op": "for", "var": "item", "iter": {"kind": "ident", "name": "v"}, "body": [
                            {"op": "assign", "name": "sum", "value": {"kind": "binary", "op": "+", "left": {"kind": "ident", "name": "sum"}, "right": {"kind": "ident", "name": "item"}}}
                        ]},
                        {"op": "let", "name": "m", "mutable": true, "ty": "map[str,i64]", "value": {"kind": "map_lit"}},
                        {"op": "expr", "value": {"kind": "method_call", "receiver": {"kind": "ident", "name": "m"}, "method": "set", "args": [{"kind": "str", "value": "k"}, {"kind": "int", "value": 5}]}},
                        {"op": "let", "name": "mv", "mutable": false, "ty": "i64", "value": {"kind": "match_expr", "scrutinee": {"kind": "method_call", "receiver": {"kind": "ident", "name": "m"}, "method": "get", "args": [{"kind": "str", "value": "k"}]}, "arms": [
                            {"pattern": {"pat": "opt_some", "binding": "x"}, "expr": {"kind": "ident", "name": "x"}},
                            {"pattern": {"pat": "opt_none"}, "expr": {"kind": "int", "value": 0}}
                        ]}},
                        {"op": "let", "name": "rv", "mutable": false, "ty": "i64", "value": {"kind": "match_expr", "scrutinee": {"kind": "call", "callee": "ratio", "args": [{"kind": "int", "value": 42}, {"kind": "int", "value": 6}]}, "arms": [
                            {"pattern": {"pat": "res_ok", "binding": "r"}, "expr": {"kind": "ident", "name": "r"}},
                            {"pattern": {"pat": "res_err", "binding": null}, "expr": {"kind": "int", "value": 0}}
                        ]}},
                        {"op": "return", "value": {"kind": "binary", "op": "+", "left": {"kind": "binary", "op": "+", "left": {"kind": "field", "object": {"kind": "ident", "name": "p"}, "field": "x"}, "right": {"kind": "ident", "name": "sum"}}, "right": {"kind": "binary", "op": "+", "left": {"kind": "ident", "name": "mv"}, "right": {"kind": "ident", "name": "rv"}}}}
                    ]
                }
            ]
        }"#;
        let module: YdirModule = serde_json::from_str(json).expect("parse aggregate YDIR");
        validate_module(&module).expect("validate aggregate YDIR");
        let mut out = Vec::new();
        let val = exec::run_module_with_writer(&module, "main", &mut out).expect("run aggregate YDIR");
        assert_eq!(val, exec::Value::I64(10 + 6 + 5 + 70));
    }

    #[test]
    fn vec_out_of_bounds_returns_exit_102() {
        let json = r#"{
            "ydir_version": 1,
            "module": "oob_v29",
            "functions": [{
                "name": "main",
                "is_pub": true,
                "params": [],
                "ret_ty": "i64",
                "uses": [],
                "body": [
                    {"op": "let", "name": "v", "mutable": false, "ty": "vec[i64]", "value": {"kind": "vec_lit", "elems": [{"kind": "int", "value": 1}]}},
                    {"op": "return", "value": {"kind": "index", "object": {"kind": "ident", "name": "v"}, "index": {"kind": "int", "value": 5}}}
                ]
            }]
        }"#;
        let module: YdirModule = serde_json::from_str(json).expect("parse oob YDIR");
        validate_module(&module).expect("validate oob YDIR");
        let mut out = Vec::new();
        let err = exec::run_module_with_writer(&module, "main", &mut out).expect_err("expected bounds trap");
        assert_eq!(err.exit_code(), 102);
    }

    #[test]
    fn jit_exec_fib_22_native() {
        let json = r#"{
            "ydir_version": 1,
            "module": "jit_fib22",
            "functions": [
                {
                    "name": "fib",
                    "is_pub": false,
                    "params": [{"name": "n", "ty": "i64"}],
                    "ret_ty": "i64",
                    "uses": [],
                    "body": [
                        {
                            "op": "if",
                            "cond": {"kind": "binary", "op": "<=", "left": {"kind": "ident", "name": "n"}, "right": {"kind": "int", "value": 1}},
                            "then": [{"op": "return", "value": {"kind": "ident", "name": "n"}}],
                            "else": []
                        },
                        {
                            "op": "return",
                            "value": {
                                "kind": "binary",
                                "op": "+",
                                "left": {"kind": "call", "callee": "fib", "args": [{"kind": "binary", "op": "-", "left": {"kind": "ident", "name": "n"}, "right": {"kind": "int", "value": 1}}]},
                                "right": {"kind": "call", "callee": "fib", "args": [{"kind": "binary", "op": "-", "left": {"kind": "ident", "name": "n"}, "right": {"kind": "int", "value": 2}}]}
                            }
                        }
                    ]
                },
                {
                    "name": "main",
                    "is_pub": true,
                    "params": [],
                    "ret_ty": "i64",
                    "uses": [],
                    "body": [
                        {"op": "let", "name": "r", "mutable": false, "ty": "i64", "value": {"kind": "call", "callee": "fib", "args": [{"kind": "int", "value": 22}]}},
                        {"op": "expr", "value": {"kind": "call", "callee": "print_i64", "args": [{"kind": "ident", "name": "r"}]}},
                        {"op": "return", "value": {"kind": "ident", "name": "r"}}
                    ]
                }
            ]
        }"#;
        let module: YdirModule = serde_json::from_str(json).expect("parse jit fib22");
        validate_module(&module).expect("validate jit fib22");
        let (val, out) = jit::jit_run_module_captured(&module, "main").expect("jit run fib22");
        assert_eq!(val, 17711);
        assert_eq!(out, "17711\n");
    }

    #[test]
    fn jit_exec_struct_enum_match_vec_map_opt_res_try() {
        let json = r#"{
            "ydir_version": 1,
            "module": "jit_agg_v2",
            "structs": [
                {"name": "Point", "fields": [{"name": "x", "ty": "i64"}, {"name": "y", "ty": "i64"}]}
            ],
            "enums": [
                {"name": "Shape", "variants": [
                    {"name": "Dot", "tag": 0, "payload_ty": null},
                    {"name": "Circle", "tag": 1, "payload_ty": "i64"}
                ]}
            ],
            "functions": [
                {
                    "name": "safe_div",
                    "is_pub": false,
                    "params": [{"name": "a", "ty": "i64"}, {"name": "b", "ty": "i64"}],
                    "ret_ty": "res[i64,str]",
                    "uses": [],
                    "body": [
                        {
                            "op": "if",
                            "cond": {"kind": "binary", "op": "==", "left": {"kind": "ident", "name": "b"}, "right": {"kind": "int", "value": 0}},
                            "then": [{"op": "return", "value": {"kind": "res_err", "value": {"kind": "str", "value": "div0"}}}],
                            "else": [{"op": "return", "value": {"kind": "res_ok", "value": {"kind": "binary", "op": "/", "left": {"kind": "ident", "name": "a"}, "right": {"kind": "ident", "name": "b"}}}}]
                        }
                    ]
                },
                {
                    "name": "ratio",
                    "is_pub": false,
                    "params": [{"name": "a", "ty": "i64"}, {"name": "b", "ty": "i64"}],
                    "ret_ty": "res[i64,str]",
                    "uses": [],
                    "body": [
                        {"op": "let", "name": "q", "mutable": false, "ty": "i64", "value": {"kind": "try", "expr": {"kind": "call", "callee": "safe_div", "args": [{"kind": "ident", "name": "a"}, {"kind": "ident", "name": "b"}]}}},
                        {"op": "return", "value": {"kind": "res_ok", "value": {"kind": "binary", "op": "*", "left": {"kind": "ident", "name": "q"}, "right": {"kind": "int", "value": 10}}}}
                    ]
                },
                {
                    "name": "main",
                    "is_pub": true,
                    "params": [],
                    "ret_ty": "i64",
                    "uses": [],
                    "body": [
                        {"op": "let", "name": "p", "mutable": true, "ty": "Point", "value": {"kind": "struct_lit", "name": "Point", "fields": [{"name": "x", "value": {"kind": "int", "value": 3}}, {"name": "y", "value": {"kind": "int", "value": 4}}]}},
                        {"op": "field_assign", "object": "p", "fields": ["x"], "value": {"kind": "int", "value": 10}},
                        {"op": "let", "name": "sh", "mutable": false, "ty": "Shape", "value": {"kind": "enum_lit", "enum_name": "Shape", "variant": "Circle", "payload": {"kind": "int", "value": 9}}},
                        {"op": "let", "name": "sv", "mutable": false, "ty": "i64", "value": {"kind": "match_expr", "scrutinee": {"kind": "ident", "name": "sh"}, "arms": [
                            {"pattern": {"pat": "enum_variant", "enum_name": "Shape", "variant": "Circle", "binding": "r"}, "expr": {"kind": "ident", "name": "r"}},
                            {"pattern": {"pat": "wildcard"}, "expr": {"kind": "int", "value": 0}}
                        ]}},
                        {"op": "let", "name": "v", "mutable": true, "ty": "vec[i64]", "value": {"kind": "vec_lit", "elems": [{"kind": "int", "value": 1}, {"kind": "int", "value": 2}]}},
                        {"op": "expr", "value": {"kind": "method_call", "receiver": {"kind": "ident", "name": "v"}, "method": "push", "args": [{"kind": "int", "value": 3}]}},
                        {"op": "let", "name": "sum", "mutable": true, "ty": "i64", "value": {"kind": "int", "value": 0}},
                        {"op": "for", "var": "item", "iter": {"kind": "ident", "name": "v"}, "body": [
                            {"op": "assign", "name": "sum", "value": {"kind": "binary", "op": "+", "left": {"kind": "ident", "name": "sum"}, "right": {"kind": "ident", "name": "item"}}}
                        ]},
                        {"op": "let", "name": "m", "mutable": true, "ty": "map[str,i64]", "value": {"kind": "map_lit"}},
                        {"op": "expr", "value": {"kind": "method_call", "receiver": {"kind": "ident", "name": "m"}, "method": "set", "args": [{"kind": "str", "value": "k"}, {"kind": "int", "value": 5}]}},
                        {"op": "let", "name": "mv", "mutable": false, "ty": "i64", "value": {"kind": "match_expr", "scrutinee": {"kind": "method_call", "receiver": {"kind": "ident", "name": "m"}, "method": "get", "args": [{"kind": "str", "value": "k"}]}, "arms": [
                            {"pattern": {"pat": "opt_some", "binding": "x"}, "expr": {"kind": "ident", "name": "x"}},
                            {"pattern": {"pat": "opt_none"}, "expr": {"kind": "int", "value": 0}}
                        ]}},
                        {"op": "let", "name": "rv", "mutable": false, "ty": "i64", "value": {"kind": "match_expr", "scrutinee": {"kind": "call", "callee": "ratio", "args": [{"kind": "int", "value": 42}, {"kind": "int", "value": 6}]}, "arms": [
                            {"pattern": {"pat": "res_ok", "binding": "r"}, "expr": {"kind": "ident", "name": "r"}},
                            {"pattern": {"pat": "res_err", "binding": null}, "expr": {"kind": "int", "value": 0}}
                        ]}},
                        {"op": "let", "name": "ev", "mutable": false, "ty": "i64", "value": {"kind": "match_expr", "scrutinee": {"kind": "call", "callee": "ratio", "args": [{"kind": "int", "value": 10}, {"kind": "int", "value": 0}]}, "arms": [
                            {"pattern": {"pat": "res_ok", "binding": "r"}, "expr": {"kind": "ident", "name": "r"}},
                            {"pattern": {"pat": "res_err", "binding": null}, "expr": {"kind": "int", "value": 99}}
                        ]}},
                        {"op": "return", "value": {"kind": "binary", "op": "+", "left": {"kind": "binary", "op": "+", "left": {"kind": "field", "object": {"kind": "ident", "name": "p"}, "field": "x"}, "right": {"kind": "ident", "name": "sv"}}, "right": {"kind": "binary", "op": "+", "left": {"kind": "binary", "op": "+", "left": {"kind": "ident", "name": "sum"}, "right": {"kind": "ident", "name": "mv"}}, "right": {"kind": "binary", "op": "+", "left": {"kind": "ident", "name": "rv"}, "right": {"kind": "ident", "name": "ev"}}}}}
                    ]
                }
            ]
        }"#;
        let module: YdirModule = serde_json::from_str(json).expect("parse jit agg v2");
        validate_module(&module).expect("validate jit agg v2");
        let (val, _) = jit::jit_run_module_captured(&module, "main").expect("jit run agg v2");
        assert_eq!(val, 10 + 9 + 6 + 5 + 70 + 99);
    }

    #[test]
    fn jit_exec_strings_and_control_flow() {
        let json = r#"{
            "ydir_version": 1,
            "module": "jit_str_cf",
            "functions": [{
                "name": "main",
                "is_pub": true,
                "params": [],
                "ret_ty": "i64",
                "uses": [],
                "body": [
                    {"op": "let", "name": "a", "mutable": false, "ty": "str", "value": {"kind": "str", "value": "isu"}},
                    {"op": "let", "name": "b", "mutable": false, "ty": "str", "value": {"kind": "str", "value": "rus"}},
                    {"op": "let", "name": "c", "mutable": false, "ty": "str", "value": {"kind": "binary", "op": "+", "left": {"kind": "ident", "name": "a"}, "right": {"kind": "ident", "name": "b"}}},
                    {"op": "expr", "value": {"kind": "call", "callee": "println", "args": [{"kind": "ident", "name": "c"}]}},
                    {"op": "let", "name": "eq", "mutable": false, "ty": "bool", "value": {"kind": "binary", "op": "==", "left": {"kind": "ident", "name": "c"}, "right": {"kind": "str", "value": "isurus"}}},
                    {"op": "expr", "value": {"kind": "call", "callee": "assert", "args": [{"kind": "ident", "name": "eq"}]}},
                    {"op": "return", "value": {"kind": "method_call", "receiver": {"kind": "ident", "name": "c"}, "method": "len", "args": []}}
                ]
            }]
        }"#;
        let module: YdirModule = serde_json::from_str(json).expect("parse jit str");
        validate_module(&module).expect("validate jit str");
        let (val, out) = jit::jit_run_module_captured(&module, "main").expect("jit run str");
        assert_eq!(val, 6);
        assert_eq!(out, "isurus\n");
    }
}
