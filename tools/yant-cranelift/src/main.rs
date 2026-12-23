mod exec;
mod ir_types;
mod rt;

use std::env;
use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

use exec::run_module;
use ir_types::{validate_module, YdirModule, UNSUPPORTED_EXIT_CODE};

struct CliArgs {
    input_path: Option<String>,
    run: bool,
    entry: String,
}

fn parse_args(raw: Vec<String>) -> Result<CliArgs, String> {
    let mut input_path: Option<String> = None;
    let mut run = false;
    let mut entry = "main".to_string();

    let mut iter = raw.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--run" => run = true,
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
            eprintln!("yant-cranelift: {msg}");
            return ExitCode::from(1);
        }
    };

    let input = match read_input(cli.input_path.as_deref()) {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("yant-cranelift: {msg}");
            return ExitCode::from(1);
        }
    };

    let module = match process_ydir_json(&input) {
        Ok(m) => m,
        Err((code, msg)) => {
            eprintln!("yant-cranelift: {msg}");
            return ExitCode::from(code);
        }
    };

    if cli.run {
        match run_module(&module, &cli.entry) {
            Ok(_val) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("yant-cranelift: {err}");
                ExitCode::from(err.exit_code())
            }
        }
    } else {
        eprintln!(
            "yant-cranelift: validated YDIR v{} module '{}' ({} fn(s)); pass --run to execute",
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
}
