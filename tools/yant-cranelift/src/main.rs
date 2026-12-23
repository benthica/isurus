mod ir_types;
mod rt;

use std::env;
use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

use ir_types::{validate_module, YdirModule, UNSUPPORTED_EXIT_CODE};

fn read_input() -> Result<String, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Some(path) = args.first() {
        if path != "-" {
            return fs::read_to_string(path)
                .map_err(|e| format!("failed to read '{path}': {e}"));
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
    let input = match read_input() {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("yant-cranelift: {msg}");
            return ExitCode::from(1);
        }
    };

    match process_ydir_json(&input) {
        Ok(module) => {
            eprintln!(
                "yant-cranelift: validated YDIR v{} module '{}' ({} fn(s)); JIT execution not yet wired",
                module.ydir_version,
                module.module,
                module.functions.len()
            );
            ExitCode::SUCCESS
        }
        Err((code, msg)) => {
            eprintln!("yant-cranelift: {msg}");
            ExitCode::from(code)
        }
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
}
