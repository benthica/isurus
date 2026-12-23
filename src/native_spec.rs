//! Pure-Rust validation for `[native]` manifest and lockfile metadata
//! (`docs/superpowers/specs/2026-12-23-ffi-registry-wrappers-and-tiny-cc-design.md`).
//!
//! All failures return diagnostic code `E254_INVALID_NATIVE_SPEC`.
//! This module is intentionally dependency-free (no `regex` crate) and
//! side-effect free so both `manifest.rs` and `lockfile.rs` can reuse it.

#![allow(dead_code)]

use crate::diag::Diagnostic;

pub const ERR_INVALID_NATIVE_SPEC: &str = "E254_INVALID_NATIVE_SPEC";
const MAX_NATIVE_ID_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeMode {
    VendoredC99,
    SystemLib,
}

impl NativeMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "vendored_c99" => Some(Self::VendoredC99),
            "system_lib" => Some(Self::SystemLib),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::VendoredC99 => "vendored_c99",
            Self::SystemLib => "system_lib",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeMinCc {
    Tcc,
    Zig,
    Any,
}

impl Default for NativeMinCc {
    fn default() -> Self {
        Self::Any
    }
}

impl NativeMinCc {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "tcc" => Some(Self::Tcc),
            "zig" => Some(Self::Zig),
            "any" => Some(Self::Any),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tcc => "tcc",
            Self::Zig => "zig",
            Self::Any => "any",
        }
    }
}

/// Raw string representation of `[native]` fields parsed from `isurus.toml` or `isurus.lock`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawNativeSpec {
    pub native_id: Option<String>,
    pub native_mode: Option<String>,
    pub native_sources: Vec<String>,
    pub native_include_dirs: Vec<String>,
    pub native_defines: Vec<String>,
    pub native_link_libs: Vec<String>,
    pub native_min_cc: Option<String>,
}

/// Validated `[native]` binding specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeSpec {
    pub native_id: String,
    pub native_mode: NativeMode,
    pub native_sources: Vec<String>,
    pub native_include_dirs: Vec<String>,
    pub native_defines: Vec<String>,
    pub native_link_libs: Vec<String>,
    pub native_min_cc: NativeMinCc,
}

fn invalid_spec(
    file: &str,
    line: usize,
    message: impl Into<String>,
    patch: impl Into<String>,
) -> Diagnostic {
    Diagnostic::new(ERR_INVALID_NATIVE_SPEC, file, line, 1, message).with_patch(patch)
}

/// Validates `native_id` against `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`.
pub fn validate_native_id(file: &str, line: usize, id: &str) -> Result<(), Diagnostic> {
    let is_valid = !id.is_empty()
        && id.len() <= MAX_NATIVE_ID_LEN
        && id.bytes().enumerate().all(|(i, b)| {
            if i == 0 {
                b.is_ascii_alphanumeric()
            } else {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
            }
        });
    if is_valid {
        Ok(())
    } else {
        Err(invalid_spec(
            file,
            line,
            format!("invalid native_id '{}'", id),
            "use 1..=64 ASCII chars matching ^[A-Za-z0-9][A-Za-z0-9_.-]*$",
        ))
    }
}

/// Validates `native_mode` (`vendored_c99` | `system_lib`).
pub fn validate_native_mode(file: &str, line: usize, mode: &str) -> Result<NativeMode, Diagnostic> {
    NativeMode::parse(mode).ok_or_else(|| {
        invalid_spec(
            file,
            line,
            format!("invalid native_mode '{}'", mode),
            "use 'vendored_c99' or 'system_lib'",
        )
    })
}

/// Validates `native_min_cc` (`tcc` | `zig` | `any`).
pub fn validate_native_min_cc(
    file: &str,
    line: usize,
    min_cc: &str,
) -> Result<NativeMinCc, Diagnostic> {
    NativeMinCc::parse(min_cc).ok_or_else(|| {
        invalid_spec(
            file,
            line,
            format!("invalid native_min_cc '{}'", min_cc),
            "use 'tcc', 'zig', or 'any'",
        )
    })
}

/// Validates a relative path in `native_sources` or `native_include_dirs`.
///
/// Rejects:
/// - empty paths
/// - leading `/` (absolute paths)
/// - trailing `/` or empty segments (`//`)
/// - any `..` segment (directory traversal)
/// - any `:` (Windows drive letters / alternate data streams)
/// - any `\` (Windows path separators / escapes)
/// - NUL or ASCII control characters
pub fn validate_native_rel_path(
    file: &str,
    line: usize,
    field: &str,
    path: &str,
) -> Result<(), Diagnostic> {
    if path.is_empty() {
        return Err(invalid_spec(
            file,
            line,
            format!("invalid {} entry: path must not be empty", field),
            "provide a safe relative POSIX path such as 'vendor/foo.c'",
        ));
    }
    if path.starts_with('/') {
        return Err(invalid_spec(
            file,
            line,
            format!("invalid {} path '{}': absolute paths starting with '/' are forbidden", field, path),
            "use a package-relative path without a leading '/'",
        ));
    }
    if path.contains('\\') {
        return Err(invalid_spec(
            file,
            line,
            format!("invalid {} path '{}': backslash '\\' is forbidden", field, path),
            "use forward slashes '/' in relative paths",
        ));
    }
    if path.contains(':') {
        return Err(invalid_spec(
            file,
            line,
            format!("invalid {} path '{}': colon ':' is forbidden", field, path),
            "remove drive letters or ':' from the relative path",
        ));
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(invalid_spec(
            file,
            line,
            format!("invalid {} path '{}': control characters are forbidden", field, path),
            "use printable relative path characters only",
        ));
    }
    for segment in path.split('/') {
        if segment.is_empty() {
            return Err(invalid_spec(
                file,
                line,
                format!("invalid {} path '{}': empty path segment is forbidden", field, path),
                "remove trailing '/' or repeated '//'",
            ));
        }
        if segment == ".." {
            return Err(invalid_spec(
                file,
                line,
                format!("invalid {} path '{}': parent traversal '..' is forbidden", field, path),
                "keep native paths inside the package root without '..'",
            ));
        }
    }
    Ok(())
}

/// Validates a `native_defines` entry against `^[A-Za-z_][A-Za-z0-9_]*(=[A-Za-z0-9_.-]+)?$`.
///
/// Rejects compiler flags such as `-DFOO`, quoted values, spaces, or shell metacharacters.
pub fn validate_native_define(file: &str, line: usize, define: &str) -> Result<(), Diagnostic> {
    let (name, value) = match define.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (define, None),
    };
    let name_ok = !name.is_empty()
        && name.bytes().enumerate().all(|(i, b)| {
            if i == 0 {
                b.is_ascii_alphabetic() || b == b'_'
            } else {
                b.is_ascii_alphanumeric() || b == b'_'
            }
        });
    let value_ok = match value {
        None => true,
        Some(v) => {
            !v.is_empty()
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        }
    };
    if name_ok && value_ok {
        Ok(())
    } else {
        Err(invalid_spec(
            file,
            line,
            format!("invalid native_defines entry '{}'", define),
            "use NAME or NAME=VALUE matching ^[A-Za-z_][A-Za-z0-9_]*(=[A-Za-z0-9_.-]+)?$ (no -D prefix or flags)",
        ))
    }
}

/// Validates a `native_link_libs` entry against `^[A-Za-z0-9][A-Za-z0-9_+.-]*$`.
///
/// Rejects linker/compiler flags such as `-Wl,...`, `-L...`, `-lfoo`, paths, and whitespace.
pub fn validate_native_link_lib(file: &str, line: usize, lib: &str) -> Result<(), Diagnostic> {
    let is_valid = !lib.is_empty()
        && lib.bytes().enumerate().all(|(i, b)| {
            if i == 0 {
                b.is_ascii_alphanumeric()
            } else {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'.' | b'-')
            }
        });
    if is_valid {
        Ok(())
    } else {
        Err(invalid_spec(
            file,
            line,
            format!("invalid native_link_libs entry '{}'", lib),
            "use plain library names matching ^[A-Za-z0-9][A-Za-z0-9_+.-]*$ (no -Wl,..., -L..., or -l prefixes)",
        ))
    }
}

/// Validates all fields of a `[native]` section and returns a typed `NativeSpec`.
pub fn validate_native_spec(
    file: &str,
    line: usize,
    raw: &RawNativeSpec,
) -> Result<NativeSpec, Diagnostic> {
    let native_id = raw.native_id.as_deref().ok_or_else(|| {
        invalid_spec(
            file,
            line,
            "missing required [native].native_id",
            "set native_id to a valid identifier matching ^[A-Za-z0-9][A-Za-z0-9_.-]*$",
        )
    })?;
    validate_native_id(file, line, native_id)?;

    let mode_str = raw.native_mode.as_deref().ok_or_else(|| {
        invalid_spec(
            file,
            line,
            "missing required [native].native_mode",
            "set native_mode to 'vendored_c99' or 'system_lib'",
        )
    })?;
    let native_mode = validate_native_mode(file, line, mode_str)?;

    let native_min_cc = match raw.native_min_cc.as_deref() {
        Some(s) => validate_native_min_cc(file, line, s)?,
        None => NativeMinCc::Any,
    };

    for src in &raw.native_sources {
        validate_native_rel_path(file, line, "native_sources", src)?;
    }
    for inc in &raw.native_include_dirs {
        validate_native_rel_path(file, line, "native_include_dirs", inc)?;
    }
    for def in &raw.native_defines {
        validate_native_define(file, line, def)?;
    }
    for lib in &raw.native_link_libs {
        validate_native_link_lib(file, line, lib)?;
    }

    Ok(NativeSpec {
        native_id: native_id.to_string(),
        native_mode,
        native_sources: raw.native_sources.clone(),
        native_include_dirs: raw.native_include_dirs.clone(),
        native_defines: raw.native_defines.clone(),
        native_link_libs: raw.native_link_libs.clone(),
        native_min_cc,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_e254<T: std::fmt::Debug>(res: Result<T, Diagnostic>) {
        let err = res.expect_err("expected E254_INVALID_NATIVE_SPEC error");
        assert_eq!(err.code, ERR_INVALID_NATIVE_SPEC);
    }

    #[test]
    fn validates_native_id() {
        for ok in ["sqlite3", "tls", "http2", "zstd", "blas", "lib_1.0-rc1", "a"] {
            assert!(validate_native_id("isurus.toml", 1, ok).is_ok(), "{}", ok);
        }
        let max_len = "a".repeat(MAX_NATIVE_ID_LEN);
        assert!(validate_native_id("isurus.toml", 1, &max_len).is_ok());

        let too_long = "a".repeat(MAX_NATIVE_ID_LEN + 1);
        for bad in [
            "",
            "-sqlite3",
            ".hidden",
            "_lead",
            "a/b",
            "a\\b",
            "a:b",
            "foo bar",
            "foo;bar",
            "\"sqlite3\"",
            &too_long,
        ] {
            assert_e254(validate_native_id("isurus.toml", 1, bad));
        }
    }

    #[test]
    fn validates_native_mode() {
        assert_eq!(
            validate_native_mode("isurus.toml", 2, "vendored_c99").unwrap(),
            NativeMode::VendoredC99
        );
        assert_eq!(
            validate_native_mode("isurus.toml", 2, "system_lib").unwrap(),
            NativeMode::SystemLib
        );
        for bad in ["", "dynamic", "static", "VENDORED_C99", "vendored_c99 "] {
            assert_e254(validate_native_mode("isurus.toml", 2, bad));
        }
    }

    #[test]
    fn validates_native_min_cc() {
        assert_eq!(
            validate_native_min_cc("isurus.toml", 3, "tcc").unwrap(),
            NativeMinCc::Tcc
        );
        assert_eq!(
            validate_native_min_cc("isurus.toml", 3, "zig").unwrap(),
            NativeMinCc::Zig
        );
        assert_eq!(
            validate_native_min_cc("isurus.toml", 3, "any").unwrap(),
            NativeMinCc::Any
        );
        for bad in ["", "gcc", "clang", "msvc", "TCC", "any "] {
            assert_e254(validate_native_min_cc("isurus.toml", 3, bad));
        }
    }

    #[test]
    fn validates_relative_paths() {
        for ok in [
            "sqlite3.c",
            "vendor/sqlite3.c",
            "vendor/include/zstd.h",
            "src/c99/blas_kernel.c",
            ".",
        ] {
            assert!(
                validate_native_rel_path("isurus.toml", 4, "native_sources", ok).is_ok(),
                "{}",
                ok
            );
        }
        for bad in [
            "",
            "/etc/passwd",
            "/usr/include/sqlite3.h",
            "../evil.c",
            "vendor/../../evil.c",
            "..",
            "vendor/..",
            "C:/windows/system32/a.dll",
            "foo:bar.c",
            "vendor\\sqlite3.c",
            "vendor//sqlite3.c",
            "vendor/",
            "bad\0path.c",
            "bad\npath.c",
        ] {
            assert_e254(validate_native_rel_path(
                "isurus.toml",
                4,
                "native_sources",
                bad,
            ));
        }
    }

    #[test]
    fn validates_defines_allowlist() {
        for ok in [
            "SQLITE_OMIT_LOAD_EXTENSION",
            "SQLITE_OMIT_LOAD_EXTENSION=1",
            "SQLITE_DQS=0",
            "ZSTD_STATIC_LINKING_ONLY=1",
            "_POSIX_C_SOURCE=200809L",
            "API_VERSION=1.2.3-rc1",
        ] {
            assert!(validate_native_define("isurus.toml", 5, ok).is_ok(), "{}", ok);
        }
        for bad in [
            "",
            "-DFOO=1",
            "-DFOO",
            "1BAD=1",
            "FOO=",
            "=1",
            "FOO=bar baz",
            "FOO=\"1\"",
            "FOO=1;rm",
            "FOO=$(id)",
            "FOO=1=2",
            "FOO-BAR=1",
            "-Wl,--as-needed",
        ] {
            assert_e254(validate_native_define("isurus.toml", 5, bad));
        }
    }

    #[test]
    fn validates_link_libs_allowlist() {
        for ok in [
            "sqlite3",
            "m",
            "pthread",
            "stdc++",
            "zstd",
            "openblas",
            "ws2_32",
            "ssl-3",
            "foo.1",
        ] {
            assert!(validate_native_link_lib("isurus.toml", 6, ok).is_ok(), "{}", ok);
        }
        for bad in [
            "",
            "-Wl,--whole-archive",
            "-Wl,-rpath=/tmp",
            "-L/usr/local/lib",
            "-lsqlite3",
            "--as-needed",
            "/usr/lib/libz.so",
            "foo\\bar",
            "foo:bar",
            "sqlite3 pthread",
            "sqlite3;id",
            "lib$(id)",
        ] {
            assert_e254(validate_native_link_lib("isurus.toml", 6, bad));
        }
    }

    #[test]
    fn validates_full_native_spec() {
        let raw = RawNativeSpec {
            native_id: Some("sqlite3".to_string()),
            native_mode: Some("vendored_c99".to_string()),
            native_sources: vec!["vendor/sqlite3.c".to_string()],
            native_include_dirs: vec!["vendor".to_string()],
            native_defines: vec![
                "SQLITE_OMIT_LOAD_EXTENSION=1".to_string(),
                "SQLITE_DQS=0".to_string(),
            ],
            native_link_libs: vec!["pthread".to_string(), "m".to_string()],
            native_min_cc: Some("tcc".to_string()),
        };
        let spec = validate_native_spec("isurus.toml", 10, &raw).unwrap();
        assert_eq!(spec.native_id, "sqlite3");
        assert_eq!(spec.native_mode, NativeMode::VendoredC99);
        assert_eq!(spec.native_min_cc, NativeMinCc::Tcc);

        // Missing native_min_cc defaults to Any.
        let mut default_cc = raw.clone();
        default_cc.native_min_cc = None;
        assert_eq!(
            validate_native_spec("isurus.toml", 10, &default_cc)
                .unwrap()
                .native_min_cc,
            NativeMinCc::Any
        );

        // Missing required fields fail with E254_INVALID_NATIVE_SPEC.
        let mut missing_id = raw.clone();
        missing_id.native_id = None;
        assert_e254(validate_native_spec("isurus.toml", 10, &missing_id));

        let mut missing_mode = raw.clone();
        missing_mode.native_mode = None;
        assert_e254(validate_native_spec("isurus.toml", 10, &missing_mode));

        // Disallowed linker flag inside full spec fails with E254_INVALID_NATIVE_SPEC.
        let mut bad_lib = raw;
        bad_lib.native_link_libs.push("-Wl,-rpath,/evil".to_string());
        assert_e254(validate_native_spec("isurus.toml", 10, &bad_lib));
    }
}
