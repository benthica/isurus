//! `isurus attest`: deterministic, optionally ML-DSA-65-signed quality
//! attestations for an Isurus source file.
//!
//! An attestation records the source SHA-256, capability surface, contract and
//! property counts, and secret-boundary metrics. The canonical text format is
//! line-oriented TOML-style key/value pairs followed by an optional
//! `[signature]` section. The signature covers the exact bytes before the
//! blank line that introduces `[signature]`.

use crate::ast::{FnDecl, Module, Stmt, Type};
use crate::diag::json_escape;
use crate::publish::{hex_decode, hex_encode, key_fingerprint, SigningKey};
use crate::sha256::sha256_hex;
use crate::{mldsa_host, publish};
use std::collections::BTreeSet;

pub const SCHEMA: &str = "isurus.attest/v1";
pub const SIGNATURE_MARKER: &str = "\n[signature]\n";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestSignature {
    pub algorithm: String,
    pub public_key: String,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    pub module: String,
    pub source_sha256: String,
    pub compiler: String,
    pub functions: usize,
    pub extern_functions: usize,
    pub pre_contracts: usize,
    pub post_contracts: usize,
    pub properties: usize,
    pub invariants: usize,
    pub secret_boundaries: usize,
    pub declassify_sites: usize,
    pub capabilities: Vec<String>,
    pub ffi_scopes: Vec<String>,
    pub signature: Option<AttestSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub module: String,
    pub source_sha256: String,
    pub signed: bool,
    pub algorithm: Option<String>,
    pub key_fingerprint: Option<String>,
    pub source_checked: bool,
}

fn toml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

fn parse_quoted(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    let inner = s
        .strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .ok_or_else(|| format!("expected a quoted string, got '{}'", s))?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => return Err("dangling escape in quoted string".to_string()),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn parse_array(raw: &str) -> Result<Vec<String>, String> {
    let s = raw.trim();
    let inner = s
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .ok_or_else(|| format!("expected an array, got '{}'", s))?;
    let inner = inner.trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let bytes = inner.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if *b == b'\\' {
                escaped = true;
            } else if *b == b'"' {
                in_quotes = false;
            }
        } else if *b == b'"' {
            in_quotes = true;
        } else if *b == b',' {
            items.push(parse_quoted(&inner[start..i])?);
            start = i + 1;
        }
    }
    if in_quotes {
        return Err("unterminated quoted string in array".to_string());
    }
    items.push(parse_quoted(&inner[start..])?);
    Ok(items)
}

fn count_invariants_stmt(stmt: &Stmt) -> usize {
    match stmt {
        Stmt::While {
            invariant, body, ..
        } => {
            usize::from(invariant.is_some()) + body.iter().map(count_invariants_stmt).sum::<usize>()
        }
        Stmt::For {
            invariant, body, ..
        } => {
            usize::from(invariant.is_some()) + body.iter().map(count_invariants_stmt).sum::<usize>()
        }
        Stmt::If {
            then_body,
            else_body,
            ..
        } => {
            then_body.iter().map(count_invariants_stmt).sum::<usize>()
                + else_body.iter().map(count_invariants_stmt).sum::<usize>()
        }
        Stmt::Match { arms, .. } => arms
            .iter()
            .flat_map(|a| a.body.iter())
            .map(count_invariants_stmt)
            .sum(),
        Stmt::Scope { body, .. } | Stmt::Mock { body, .. } => {
            body.iter().map(count_invariants_stmt).sum()
        }
        _ => 0,
    }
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

fn is_property_fn(f: &FnDecl) -> bool {
    let is_pure_contracted = f.name != "main"
        && f.uses.is_empty()
        && (!f.pre.is_empty() || !f.post.is_empty())
        && !f.params.is_empty()
        && f.params.iter().all(|p| is_fuzzable_param(&p.ty));
    (f.name.starts_with("prop_") || f.name.starts_with("test_prop_")) && is_pure_contracted
}

/// Builds an unsigned attestation from a parsed module and the exact source
/// bytes that were parsed.
pub fn build_attestation(module: &Module, source: &[u8]) -> Attestation {
    let mut caps = BTreeSet::new();
    let mut ffi_scopes = BTreeSet::new();
    let mut pre_contracts = 0usize;
    let mut post_contracts = 0usize;
    let mut properties = 0usize;
    let mut invariants = 0usize;
    let mut secret_boundaries = 0usize;
    let mut declassify_sites = 0usize;
    let mut extern_functions = 0usize;

    for f in &module.functions {
        for c in &f.uses {
            caps.insert(c.clone());
            let (base, scope) = crate::checker::split_cap(c);
            if base == "FFI" {
                if let Some(id) = scope {
                    ffi_scopes.insert(id.to_string());
                }
            }
        }
        pre_contracts += f.pre.len();
        post_contracts += f.post.len();
        if is_property_fn(f) {
            properties += 1;
        }
        if f.is_extern {
            extern_functions += 1;
        }
        invariants += f.body.iter().map(count_invariants_stmt).sum::<usize>();
        if crate::audit::has_secret_ty(&f.ret_ty)
            || f.params.iter().any(|p| crate::audit::has_secret_ty(&p.ty))
        {
            secret_boundaries += 1;
        }
        declassify_sites += f
            .body
            .iter()
            .map(crate::audit::count_declassify_stmt)
            .sum::<usize>();
    }

    Attestation {
        module: module.name.clone(),
        source_sha256: sha256_hex(source),
        compiler: env!("CARGO_PKG_VERSION").to_string(),
        functions: module.functions.len(),
        extern_functions,
        pre_contracts,
        post_contracts,
        properties,
        invariants,
        secret_boundaries,
        declassify_sites,
        capabilities: caps.into_iter().collect(),
        ffi_scopes: ffi_scopes.into_iter().collect(),
        signature: None,
    }
}

impl Attestation {
    /// Canonical bytes covered by the signature. Always ends with `\n`.
    pub fn render_body(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("schema = \"{}\"\n", SCHEMA));
        out.push_str(&format!("module = \"{}\"\n", toml_escape(&self.module)));
        out.push_str(&format!("source_sha256 = \"{}\"\n", self.source_sha256));
        out.push_str(&format!("compiler = \"{}\"\n", toml_escape(&self.compiler)));
        out.push_str(&format!("functions = {}\n", self.functions));
        out.push_str(&format!("extern_functions = {}\n", self.extern_functions));
        out.push_str(&format!("pre_contracts = {}\n", self.pre_contracts));
        out.push_str(&format!("post_contracts = {}\n", self.post_contracts));
        out.push_str(&format!("properties = {}\n", self.properties));
        out.push_str(&format!("invariants = {}\n", self.invariants));
        out.push_str(&format!("secret_boundaries = {}\n", self.secret_boundaries));
        out.push_str(&format!("declassify_sites = {}\n", self.declassify_sites));
        let caps: Vec<String> = self
            .capabilities
            .iter()
            .map(|c| format!("\"{}\"", toml_escape(c)))
            .collect();
        out.push_str(&format!("capabilities = [{}]\n", caps.join(", ")));
        let ffi: Vec<String> = self
            .ffi_scopes
            .iter()
            .map(|s| format!("\"{}\"", toml_escape(s)))
            .collect();
        out.push_str(&format!("ffi_scopes = [{}]\n", ffi.join(", ")));
        out
    }

    /// Renders the full attestation, including `[signature]` when signed.
    pub fn render(&self) -> String {
        let mut out = self.render_body();
        if let Some(sig) = &self.signature {
            out.push_str(SIGNATURE_MARKER);
            out.push_str(&format!(
                "algorithm = \"{}\"\n",
                toml_escape(&sig.algorithm)
            ));
            out.push_str(&format!("public_key = \"{}\"\n", sig.public_key));
            out.push_str(&format!("sig = \"{}\"\n", sig.sig));
        }
        out
    }

    /// Signs the canonical body with an ML-DSA-65 key and returns the final
    /// signed attestation text.
    pub fn sign(&mut self, key: &SigningKey) -> Result<String, String> {
        let body = self.render_body();
        let signature = mldsa_host::sign(&key.secret_key, body.as_bytes())?;
        if !mldsa_host::verify(&key.public_key, body.as_bytes(), &signature)? {
            return Err(
                "internal error: freshly created ML-DSA-65 signature did not verify".to_string(),
            );
        }
        self.signature = Some(AttestSignature {
            algorithm: publish::SIGNATURE_ALGORITHM.to_string(),
            public_key: hex_encode(&key.public_key),
            sig: hex_encode(&signature),
        });
        Ok(self.render())
    }

    pub fn to_json(&self) -> String {
        let caps: Vec<String> = self
            .capabilities
            .iter()
            .map(|c| format!("\"{}\"", json_escape(c)))
            .collect();
        let ffi: Vec<String> = self
            .ffi_scopes
            .iter()
            .map(|s| format!("\"{}\"", json_escape(s)))
            .collect();
        let sig_json = match &self.signature {
            Some(sig) => {
                let fp = hex_decode(&sig.public_key)
                    .map(|pk| key_fingerprint(&pk))
                    .unwrap_or_default();
                format!(
                    "{{\"algorithm\":\"{}\",\"public_key\":\"{}\",\"sig\":\"{}\",\"key_fingerprint\":\"{}\"}}",
                    json_escape(&sig.algorithm),
                    json_escape(&sig.public_key),
                    json_escape(&sig.sig),
                    json_escape(&fp)
                )
            }
            None => "null".to_string(),
        };
        format!(
            "{{\"schema\":\"{}\",\"module\":\"{}\",\"source_sha256\":\"{}\",\"compiler\":\"{}\",\"functions\":{},\"extern_functions\":{},\"pre_contracts\":{},\"post_contracts\":{},\"properties\":{},\"invariants\":{},\"secret_boundaries\":{},\"declassify_sites\":{},\"capabilities\":[{}],\"ffi_scopes\":[{}],\"signed\":{},\"signature\":{}}}",
            SCHEMA,
            json_escape(&self.module),
            self.source_sha256,
            json_escape(&self.compiler),
            self.functions,
            self.extern_functions,
            self.pre_contracts,
            self.post_contracts,
            self.properties,
            self.invariants,
            self.secret_boundaries,
            self.declassify_sites,
            caps.join(","),
            ffi.join(","),
            self.signature.is_some(),
            sig_json
        )
    }
}

/// Splits an attestation into the exact signed body prefix and the optional
/// signature section contents.
pub fn split_attestation(text: &str) -> (&str, Option<&str>) {
    match text.find(SIGNATURE_MARKER) {
        Some(idx) => (&text[..idx], Some(&text[idx + SIGNATURE_MARKER.len()..])),
        None => (text, None),
    }
}

/// Parses an attestation text. Strict about unknown keys and required fields.
pub fn parse(text: &str) -> Result<Attestation, String> {
    let (body, sig_text) = split_attestation(text);
    let mut att = Attestation {
        module: String::new(),
        source_sha256: String::new(),
        compiler: String::new(),
        functions: 0,
        extern_functions: 0,
        pre_contracts: 0,
        post_contracts: 0,
        properties: 0,
        invariants: 0,
        secret_boundaries: 0,
        declassify_sites: 0,
        capabilities: Vec::new(),
        ffi_scopes: Vec::new(),
        signature: None,
    };
    let mut seen = BTreeSet::new();
    for (lineno, line) in body.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        if line.trim_start().starts_with('[') {
            return Err(format!(
                "unexpected section header on line {} of attestation body",
                lineno + 1
            ));
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("malformed line {} in attestation body", lineno + 1))?;
        let key = k.trim();
        let val = v.trim();
        if !seen.insert(key.to_string()) {
            return Err(format!("duplicate field '{}' in attestation", key));
        }
        match key {
            "schema" => {
                let schema = parse_quoted(val)?;
                if schema != SCHEMA {
                    return Err(format!(
                        "unsupported attestation schema '{}': expected '{}'",
                        schema, SCHEMA
                    ));
                }
            }
            "module" => att.module = parse_quoted(val)?,
            "source_sha256" => att.source_sha256 = parse_quoted(val)?,
            "compiler" => att.compiler = parse_quoted(val)?,
            "functions" => att.functions = parse_usize(val, key)?,
            "extern_functions" => att.extern_functions = parse_usize(val, key)?,
            "pre_contracts" => att.pre_contracts = parse_usize(val, key)?,
            "post_contracts" => att.post_contracts = parse_usize(val, key)?,
            "properties" => att.properties = parse_usize(val, key)?,
            "invariants" => att.invariants = parse_usize(val, key)?,
            "secret_boundaries" => att.secret_boundaries = parse_usize(val, key)?,
            "declassify_sites" => att.declassify_sites = parse_usize(val, key)?,
            "capabilities" => att.capabilities = parse_array(val)?,
            "ffi_scopes" => att.ffi_scopes = parse_array(val)?,
            other => return Err(format!("unknown attestation field '{}'", other)),
        }
    }
    for required in ["schema", "module", "source_sha256", "compiler"] {
        if !seen.contains(required) {
            return Err(format!(
                "attestation is missing required field '{}'",
                required
            ));
        }
    }
    if att.source_sha256.len() != 64 || !att.source_sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("attestation source_sha256 is not a 64-character hex digest".to_string());
    }
    if let Some(sig_text) = sig_text {
        let mut algorithm = None;
        let mut public_key = None;
        let mut sig = None;
        for (lineno, line) in sig_text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let (k, v) = line
                .split_once('=')
                .ok_or_else(|| format!("malformed line {} in [signature] section", lineno + 1))?;
            let val = parse_quoted(v)?;
            match k.trim() {
                "algorithm" => algorithm = Some(val),
                "public_key" => public_key = Some(val),
                "sig" => sig = Some(val),
                other => {
                    return Err(format!(
                        "unknown signature field '{}' in attestation",
                        other
                    ))
                }
            }
        }
        att.signature = Some(AttestSignature {
            algorithm: algorithm.ok_or("attestation [signature] is missing algorithm")?,
            public_key: public_key.ok_or("attestation [signature] is missing public_key")?,
            sig: sig.ok_or("attestation [signature] is missing sig")?,
        });
    }
    Ok(att)
}

fn parse_usize(val: &str, key: &str) -> Result<usize, String> {
    val.parse::<usize>().map_err(|_| {
        format!(
            "field '{}' must be a non-negative integer, got '{}'",
            key, val
        )
    })
}

/// Verifies an attestation text: signature (when signed), optional source
/// digest, and schema/parse validity.
pub fn verify_text(
    text: &str,
    source: Option<&[u8]>,
    allow_unsigned: bool,
) -> Result<VerifyReport, String> {
    let att = parse(text)?;
    let (body, _) = split_attestation(text);
    let mut signed = false;
    let mut algorithm = None;
    let mut key_fp = None;
    match &att.signature {
        Some(sig) => {
            if sig.algorithm != publish::SIGNATURE_ALGORITHM {
                return Err(format!(
                    "unsupported attestation signature algorithm '{}': expected '{}'",
                    sig.algorithm,
                    publish::SIGNATURE_ALGORITHM
                ));
            }
            let pk = hex_decode(&sig.public_key)
                .map_err(|e| format!("invalid signature public_key: {}", e))?;
            let sig_bytes =
                hex_decode(&sig.sig).map_err(|e| format!("invalid signature bytes: {}", e))?;
            if pk.len() != mldsa_host::MLDSA65_PUBLIC_KEY_BYTES {
                return Err(format!(
                    "invalid ML-DSA-65 public key length: {} bytes",
                    pk.len()
                ));
            }
            let ok = mldsa_host::verify(&pk, body.as_bytes(), &sig_bytes)?;
            if !ok {
                return Err("attestation signature verification failed".to_string());
            }
            signed = true;
            algorithm = Some(sig.algorithm.clone());
            key_fp = Some(key_fingerprint(&pk));
        }
        None => {
            if !allow_unsigned {
                return Err(
                    "attestation is unsigned; pass --allow-unsigned to accept it".to_string(),
                );
            }
        }
    }
    let source_checked = match source {
        Some(bytes) => {
            let actual = sha256_hex(bytes);
            if actual != att.source_sha256 {
                return Err(format!(
                    "source sha256 mismatch: attestation records {}, file has {}",
                    att.source_sha256, actual
                ));
            }
            true
        }
        None => false,
    };
    Ok(VerifyReport {
        module: att.module,
        source_sha256: att.source_sha256,
        signed,
        algorithm,
        key_fingerprint: key_fp,
        source_checked,
    })
}

impl VerifyReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"ok\":true,\"module\":\"{}\",\"source_sha256\":\"{}\",\"signed\":{},\"algorithm\":{},\"key_fingerprint\":{},\"source_checked\":{}}}",
            json_escape(&self.module),
            self.source_sha256,
            self.signed,
            self.algorithm
                .as_ref()
                .map(|a| format!("\"{}\"", json_escape(a)))
                .unwrap_or_else(|| "null".to_string()),
            self.key_fingerprint
                .as_ref()
                .map(|f| format!("\"{}\"", json_escape(f)))
                .unwrap_or_else(|| "null".to_string()),
            self.source_checked
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_string_roundtrip_escapes() {
        let escaped = toml_escape("FFI(\"sqlite3\")\\x");
        assert_eq!(
            parse_quoted(&format!("\"{}\"", escaped)).unwrap(),
            "FFI(\"sqlite3\")\\x"
        );
    }

    #[test]
    fn array_parser_handles_quoted_commas_and_escapes() {
        let arr = parse_array("[\"a, b\", \"c\\\"d\", \"\"]").unwrap();
        assert_eq!(
            arr,
            vec!["a, b".to_string(), "c\"d".to_string(), "".to_string()]
        );
        assert!(parse_array("[]").unwrap().is_empty());
        assert!(parse_array("[\"unterminated]").is_err());
    }
}
