mod sbom_manifest

// Zero-capability CycloneDX / SPDX-lite deterministic JSON SBOM metadata
// validator and builder for Isurus packages.

pub enum SbomFormat {
    CycloneDx,
    SpdxLite,
}

pub struct SbomValidationResult {
    valid: bool,
    error: str,
}

pub struct NormalizedDigest {
    valid: bool,
    digest: str,
    error: str,
}

pub struct SbomComponent {
    name: str,
    version: str,
    sha256: str,
    license: str,
    caps: str,
    source_url: str,
}

// Note: enum fields are stored as i64 in structs because the Isurus C backend
// currently emits struct typedefs before enum typedefs.
pub struct SbomManifest {
    format: i64,
    spec_version: str,
    serial_number: str,
    timestamp: str,
    component: SbomComponent,
    dependencies_json: str,
    dependency_count: i64,
}

pub struct BuildResult {
    ok: bool,
    json: str,
    error: str,
}

// --- Internal validation helpers ---

fn ok_result() -> SbomValidationResult
    uses []
{
    return SbomValidationResult { valid: true, error: "" }
}

fn err_result(msg: str) -> SbomValidationResult
    uses []
{
    return SbomValidationResult { valid: false, error: msg }
}

// Returns true if the input contains CR ('\r') or LF ('\n').
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

// Returns true for ASCII decimal digits '0'..'9'.
pub fn is_ascii_digit(ch: str) -> bool
    uses []
{
    return str_eq(ch, "0") || str_eq(ch, "1") || str_eq(ch, "2")
        || str_eq(ch, "3") || str_eq(ch, "4") || str_eq(ch, "5")
        || str_eq(ch, "6") || str_eq(ch, "7") || str_eq(ch, "8")
        || str_eq(ch, "9")
}

// Returns true for lowercase ASCII letters 'a'..'z'.
pub fn is_ascii_lower(ch: str) -> bool
    uses []
{
    return str_eq(ch, "a") || str_eq(ch, "b") || str_eq(ch, "c")
        || str_eq(ch, "d") || str_eq(ch, "e") || str_eq(ch, "f")
        || str_eq(ch, "g") || str_eq(ch, "h") || str_eq(ch, "i")
        || str_eq(ch, "j") || str_eq(ch, "k") || str_eq(ch, "l")
        || str_eq(ch, "m") || str_eq(ch, "n") || str_eq(ch, "o")
        || str_eq(ch, "p") || str_eq(ch, "q") || str_eq(ch, "r")
        || str_eq(ch, "s") || str_eq(ch, "t") || str_eq(ch, "u")
        || str_eq(ch, "v") || str_eq(ch, "w") || str_eq(ch, "x")
        || str_eq(ch, "y") || str_eq(ch, "z")
}

// Returns true for uppercase ASCII letters 'A'..'Z'.
pub fn is_ascii_upper(ch: str) -> bool
    uses []
{
    return str_eq(ch, "A") || str_eq(ch, "B") || str_eq(ch, "C")
        || str_eq(ch, "D") || str_eq(ch, "E") || str_eq(ch, "F")
        || str_eq(ch, "G") || str_eq(ch, "H") || str_eq(ch, "I")
        || str_eq(ch, "J") || str_eq(ch, "K") || str_eq(ch, "L")
        || str_eq(ch, "M") || str_eq(ch, "N") || str_eq(ch, "O")
        || str_eq(ch, "P") || str_eq(ch, "Q") || str_eq(ch, "R")
        || str_eq(ch, "S") || str_eq(ch, "T") || str_eq(ch, "U")
        || str_eq(ch, "V") || str_eq(ch, "W") || str_eq(ch, "X")
        || str_eq(ch, "Y") || str_eq(ch, "Z")
}

// Returns true for ASCII alphanumeric characters.
pub fn is_ascii_alnum(ch: str) -> bool
    uses []
{
    return is_ascii_lower(ch) || is_ascii_upper(ch) || is_ascii_digit(ch)
}

fn hex_char_lower(ch: str) -> str
    uses []
{
    if is_ascii_digit(ch) {
        return ch
    }
    if str_eq(ch, "a") || str_eq(ch, "A") { return "a" }
    if str_eq(ch, "b") || str_eq(ch, "B") { return "b" }
    if str_eq(ch, "c") || str_eq(ch, "C") { return "c" }
    if str_eq(ch, "d") || str_eq(ch, "D") { return "d" }
    if str_eq(ch, "e") || str_eq(ch, "E") { return "e" }
    if str_eq(ch, "f") || str_eq(ch, "F") { return "f" }
    return ""
}

fn ascii_char_lower(ch: str) -> str
    uses []
{
    if str_eq(ch, "A") { return "a" }
    if str_eq(ch, "B") { return "b" }
    if str_eq(ch, "C") { return "c" }
    if str_eq(ch, "D") { return "d" }
    if str_eq(ch, "E") { return "e" }
    if str_eq(ch, "F") { return "f" }
    if str_eq(ch, "G") { return "g" }
    if str_eq(ch, "H") { return "h" }
    if str_eq(ch, "I") { return "i" }
    if str_eq(ch, "J") { return "j" }
    if str_eq(ch, "K") { return "k" }
    if str_eq(ch, "L") { return "l" }
    if str_eq(ch, "M") { return "m" }
    if str_eq(ch, "N") { return "n" }
    if str_eq(ch, "O") { return "o" }
    if str_eq(ch, "P") { return "p" }
    if str_eq(ch, "Q") { return "q" }
    if str_eq(ch, "R") { return "r" }
    if str_eq(ch, "S") { return "s" }
    if str_eq(ch, "T") { return "t" }
    if str_eq(ch, "U") { return "u" }
    if str_eq(ch, "V") { return "v" }
    if str_eq(ch, "W") { return "w" }
    if str_eq(ch, "X") { return "x" }
    if str_eq(ch, "Y") { return "y" }
    if str_eq(ch, "Z") { return "z" }
    return ch
}

// Converts ASCII uppercase letters to lowercase.
pub fn to_lower_ascii(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut out = ""
    let mut i = 0
    while i < n {
        out = str_concat(out, ascii_char_lower(str_slice(s, i, i + 1)))
        i = i + 1
    }
    return out
}

// Escapes a string safely for JSON output (RFC 8259).
pub fn escape_json(s: str) -> str
    uses []
{
    return json_escape(s)
}

fn json_quote(s: str) -> str
    uses []
{
    return str_concat(str_concat("\"", escape_json(s)), "\"")
}

// --- Format helpers ---

pub fn sbom_format_code(fmt: SbomFormat) -> i64
    uses []
{
    return match fmt {
        SbomFormat.CycloneDx => 0,
        SbomFormat.SpdxLite => 1,
    }
}

pub fn sbom_format_name(fmt: SbomFormat) -> str
    uses []
{
    return match fmt {
        SbomFormat.CycloneDx => "CycloneDX",
        SbomFormat.SpdxLite => "SPDX",
    }
}

pub fn sbom_format_code_name(code: i64) -> str
    uses []
{
    if code == 0 {
        return "CycloneDX"
    }
    return "SPDX"
}

pub fn sbom_default_spec_version(fmt: SbomFormat) -> str
    uses []
{
    return match fmt {
        SbomFormat.CycloneDx => "1.5",
        SbomFormat.SpdxLite => "2.3",
    }
}

// --- Package name validation ---

// Validates an Isurus package name:
// - non-empty, length <= 64, no CR/LF
// - starts with lowercase ASCII letter [a-z]
// - contains only [a-z0-9_-]
// - does not end with '-' or '_'
pub fn validate_package_name(name: str) -> SbomValidationResult
    uses []
{
    if has_crlf(name) {
        return err_result("package name contains CR/LF")
    }
    let n = str_len(name)
    if n == 0 {
        return err_result("package name is empty")
    }
    if n > 64 {
        return err_result("package name exceeds 64 characters")
    }
    let first = str_slice(name, 0, 1)
    if !is_ascii_lower(first) {
        return err_result("package name must start with a lowercase letter")
    }
    let last = str_slice(name, n - 1, n)
    if str_eq(last, "-") || str_eq(last, "_") {
        return err_result("package name must not end with '-' or '_'")
    }
    let mut i = 0
    while i < n {
        let ch = str_slice(name, i, i + 1)
        if !(is_ascii_lower(ch) || is_ascii_digit(ch) || str_eq(ch, "_") || str_eq(ch, "-")) {
            return err_result("package name contains invalid character")
        }
        i = i + 1
    }
    return ok_result()
}

pub fn is_valid_package_name(name: str) -> bool
    uses []
{
    return validate_package_name(name).valid
}

// --- Semver validation ---

fn is_valid_numeric_part(part: str) -> bool
    uses []
{
    let n = str_len(part)
    if n == 0 {
        return false
    }
    if n > 1 && str_eq(str_slice(part, 0, 1), "0") {
        return false
    }
    let mut i = 0
    while i < n {
        if !is_ascii_digit(str_slice(part, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

fn is_all_digits(part: str) -> bool
    uses []
{
    let n = str_len(part)
    if n == 0 {
        return false
    }
    let mut i = 0
    while i < n {
        if !is_ascii_digit(str_slice(part, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

fn is_valid_ident_chars(part: str) -> bool
    uses []
{
    let n = str_len(part)
    if n == 0 {
        return false
    }
    let mut i = 0
    while i < n {
        let ch = str_slice(part, i, i + 1)
        if !(is_ascii_alnum(ch) || str_eq(ch, "-")) {
            return false
        }
        i = i + 1
    }
    return true
}

fn find_char_index(s: str, target: str) -> i64
    uses []
{
    let n = str_len(s)
    let mut i = 0
    while i < n {
        if str_eq(str_slice(s, i, i + 1), target) {
            return i
        }
        i = i + 1
    }
    return -1
}

fn validate_dot_identifiers(s: str, forbid_numeric_leading_zero: bool) -> bool
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return false
    }
    let mut start = 0
    let mut i = 0
    while i <= n {
        let at_end = i == n
        let is_dot = !at_end && str_eq(str_slice(s, i, i + 1), ".")
        if at_end || is_dot {
            let part = str_slice(s, start, i)
            if !is_valid_ident_chars(part) {
                return false
            }
            if forbid_numeric_leading_zero && is_all_digits(part) {
                if str_len(part) > 1 && str_eq(str_slice(part, 0, 1), "0") {
                    return false
                }
            }
            start = i + 1
        }
        i = i + 1
    }
    return true
}

// Validates a SemVer 2.0.0 string: MAJOR.MINOR.PATCH[-prerelease][+build].
pub fn validate_semver(version: str) -> SbomValidationResult
    uses []
{
    if has_crlf(version) {
        return err_result("version contains CR/LF")
    }
    let n = str_len(version)
    if n == 0 {
        return err_result("version is empty")
    }
    if n > 128 {
        return err_result("version exceeds 128 characters")
    }

    let mut before_build = version
    let mut build_part = ""
    let plus_idx = find_char_index(version, "+")
    if plus_idx >= 0 {
        before_build = str_slice(version, 0, plus_idx)
        build_part = str_slice(version, plus_idx + 1, n)
        if !validate_dot_identifiers(build_part, false) {
            return err_result("invalid semver build metadata")
        }
    }

    let mut core = before_build
    let mut pre_part = ""
    let dash_idx = find_char_index(before_build, "-")
    if dash_idx >= 0 {
        let b_len = str_len(before_build)
        core = str_slice(before_build, 0, dash_idx)
        pre_part = str_slice(before_build, dash_idx + 1, b_len)
        if !validate_dot_identifiers(pre_part, true) {
            return err_result("invalid semver prerelease identifier")
        }
    }

    let c_len = str_len(core)
    let mut part_count = 0
    let mut start = 0
    let mut i = 0
    while i <= c_len {
        let at_end = i == c_len
        let is_dot = !at_end && str_eq(str_slice(core, i, i + 1), ".")
        if at_end || is_dot {
            let part = str_slice(core, start, i)
            if !is_valid_numeric_part(part) {
                return err_result("invalid semver numeric component")
            }
            part_count = part_count + 1
            start = i + 1
        }
        i = i + 1
    }
    if part_count != 3 {
        return err_result("semver core must be MAJOR.MINOR.PATCH")
    }
    return ok_result()
}

pub fn is_valid_semver(version: str) -> bool
    uses []
{
    return validate_semver(version).valid
}

// --- SHA-256 hex digest validation & lowercase normalization ---

// Validates that digest is exactly 64 hex characters (no CR/LF, no prefix)
// and returns it normalized to lowercase.
pub fn normalize_sha256(digest: str) -> NormalizedDigest
    uses []
{
    if has_crlf(digest) {
        return NormalizedDigest { valid: false, digest: "", error: "sha256 digest contains CR/LF" }
    }
    let n = str_len(digest)
    if n != 64 {
        return NormalizedDigest { valid: false, digest: "", error: "sha256 digest must be exactly 64 hex characters" }
    }
    let mut out = ""
    let mut i = 0
    while i < n {
        let ch = str_slice(digest, i, i + 1)
        let lc = hex_char_lower(ch)
        if str_len(lc) == 0 {
            return NormalizedDigest { valid: false, digest: "", error: "sha256 digest contains non-hex character" }
        }
        out = str_concat(out, lc)
        i = i + 1
    }
    return NormalizedDigest { valid: true, digest: out, error: "" }
}

pub fn is_valid_sha256(digest: str) -> bool
    uses []
{
    return normalize_sha256(digest).valid
}

// --- SPDX license ID allowlist check ---

// Returns true if license_id is in the curated SPDX license allowlist.
pub fn is_allowed_spdx_license(license_id: str) -> bool
    uses []
{
    if has_crlf(license_id) {
        return false
    }
    return str_eq(license_id, "MIT")
        || str_eq(license_id, "Apache-2.0")
        || str_eq(license_id, "BSD-2-Clause")
        || str_eq(license_id, "BSD-3-Clause")
        || str_eq(license_id, "ISC")
        || str_eq(license_id, "MPL-2.0")
        || str_eq(license_id, "LGPL-2.1-only")
        || str_eq(license_id, "LGPL-2.1-or-later")
        || str_eq(license_id, "LGPL-3.0-only")
        || str_eq(license_id, "LGPL-3.0-or-later")
        || str_eq(license_id, "GPL-2.0-only")
        || str_eq(license_id, "GPL-2.0-or-later")
        || str_eq(license_id, "GPL-3.0-only")
        || str_eq(license_id, "GPL-3.0-or-later")
        || str_eq(license_id, "AGPL-3.0-only")
        || str_eq(license_id, "AGPL-3.0-or-later")
        || str_eq(license_id, "CC0-1.0")
        || str_eq(license_id, "Unlicense")
        || str_eq(license_id, "0BSD")
        || str_eq(license_id, "Zlib")
        || str_eq(license_id, "BSL-1.0")
        || str_eq(license_id, "Apache-2.0 OR MIT")
        || str_eq(license_id, "MIT OR Apache-2.0")
}

pub fn validate_spdx_license(license_id: str) -> SbomValidationResult
    uses []
{
    if has_crlf(license_id) {
        return err_result("license ID contains CR/LF")
    }
    if str_len(license_id) == 0 {
        return err_result("license ID is empty")
    }
    if !is_allowed_spdx_license(license_id) {
        return err_result("license ID is not in SPDX allowlist")
    }
    return ok_result()
}

// --- Capability summary formatting ---

// Returns true when caps represents a zero-capability pure package.
pub fn is_zero_cap(caps: str) -> bool
    uses []
{
    let t = str_trim(caps)
    if str_len(t) == 0 {
        return true
    }
    let lc = to_lower_ascii(t)
    if str_eq(lc, "none") || str_eq(lc, "[]") {
        return true
    }
    return false
}

// Formats a capability list string as "0-cap pure" when empty/none,
// or "caps: <cap1>, <cap2>, ..." for comma-separated capabilities.
pub fn format_cap_summary(caps: str) -> str
    uses []
{
    if is_zero_cap(caps) {
        return "0-cap pure"
    }
    let n = str_len(caps)
    let mut joined = ""
    let mut start = 0
    let mut i = 0
    while i <= n {
        let at_end = i == n
        let is_comma = !at_end && str_eq(str_slice(caps, i, i + 1), ",")
        if at_end || is_comma {
            let tok = str_trim(str_slice(caps, start, i))
            if str_len(tok) > 0 {
                if str_len(joined) == 0 {
                    joined = tok
                } else {
                    joined = str_concat(str_concat(joined, ", "), tok)
                }
            }
            start = i + 1
        }
        i = i + 1
    }
    if str_len(joined) == 0 {
        return "0-cap pure"
    }
    return str_concat("caps: ", joined)
}

// --- Component & manifest constructors and validators ---

pub fn component_new(
    name: str,
    version: str,
    sha256: str,
    license: str,
    caps: str,
    source_url: str,
) -> SbomComponent
    uses []
{
    return SbomComponent {
        name: name,
        version: version,
        sha256: sha256,
        license: license,
        caps: caps,
        source_url: source_url,
    }
}

pub fn validate_component(comp: SbomComponent) -> SbomValidationResult
    uses []
{
    if has_crlf(comp.name) || has_crlf(comp.version) || has_crlf(comp.sha256)
        || has_crlf(comp.license) || has_crlf(comp.caps) || has_crlf(comp.source_url)
    {
        return err_result("component field contains CR/LF")
    }
    let name_res = validate_package_name(comp.name)
    if !name_res.valid {
        return name_res
    }
    let ver_res = validate_semver(comp.version)
    if !ver_res.valid {
        return ver_res
    }
    let sha_res = normalize_sha256(comp.sha256)
    if !sha_res.valid {
        return err_result(sha_res.error)
    }
    let lic_res = validate_spdx_license(comp.license)
    if !lic_res.valid {
        return lic_res
    }
    return ok_result()
}

pub fn sbom_manifest_new(
    fmt: SbomFormat,
    serial_number: str,
    timestamp: str,
    component: SbomComponent,
) -> SbomManifest
    uses []
{
    return SbomManifest {
        format: sbom_format_code(fmt),
        spec_version: sbom_default_spec_version(fmt),
        serial_number: serial_number,
        timestamp: timestamp,
        component: component,
        dependencies_json: "",
        dependency_count: 0,
    }
}

pub fn sbom_add_dependency(manifest: SbomManifest, dep: SbomComponent) -> SbomManifest
    uses []
{
    let entry = format_component_json(dep)
    let mut next_deps = entry
    if str_len(manifest.dependencies_json) > 0 {
        next_deps = str_concat(str_concat(manifest.dependencies_json, ","), entry)
    }
    return SbomManifest {
        format: manifest.format,
        spec_version: manifest.spec_version,
        serial_number: manifest.serial_number,
        timestamp: manifest.timestamp,
        component: manifest.component,
        dependencies_json: next_deps,
        dependency_count: manifest.dependency_count + 1,
    }
}

pub fn validate_manifest(manifest: SbomManifest) -> SbomValidationResult
    uses []
{
    if has_crlf(manifest.spec_version) || has_crlf(manifest.serial_number) || has_crlf(manifest.timestamp) {
        return err_result("manifest header field contains CR/LF")
    }
    if str_len(manifest.serial_number) == 0 {
        return err_result("manifest serial_number is empty")
    }
    if str_len(manifest.timestamp) == 0 {
        return err_result("manifest timestamp is empty")
    }
    return validate_component(manifest.component)
}

// --- Deterministic JSON serialization ---

// Formats a single component as deterministic JSON with lowercase SHA-256
// and all string fields escaped via json_escape.
pub fn format_component_json(comp: SbomComponent) -> str
    uses []
{
    let norm = normalize_sha256(comp.sha256)
    let mut digest_out = comp.sha256
    if norm.valid {
        digest_out = norm.digest
    }
    let purl = str_concat(str_concat("pkg:isurus/", comp.name), str_concat("@", comp.version))
    let cap_summary = format_cap_summary(comp.caps)

    let mut out = "{\"name\":"
    out = str_concat(out, json_quote(comp.name))
    out = str_concat(out, ",\"version\":")
    out = str_concat(out, json_quote(comp.version))
    out = str_concat(out, ",\"purl\":")
    out = str_concat(out, json_quote(purl))
    out = str_concat(out, ",\"hashes\":[{\"alg\":\"SHA-256\",\"content\":")
    out = str_concat(out, json_quote(digest_out))
    out = str_concat(out, "}],\"license\":")
    out = str_concat(out, json_quote(comp.license))
    out = str_concat(out, ",\"capabilities\":")
    out = str_concat(out, json_quote(comp.caps))
    out = str_concat(out, ",\"cap_summary\":")
    out = str_concat(out, json_quote(cap_summary))
    out = str_concat(out, ",\"source_url\":")
    out = str_concat(out, json_quote(comp.source_url))
    out = str_concat(out, "}")
    return out
}

// Serializes a manifest as deterministic CycloneDX JSON.
pub fn sbom_to_cyclonedx_json(manifest: SbomManifest) -> str
    uses []
{
    let mut out = "{\"bomFormat\":\"CycloneDX\",\"specVersion\":"
    out = str_concat(out, json_quote(manifest.spec_version))
    out = str_concat(out, ",\"serialNumber\":")
    out = str_concat(out, json_quote(manifest.serial_number))
    out = str_concat(out, ",\"version\":1,\"metadata\":{\"timestamp\":")
    out = str_concat(out, json_quote(manifest.timestamp))
    out = str_concat(out, ",\"component\":")
    out = str_concat(out, format_component_json(manifest.component))
    out = str_concat(out, "},\"components\":[")
    out = str_concat(out, manifest.dependencies_json)
    out = str_concat(out, "]}")
    return out
}

// Serializes a manifest as deterministic SPDX-lite JSON.
pub fn sbom_to_spdx_lite_json(manifest: SbomManifest) -> str
    uses []
{
    let root_json = format_component_json(manifest.component)
    let mut packages = root_json
    if str_len(manifest.dependencies_json) > 0 {
        packages = str_concat(str_concat(root_json, ","), manifest.dependencies_json)
    }
    let ns = str_concat("https://isurus.dev/spdx/", manifest.serial_number)
    let mut out = "{\"spdxVersion\":"
    out = str_concat(out, json_quote(str_concat("SPDX-", manifest.spec_version)))
    out = str_concat(out, ",\"dataLicense\":\"CC0-1.0\",\"SPDXID\":\"SPDXRef-DOCUMENT\",\"name\":")
    out = str_concat(out, json_quote(manifest.component.name))
    out = str_concat(out, ",\"documentNamespace\":")
    out = str_concat(out, json_quote(ns))
    out = str_concat(out, ",\"creationInfo\":{\"created\":")
    out = str_concat(out, json_quote(manifest.timestamp))
    out = str_concat(out, ",\"creators\":[\"Tool: isurus-sbom_manifest-0.1.0\"]},\"packages\":[")
    out = str_concat(out, packages)
    out = str_concat(out, "]}")
    return out
}

// Serializes a manifest according to its configured format (CycloneDx or SpdxLite).
pub fn sbom_to_json(manifest: SbomManifest) -> str
    uses []
{
    if manifest.format == 0 {
        return sbom_to_cyclonedx_json(manifest)
    }
    return sbom_to_spdx_lite_json(manifest)
}

// Validates the manifest and builds deterministic JSON on success.
pub fn build_sbom_json(manifest: SbomManifest) -> BuildResult
    uses []
{
    let v = validate_manifest(manifest)
    if !v.valid {
        return BuildResult { ok: false, json: "", error: v.error }
    }
    return BuildResult { ok: true, json: sbom_to_json(manifest), error: "" }
}
