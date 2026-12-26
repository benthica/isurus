mod db_migrate

// Zero-capability (`allow = []`) pure-Isurus migration planning utilities:
// - Versioned migration filename parsing (`V001__create_users.sql`)
// - Case-insensitive 64-character hex SHA-256 checksum drift validation
// - Monotonic version ordering checks
// - Deterministic migration plan step formatting (`UP` / `DOWN` / `DRY-RUN`)

pub struct ParsedMigration {
    ok: bool,
    version: i64,
    description: str,
    err: str,
}

pub struct ChecksumStatus {
    ok: bool,
    version: i64,
    drift: bool,
    err: str,
}

fn is_ascii_digit(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1 && str_contains("0123456789", ch)
}

fn digit_value(ch: str) -> i64
    uses []
{
    let digits = "0123456789"
    let mut k: i64 = 0
    while k < 10 {
        if str_eq(ch, str_slice(digits, k, k + 1)) {
            return k
        }
        k = k + 1
    }
    return -1
}

fn is_desc_char(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1
        && (str_contains("abcdefghijklmnopqrstuvwxyz", ch)
            || str_contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ", ch)
            || str_contains("0123456789", ch)
            || str_eq(ch, "_")
            || str_eq(ch, "-"))
}

fn is_hex_char(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1 && str_contains("0123456789abcdefABCDEF", ch)
}

fn ascii_lower_char(ch: str) -> str
    uses []
{
    let hi = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    let lo = "abcdefghijklmnopqrstuvwxyz"
    let mut k: i64 = 0
    while k < 26 {
        if str_eq(ch, str_slice(hi, k, k + 1)) {
            return str_slice(lo, k, k + 1)
        }
        k = k + 1
    }
    return ch
}

fn is_hex64(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n != 64 {
        return false
    }
    let mut i: i64 = 0
    while i < n {
        if !is_hex_char(str_slice(s, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

fn parse_err(code: str) -> ParsedMigration
    uses []
{
    return ParsedMigration {
        ok: false,
        version: 0,
        description: "",
        err: code,
    }
}

// Strips any leading directory path separated by `/` or `\`.
fn basename(path: str) -> str
    uses []
{
    let n = str_len(path)
    let mut start: i64 = 0
    let mut i: i64 = 0
    while i < n {
        let ch = str_slice(path, i, i + 1)
        if str_eq(ch, "/") || str_eq(ch, "\\") {
            start = i + 1
        }
        i = i + 1
    }
    return str_slice(path, start, n)
}

// Parses `V<digits>__<description>.sql` (with optional directory prefix).
// Rejects lowercase `v`, missing/zero version, missing `__`, empty or unsafe
// description characters, and non-`.sql` extensions.
pub fn parse_migration_filename(filename: str) -> ParsedMigration
    uses []
{
    let base = basename(filename)
    let n = str_len(base)
    if n < 9 {
        return parse_err("malformed_name")
    }
    if !str_eq(str_slice(base, 0, 1), "V") {
        return parse_err("malformed_name")
    }

    let mut i: i64 = 1
    let mut version: i64 = 0
    if !is_ascii_digit(str_slice(base, i, i + 1)) {
        return parse_err("malformed_name")
    }
    while i < n && is_ascii_digit(str_slice(base, i, i + 1)) {
        let d = digit_value(str_slice(base, i, i + 1))
        if d < 0 || version > 999999999999999 {
            return parse_err("malformed_name")
        }
        version = version * 10 + d
        i = i + 1
    }
    if version <= 0 {
        return parse_err("malformed_name")
    }

    if i + 2 >= n || !str_eq(str_slice(base, i, i + 2), "__") {
        return parse_err("malformed_name")
    }
    let desc_start = i + 2

    if !str_eq(str_slice(base, n - 4, n), ".sql") {
        return parse_err("malformed_name")
    }
    let desc_end = n - 4
    if desc_end <= desc_start {
        return parse_err("malformed_name")
    }

    let mut j = desc_start
    while j < desc_end {
        if !is_desc_char(str_slice(base, j, j + 1)) {
            return parse_err("malformed_name")
        }
        j = j + 1
    }

    return ParsedMigration {
        ok: true,
        version: version,
        description: str_slice(base, desc_start, desc_end),
        err: "",
    }
}

pub fn is_valid_migration_filename(filename: str) -> bool
    uses []
{
    let r = parse_migration_filename(filename)
    return r.ok
}

// Validates strictly ascending version order between consecutive migrations.
pub fn is_strictly_monotonic(prev_version: i64, next_version: i64) -> bool
    uses []
{
    return next_version > prev_version
}

// Validates that an already-applied migration's recorded SHA-256 hex digest
// matches the expected digest (case-insensitive comparison).
pub fn validate_checksum(version: i64, expected_hex: str, recorded_hex: str) -> ChecksumStatus
    uses []
{
    if version <= 0 {
        return ChecksumStatus {
            ok: false,
            version: version,
            drift: false,
            err: "invalid_version",
        }
    }
    if !is_hex64(expected_hex) || !is_hex64(recorded_hex) {
        return ChecksumStatus {
            ok: false,
            version: version,
            drift: false,
            err: "invalid_checksum",
        }
    }

    let mut i: i64 = 0
    while i < 64 {
        let ca = ascii_lower_char(str_slice(expected_hex, i, i + 1))
        let cb = ascii_lower_char(str_slice(recorded_hex, i, i + 1))
        if !str_eq(ca, cb) {
            return ChecksumStatus {
                ok: false,
                version: version,
                drift: true,
                err: "checksum_mismatch",
            }
        }
        i = i + 1
    }

    return ChecksumStatus {
        ok: true,
        version: version,
        drift: false,
        err: "",
    }
}

// Formats a single migration plan step for operator review or dry-run output.
pub fn format_plan_step(version: i64, description: str, direction: str, dry_run: bool) -> str
    uses []
{
    let mut mode = ""
    if dry_run {
        mode = " [DRY-RUN]"
    }
    let v_str = i64_to_str(version)
    let p1 = str_concat(direction, " V")
    let p2 = str_concat(p1, v_str)
    let p3 = str_concat(p2, "__")
    let p4 = str_concat(p3, description)
    return str_concat(p4, mode)
}
