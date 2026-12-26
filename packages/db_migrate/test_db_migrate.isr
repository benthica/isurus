mod test_db_migrate

import lib

pub fn test_parse_valid_filenames() -> bool
    uses []
{
    let r1 = parse_migration_filename("V001__create_users.sql")
    let r2 = parse_migration_filename("migrations/V2026122601__add-audit_log.sql")
    return r1.ok
        && r1.version == 1
        && str_eq(r1.description, "create_users")
        && str_eq(r1.err, "")
        && r2.ok
        && r2.version == 2026122601
        && str_eq(r2.description, "add-audit_log")
        && is_valid_migration_filename("V42__x.sql")
}

pub fn test_parse_malformed_filenames() -> bool
    uses []
{
    let r_lower = parse_migration_filename("v001__lower.sql")
    let r_zero = parse_migration_filename("V000__zero.sql")
    let r_single = parse_migration_filename("V001_single.sql")
    let r_empty_desc = parse_migration_filename("V001__.sql")
    let r_ext = parse_migration_filename("V001__bad.txt")
    let r_space = parse_migration_filename("V001__has space.sql")
    let r_no_ver = parse_migration_filename("V__missing.sql")

    return !r_lower.ok && str_eq(r_lower.err, "malformed_name")
        && !r_zero.ok && str_eq(r_zero.err, "malformed_name")
        && !r_single.ok && str_eq(r_single.err, "malformed_name")
        && !r_empty_desc.ok && str_eq(r_empty_desc.err, "malformed_name")
        && !r_ext.ok && str_eq(r_ext.err, "malformed_name")
        && !r_space.ok && str_eq(r_space.err, "malformed_name")
        && !r_no_ver.ok && str_eq(r_no_ver.err, "malformed_name")
}

pub fn test_monotonic_ordering() -> bool
    uses []
{
    return is_strictly_monotonic(1, 2)
        && is_strictly_monotonic(2, 10)
        && !is_strictly_monotonic(2, 2)
        && !is_strictly_monotonic(5, 3)
}

pub fn test_checksum_drift_validation() -> bool
    uses []
{
    let h_lo = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    let h_hi = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
    let h_bad = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

    let r_ok = validate_checksum(1, h_lo, h_hi)
    let r_drift = validate_checksum(1, h_lo, h_bad)
    let r_short = validate_checksum(1, "abc", h_lo)
    let r_bad_ver = validate_checksum(0, h_lo, h_lo)

    return r_ok.ok && !r_ok.drift && str_eq(r_ok.err, "")
        && !r_drift.ok && r_drift.drift && str_eq(r_drift.err, "checksum_mismatch")
        && !r_short.ok && !r_short.drift && str_eq(r_short.err, "invalid_checksum")
        && !r_bad_ver.ok && str_eq(r_bad_ver.err, "invalid_version")
}

pub fn test_format_plan_step() -> bool
    uses []
{
    let up_live = format_plan_step(1, "create_users", "UP", false)
    let down_dry = format_plan_step(2, "add_posts", "DOWN", true)
    return str_eq(up_live, "UP V1__create_users")
        && str_eq(down_dry, "DOWN V2__add_posts [DRY-RUN]")
}
