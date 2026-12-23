mod sqlite_migrate

// Versioned SQLite Schema Migration Engine (v0 -> v1 -> v2 -> v3)
// Pure (uses []): emits idempotent transactional SQL with PRAGMA user_version
// and schema_migrations checksum verification to catch schema drift.

pub struct AppliedMigration {
    version: i64,
    checksum: str,
}

pub fn latest_schema_version() -> i64 {
    return 3
}

pub fn bootstrap_sql() -> str {
    return "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL, applied_at INTEGER NOT NULL);"
}

pub fn migration_sql(version: i64) -> str {
    if version == 1 {
        return "CREATE TABLE IF NOT EXISTS audit_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL, level TEXT NOT NULL, component TEXT NOT NULL, event_type TEXT NOT NULL, decision TEXT NOT NULL, latency_ms INTEGER NOT NULL, request_id TEXT NOT NULL, payload_json TEXT NOT NULL);\nCREATE INDEX IF NOT EXISTS idx_audit_events_ts ON audit_events(ts_ms);"
    }
    if version == 2 {
        return "CREATE TABLE IF NOT EXISTS leases (lease_id TEXT PRIMARY KEY, subject TEXT NOT NULL, scope TEXT NOT NULL, issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, digest TEXT NOT NULL);\nCREATE INDEX IF NOT EXISTS idx_leases_expires ON leases(expires_at);"
    }
    if version == 3 {
        return "CREATE TABLE IF NOT EXISTS tarpit_sessions (session_id TEXT PRIMARY KEY, client_id TEXT NOT NULL, started_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, pow_bits INTEGER NOT NULL, hits INTEGER NOT NULL DEFAULT 1, state TEXT NOT NULL);\nCREATE INDEX IF NOT EXISTS idx_tarpit_state ON tarpit_sessions(state);"
    }
    return ""
}

pub fn migration_checksum(version: i64) -> str {
    let body = migration_sql(version)
    return crypto_bytes_to_hex(crypto_blake2b(body))
}

// Verifies that every previously applied migration matches the canonical BLAKE2b checksum.
pub fn verify_applied_checksums(applied: vec[AppliedMigration]) -> res[bool, str] {
    let n = applied.len()
    let mut i = 0
    while i < n {
        match applied.get(i) {
            Some(entry) => {
                if entry.version < 1 || entry.version > latest_schema_version() {
                    return Err(str_concat("unknown applied migration version: ", i64_to_str(entry.version)))
                }
                let expected = migration_checksum(entry.version)
                if !str_eq(entry.checksum, expected) {
                    let detail = str_concat(expected, str_concat(" got=", entry.checksum))
                    let tail = str_concat(": expected=", detail)
                    let msg = str_concat("schema drift detected at version ", str_concat(i64_to_str(entry.version), tail))
                    return Err(msg)
                }
            },
            None => {
                return Err("migration index out of bounds")
            },
        }
        i = i + 1
    }
    return Ok(true)
}

fn format_insert_migration(version: i64, checksum: str, applied_at_s: i64) -> str {
    let part3 = str_concat("', ", str_concat(i64_to_str(applied_at_s), ");"))
    let part2 = str_concat(", '", str_concat(checksum, part3))
    let part1 = str_concat(i64_to_str(version), part2)
    return str_concat("INSERT OR IGNORE INTO schema_migrations(version, checksum, applied_at) VALUES (", part1)
}

// Generates an idempotent transactional SQLite migration script from
// `current_version` up to `target_version` (0..=3).
pub fn plan_migration_sql(
    current_version: i64,
    target_version: i64,
    applied: vec[AppliedMigration],
    applied_at_s: i64,
) -> res[str, str] {
    let max_v = latest_schema_version()
    if current_version < 0 || current_version > max_v {
        return Err(str_concat("invalid current_version: ", i64_to_str(current_version)))
    }
    if target_version < 0 || target_version > max_v {
        return Err(str_concat("invalid target_version: ", i64_to_str(target_version)))
    }
    if target_version < current_version {
        let range = str_concat(i64_to_str(current_version), str_concat(" -> ", i64_to_str(target_version)))
        return Err(str_concat("downgrade not supported: ", range))
    }

    let mut drift_err = ""
    let mut has_drift = false
    match verify_applied_checksums(applied) {
        Err(e) => {
            drift_err = e
            has_drift = true
        },
        Ok(_) => {
            has_drift = false
        },
    }
    if has_drift {
        return Err(drift_err)
    }

    let mut sql = "BEGIN IMMEDIATE;\n"
    sql = str_concat(sql, str_concat(bootstrap_sql(), "\n"))

    let mut v = current_version + 1
    while v <= target_version {
        let body = migration_sql(v)
        let sum = migration_checksum(v)
        sql = str_concat(sql, str_concat("-- migration v", str_concat(i64_to_str(v), "\n")))
        sql = str_concat(sql, str_concat(body, "\n"))
        sql = str_concat(sql, str_concat(format_insert_migration(v, sum, applied_at_s), "\n"))
        v = v + 1
    }

    sql = str_concat(sql, str_concat("PRAGMA user_version = ", str_concat(i64_to_str(target_version), ";\n")))
    sql = str_concat(sql, "COMMIT;\n")
    return Ok(sql)
}

pub fn make_applied(version: i64, checksum: str) -> AppliedMigration {
    return AppliedMigration {
        version: version,
        checksum: checksum,
    }
}
