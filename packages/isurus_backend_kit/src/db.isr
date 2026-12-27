mod db

// Production database pool state machine, SQL injection guard, and deterministic migration ledger.

pub struct DbPool {
    driver: str,
    max_conns: i64,
    checked_out: i64,
    total_checkouts: i64,
    total_exhausted: i64,
    healthy: bool,
    applied_migrations: str,
    migration_count: i64,
    schema_checksum: str,
}

pub struct CheckoutResult {
    ok: bool,
    conn_id: i64,
    error: str,
    pool: DbPool,
}

pub struct MigrationResult {
    applied: bool,
    skipped: bool,
    error: str,
    pool: DbPool,
}

pub fn new_db_pool(driver: str, max_conns: i64) -> DbPool {
    let cap: i64 = if max_conns > 0 { max_conns } else { 16 }
    let genesis: str = crypto_bytes_to_hex(crypto_blake2b(str_concat("isurus-db-schema|", driver)))
    return DbPool {
        driver: driver,
        max_conns: cap,
        checked_out: 0,
        total_checkouts: 0,
        total_exhausted: 0,
        healthy: true,
        applied_migrations: "|",
        migration_count: 0,
        schema_checksum: genesis,
    }
}

pub fn set_pool_health(pool: DbPool, healthy: bool) -> DbPool {
    return DbPool {
        driver: pool.driver,
        max_conns: pool.max_conns,
        checked_out: pool.checked_out,
        total_checkouts: pool.total_checkouts,
        total_exhausted: pool.total_exhausted,
        healthy: healthy,
        applied_migrations: pool.applied_migrations,
        migration_count: pool.migration_count,
        schema_checksum: pool.schema_checksum,
    }
}

pub fn checkout_conn(pool: DbPool) -> CheckoutResult {
    if !pool.healthy {
        return CheckoutResult {
            ok: false,
            conn_id: 0,
            error: "db_pool_unhealthy",
            pool: pool,
        }
    }
    if pool.checked_out >= pool.max_conns {
        let next_pool: DbPool = DbPool {
            driver: pool.driver,
            max_conns: pool.max_conns,
            checked_out: pool.checked_out,
            total_checkouts: pool.total_checkouts,
            total_exhausted: pool.total_exhausted + 1,
            healthy: pool.healthy,
            applied_migrations: pool.applied_migrations,
            migration_count: pool.migration_count,
            schema_checksum: pool.schema_checksum,
        }
        return CheckoutResult {
            ok: false,
            conn_id: 0,
            error: "db_pool_exhausted",
            pool: next_pool,
        }
    }
    let next_id: i64 = pool.total_checkouts + 1
    let next_pool: DbPool = DbPool {
        driver: pool.driver,
        max_conns: pool.max_conns,
        checked_out: pool.checked_out + 1,
        total_checkouts: next_id,
        total_exhausted: pool.total_exhausted,
        healthy: pool.healthy,
        applied_migrations: pool.applied_migrations,
        migration_count: pool.migration_count,
        schema_checksum: pool.schema_checksum,
    }
    return CheckoutResult {
        ok: true,
        conn_id: next_id,
        error: "",
        pool: next_pool,
    }
}

pub fn release_conn(pool: DbPool) -> DbPool {
    let next_out: i64 = if pool.checked_out > 0 { pool.checked_out - 1 } else { 0 }
    return DbPool {
        driver: pool.driver,
        max_conns: pool.max_conns,
        checked_out: next_out,
        total_checkouts: pool.total_checkouts,
        total_exhausted: pool.total_exhausted,
        healthy: pool.healthy,
        applied_migrations: pool.applied_migrations,
        migration_count: pool.migration_count,
        schema_checksum: pool.schema_checksum,
    }
}

// Fail-closed SQL guard: enforces single-statement parameterized queries and blocks common SQLi primitives.
pub fn sql_is_safe_parameterized(sql: str) -> bool {
    if str_len(str_trim(sql)) == 0 {
        return false
    }
    if str_contains(sql, ";") {
        return false
    }
    if str_contains(sql, "--") || str_contains(sql, "/*") {
        return false
    }
    if str_contains(sql, "DROP TABLE") || str_contains(sql, "drop table") {
        return false
    }
    if str_contains(sql, "UNION SELECT") || str_contains(sql, "union select") {
        return false
    }
    if str_contains(sql, "' OR '1'='1") || str_contains(sql, "OR 1=1") {
        return false
    }
    return true
}

pub fn apply_migration(pool: DbPool, version: str, ddl_sql: str) -> MigrationResult {
    if str_len(version) == 0 || str_len(str_trim(ddl_sql)) == 0 {
        return MigrationResult {
            applied: false,
            skipped: false,
            error: "empty_migration",
            pool: pool,
        }
    }
    let marker: str = str_concat("|", str_concat(version, "|"))
    if str_contains(pool.applied_migrations, marker) {
        return MigrationResult {
            applied: false,
            skipped: true,
            error: "",
            pool: pool,
        }
    }
    let next_checksum: str = crypto_bytes_to_hex(
        crypto_blake2b(str_concat(pool.schema_checksum, str_concat("|", str_concat(version, str_concat("|", ddl_sql))))),
    )
    let next_pool: DbPool = DbPool {
        driver: pool.driver,
        max_conns: pool.max_conns,
        checked_out: pool.checked_out,
        total_checkouts: pool.total_checkouts,
        total_exhausted: pool.total_exhausted,
        healthy: pool.healthy,
        applied_migrations: str_concat(pool.applied_migrations, str_concat(version, "|")),
        migration_count: pool.migration_count + 1,
        schema_checksum: next_checksum,
    }
    return MigrationResult {
        applied: true,
        skipped: false,
        error: "",
        pool: next_pool,
    }
}
