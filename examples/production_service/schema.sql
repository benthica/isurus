-- Production Service Template schema for PostgreSQL 14+
-- Load with: psql -v ON_ERROR_STOP=1 -f examples/production_service/schema.sql

CREATE TABLE IF NOT EXISTS prod_tasks (
    id       BIGSERIAL PRIMARY KEY,
    priority BIGINT NOT NULL CHECK (priority >= 1 AND priority <= 5),
    title    TEXT   NOT NULL CHECK (length(title) >= 1 AND length(title) <= 200),
    status   TEXT   NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'done')),
    notes    TEXT
);

CREATE INDEX IF NOT EXISTS idx_prod_tasks_priority_id
    ON prod_tasks (priority ASC, id ASC);

-- Aggressive autovacuum tuning for 24h-72h high-churn soak workloads
ALTER TABLE prod_tasks SET (
    autovacuum_vacuum_scale_factor = 0.01,
    autovacuum_vacuum_threshold = 500,
    autovacuum_analyze_scale_factor = 0.01
);
