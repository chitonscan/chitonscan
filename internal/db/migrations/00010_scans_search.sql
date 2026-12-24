-- The scan list's search: trigrams over the file name and the repository, component and version of the metadata, as
-- one value with a control character between them. A search term holds no control character, so it never matches
-- across two of them. internal/records searches exactly this expression. Built concurrently, so scans are written to
-- while it is made.

-- +goose NO TRANSACTION
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'pg_trgm') THEN
    RAISE EXCEPTION 'ChitonScan needs the pg_trgm extension, which this PostgreSQL server does not have; install its contrib modules and run chitond migrate again';
  END IF;
END
$$;
-- +goose StatementEnd
CREATE EXTENSION IF NOT EXISTS pg_trgm;
-- A build that was interrupted leaves an invalid index, which IF NOT EXISTS would keep.
DROP INDEX CONCURRENTLY IF EXISTS scans_search;
CREATE INDEX CONCURRENTLY scans_search ON scans USING gin ((
  coalesce(file_name, '') || E'\x01' || coalesce(metadata->>'repository', '') || E'\x01' ||
  coalesce(metadata->>'component', '') || E'\x01' || coalesce(metadata->>'version', '')
) gin_trgm_ops);
-- The planner's statistics of the expression, which autovacuum would gather only after the table had changed much.
ANALYZE scans;
