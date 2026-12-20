-- The lookup of a completed scan by the content's SHA-256 (docs/lld/records.md, LatestBySHA256): the newest completed
-- scan of that content. Built concurrently, so scans are written to while it is made.

-- +goose NO TRANSACTION
-- +goose Up
CREATE INDEX CONCURRENTLY IF NOT EXISTS scans_sha256_completed ON scans (sha256, completed_at DESC) WHERE state = 'completed';
