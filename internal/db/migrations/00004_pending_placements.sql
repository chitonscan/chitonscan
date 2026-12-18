-- The lost-scan check lists completed scans whose placement is still pending every 60 s
-- (docs/lld/records.md, PendingPlacements). Built concurrently, so scans are written to while it is made.

-- +goose NO TRANSACTION
-- +goose Up
CREATE INDEX CONCURRENTLY IF NOT EXISTS scans_placement_pending ON scans (completed_at) WHERE placement = 'pending';
