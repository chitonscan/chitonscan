-- Held uploads (docs/lld/records.md): placement_at is when a placement last became pending, which the lost-placement
-- check measures from, so a held upload claimed long after it completed is not taken for lost; and the partial indexes
-- of the lost-placement check and of the held uploads. Built concurrently, so scans are written to while it is made.

-- +goose NO TRANSACTION
-- +goose Up
ALTER TABLE scans ADD COLUMN IF NOT EXISTS placement_at timestamptz;
UPDATE scans SET placement_at = completed_at WHERE placement = 'pending' AND placement_at IS NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS scans_placement_pending_at ON scans (placement_at) WHERE placement = 'pending';
DROP INDEX CONCURRENTLY IF EXISTS scans_placement_pending;
CREATE INDEX CONCURRENTLY IF NOT EXISTS scans_placement_held ON scans (held_until) WHERE placement = 'held';
