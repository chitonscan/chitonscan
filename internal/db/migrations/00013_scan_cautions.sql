-- What raised each caution of a scan: {"total": n, "items": [...]}. NULL for none, and for a scan made before.

-- +goose Up
ALTER TABLE scans ADD COLUMN cautions jsonb;
