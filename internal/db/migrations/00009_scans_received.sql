-- An administrator's list of every scan, newest first. Built concurrently, so scans are written to while it is made.

-- +goose NO TRANSACTION
-- +goose Up
CREATE INDEX CONCURRENTLY IF NOT EXISTS scans_received ON scans (received_at DESC, id DESC);
