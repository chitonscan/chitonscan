-- Scans are listed by storage location, newest first. Built concurrently, so scans are written to while it is made.

-- +goose NO TRANSACTION
-- +goose Up
CREATE INDEX CONCURRENTLY IF NOT EXISTS scans_storage ON scans (storage, received_at DESC) WHERE storage IS NOT NULL;
