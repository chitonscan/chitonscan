-- The lost-scan check lists completed scans whose callback is still pending every 60 s. Built concurrently, so scans are written to while it is made.

-- +goose NO TRANSACTION
-- +goose Up
CREATE INDEX CONCURRENTLY IF NOT EXISTS scans_callback_pending ON scans (completed_at) WHERE callback_state = 'pending';
