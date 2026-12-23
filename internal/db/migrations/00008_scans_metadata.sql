-- What a scan's file belongs to, as the submission gave it (a JSON object of strings), or NULL for none. Written
-- when the scan is admitted and never changed.

-- +goose Up
ALTER TABLE scans ADD COLUMN metadata jsonb CHECK (jsonb_typeof(metadata) = 'object');
