-- Ingress writes api_tokens.last_used_at at most once a minute, by an UPDATE that tests the stored time, so it
-- must be able to read the column (docs/system/data-model.md, Database access).

-- +goose Up
GRANT SELECT (last_used_at) ON api_tokens TO chitond_ingress;
