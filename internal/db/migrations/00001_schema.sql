-- The schema, the grants and purge_audit(), exactly as the system design gives them
-- (docs/system/data-model.md, PostgreSQL schema and Database access).

-- +goose Up
CREATE TABLE groups (
  id         uuid PRIMARY KEY,
  name       text UNIQUE NOT NULL,             -- 1 to 64 of [A-Za-z0-9._:-]
  members_must_assign boolean NOT NULL DEFAULT false,  -- see identity.md, Scan ownership
  created_at timestamptz NOT NULL DEFAULT now(),
  deleted_at timestamptz                       -- groups are retired, not deleted, while they have scan records
);

CREATE TABLE users (
  id            uuid PRIMARY KEY,
  username      text UNIQUE NOT NULL,          -- local accounts; OIDC users get issuer-scoped names
  display_name  text NOT NULL,
  email         text,
  oidc_issuer   text,
  oidc_subject  text,
  password_hash text,                          -- argon2id, PHC string; NULL for OIDC-only users
  password_change_required boolean NOT NULL DEFAULT false,  -- set for the default administrator, and after a reset
  totp_secret   bytea,                         -- encrypted; NULL when no second factor
  is_admin      boolean NOT NULL DEFAULT false,  -- service-wide administrator
  is_account_admin boolean NOT NULL DEFAULT false,
  disabled_at   timestamptz,
  default_group_id uuid REFERENCES groups ON DELETE SET NULL,  -- preselected in the dashboard; never applied by the API
  created_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (oidc_issuer, oidc_subject)
);

CREATE TABLE recovery_codes (
  user_id   uuid REFERENCES users ON DELETE CASCADE,
  code_hash bytea NOT NULL,                    -- SHA-256
  used_at   timestamptz,
  PRIMARY KEY (user_id, code_hash)
);

CREATE TABLE sessions (
  id_hash     bytea PRIMARY KEY,               -- SHA-256 of the cookie value
  user_id     uuid NOT NULL REFERENCES users ON DELETE CASCADE,
  created_at  timestamptz NOT NULL DEFAULT now(),
  last_seen   timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  mfa_done    boolean NOT NULL DEFAULT false,
  user_agent  text,
  revoked_at  timestamptz
);

CREATE TABLE oidc_grants (                      -- the user's offline grant at the provider, whatever their sessions
  user_id    uuid PRIMARY KEY REFERENCES users ON DELETE CASCADE,
  refresh    bytea NOT NULL,                   -- encrypted offline refresh token
  due_at     timestamptz NOT NULL              -- when the provider is next asked about this user
);

CREATE TABLE permission_levels (                -- extensible: a new role is a new row
  name text PRIMARY KEY,
  rank int UNIQUE NOT NULL
);
INSERT INTO permission_levels VALUES ('view', 10), ('submit', 20);

CREATE TABLE memberships (
  user_id    uuid REFERENCES users ON DELETE CASCADE,
  group_id   uuid REFERENCES groups ON DELETE CASCADE,
  permission text NOT NULL REFERENCES permission_levels,
  source     text NOT NULL DEFAULT 'local' CHECK (source IN ('local', 'oidc')),
  synced_at  timestamptz,                      -- oidc rows: when the provider last confirmed it
  PRIMARY KEY (user_id, group_id)
);

CREATE TABLE api_tokens (
  id            uuid PRIMARY KEY,
  kind          text NOT NULL CHECK (kind IN ('personal', 'group')),
  ident         char(8) UNIQUE NOT NULL,       -- first 8 characters of the body
  token_hash    bytea UNIQUE NOT NULL,         -- SHA-256 of the whole token
  label         text NOT NULL,                 -- what uses it
  owner_id      uuid REFERENCES users ON DELETE CASCADE,   -- personal tokens only: the owner
  group_id      uuid REFERENCES groups ON DELETE CASCADE,  -- group tokens only
  permission    text REFERENCES permission_levels,        -- group tokens only: the most it may do
  callback_secret bytea NOT NULL,              -- the whsec_ callback signing secret, encrypted (it must be usable,
                                               -- so it is not hashed)
  expires_at    timestamptz NOT NULL,
  revoked_at    timestamptz,
  last_used_at  timestamptz,
  created_by    uuid REFERENCES users ON DELETE SET NULL,  -- for the record only; a group token outlives its creator
  created_at    timestamptz NOT NULL DEFAULT now(),
  CHECK ((kind = 'personal' AND owner_id IS NOT NULL AND group_id IS NULL AND permission IS NULL)
      OR (kind = 'group' AND owner_id IS NULL AND group_id IS NOT NULL AND permission IS NOT NULL))
);

CREATE TABLE scans (
  id            uuid PRIMARY KEY,
  group_id      uuid REFERENCES groups ON DELETE RESTRICT,  -- the assigned group; NULL when none
  via           text NOT NULL CHECK (via IN ('webhook', 'api', 'ui', 'metadefender')),
  state         text NOT NULL CHECK (state IN ('received', 'running', 'completed')),
  user_id       uuid REFERENCES users ON DELETE SET NULL,
  token_id      uuid REFERENCES api_tokens ON DELETE SET NULL,
  submitter     text NOT NULL,                 -- user name or token ident, kept if either is removed
  resume        text,                          -- the scan's callback URL, so a scan
                                               -- or callback lost with Valkey's data still ends with its callback sent;
                                               -- for a scan with none, an empty marker. Written once accepted;
                                               -- cleared on completion, or, for a scan with a callback, once the
                                               -- callback is delivered or has failed
  caller_job_id text,
  file_name     text,                          -- interactive uploads only; never a URL
  size          bigint,
  sha256        char(64),
  outcome       text CHECK (outcome IN ('clean', 'infected', 'pua', 'rejected', 'failed')),
  reason        text,
  detail        text,                          -- the free text beside `reason`
  mode          text,                          -- whole, chunked, archive, cached
  signature_version text,
  callback_state text,                         -- pending, delivered, failed, none
  callback_until timestamptz,                  -- when retrying the callback ends: first queued + callback.retry_for
  storage       text,                          -- the storage location named at submission; NULL for none
  target        text,                          -- path in it: where an upload is delivered, or the referenced origin
  by_reference  boolean NOT NULL DEFAULT false,
  placement     text NOT NULL DEFAULT 'none'
                CHECK (placement IN ('none', 'pending', 'done', 'failed', 'held', 'discarded', 'expired')),
  placement_reason text,                       -- when failed or held
  placed_to     text,                          -- the location an upload was moved to, by outcome; NULL when none
  held_until    timestamptz,                   -- when the bucket's lifecycle rule removes a held upload, as the
                                               -- store reports it (x-amz-expiration); NULL if it does not
  caution       boolean NOT NULL DEFAULT false,  -- the result is flagged treat with caution
  caution_reasons text[] NOT NULL DEFAULT '{}',  -- see checks.md, Type detection
  detected_type text,                          -- see checks.md, Type detection
  coverage      text,                          -- full, chunked
  received_at   timestamptz NOT NULL,
  completed_at  timestamptz
);
CREATE INDEX ON scans (group_id, received_at DESC);
CREATE INDEX ON scans (user_id, received_at DESC);
CREATE INDEX ON scans (completed_at);
CREATE INDEX ON scans (received_at) WHERE state <> 'completed';

CREATE TABLE scan_findings (
  scan_id   uuid REFERENCES scans ON DELETE CASCADE,
  n         int,
  signature text NOT NULL,
  kind      text NOT NULL CHECK (kind IN ('malware', 'pua', 'policy')),
  severity  text NOT NULL CHECK (severity IN ('critical', 'medium')),
  location  text[] NOT NULL DEFAULT '{}',      -- path within nested archives, outermost first
  PRIMARY KEY (scan_id, n)
);

CREATE TABLE scan_events (                      -- the timeline
  scan_id uuid REFERENCES scans ON DELETE CASCADE,
  at      timestamptz NOT NULL,
  event   text NOT NULL,
  detail  jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX ON scan_events (scan_id, at);

CREATE TABLE audit_log (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  at         timestamptz NOT NULL DEFAULT now(),
  actor_id   uuid,                             -- user, or NULL for the system
  actor_name text NOT NULL,                    -- kept if the user is removed
  action     text NOT NULL,                    -- e.g. token.create, token.revoke, user.disable, membership.set
  target     text NOT NULL,                    -- e.g. token:ab12cd34, user:<id>, group:<id>
  detail     jsonb NOT NULL DEFAULT '{}',
  source_ip  inet
);

CREATE TABLE settings (                         -- see configuration.md
  key        text PRIMARY KEY,
  value      jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid REFERENCES users ON DELETE SET NULL
);

CREATE TABLE storage_locations (
  name       text PRIMARY KEY,
  config     jsonb NOT NULL,                     -- the fields of a location; checked against storage-location.schema.json
  credentials bytea,                             -- an s3 location's credentials, encrypted; NULL for a volume
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE oidc_group_map (
  claim_value text NOT NULL,
  group_id    uuid NOT NULL REFERENCES groups ON DELETE CASCADE,
  permission  text NOT NULL REFERENCES permission_levels,
  PRIMARY KEY (claim_value, group_id)
);

CREATE TABLE hash_blocklist (
  list    text NOT NULL CHECK (list ~ '^[A-Za-z0-9_.-]{1,64}$'),  -- Blocklist.<list>; a valid ClamAV signature name
  sha256  char(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  size    bigint CHECK (size >= 0),              -- the file's size, when the list gives it; makes clamd's check faster
  PRIMARY KEY (list, sha256)
);

CREATE TABLE hash_blocklist_version (            -- one row; part of the scan profile
  id      boolean PRIMARY KEY DEFAULT true CHECK (id),
  version bigint NOT NULL                        -- + 1 in the transaction of every change to hash_blocklist
);
INSERT INTO hash_blocklist_version (version) VALUES (0);

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO chitond_ingress, chitond_worker, chitond_web;

-- +goose StatementBegin
CREATE FUNCTION purge_audit() RETURNS void
  LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  DELETE FROM audit_log
  WHERE at < now() - make_interval(days => coalesce(
          (SELECT (value #>> '{}')::int FROM settings WHERE key = 'audit.retention_days'), 30)) $$;
-- +goose StatementEnd


REVOKE ALL ON FUNCTION purge_audit() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION purge_audit() TO chitond_web;

-- Every running role
GRANT SELECT ON goose_db_version, settings TO chitond_ingress, chitond_worker, chitond_web;
GRANT SELECT (name, config, updated_at) ON storage_locations TO chitond_ingress;
GRANT SELECT ON storage_locations TO chitond_worker;

-- Ingress: authenticate, authorise, admit, answer polls and hash lookups
GRANT SELECT (id, username, oidc_issuer, password_change_required, disabled_at) ON users TO chitond_ingress;
GRANT SELECT ON groups, memberships, permission_levels, sessions TO chitond_ingress;
GRANT UPDATE (last_seen) ON sessions TO chitond_ingress;
GRANT SELECT (user_id) ON oidc_grants TO chitond_ingress;
GRANT SELECT (id, kind, ident, token_hash, owner_id, group_id, permission, expires_at, revoked_at) ON api_tokens
  TO chitond_ingress;
GRANT UPDATE (last_used_at) ON api_tokens TO chitond_ingress;
GRANT SELECT, INSERT, DELETE ON scans TO chitond_ingress;       -- DELETE: a released submission's row
GRANT UPDATE (resume) ON scans TO chitond_ingress;
GRANT SELECT ON scan_findings TO chitond_ingress;

-- Worker: scan records, lost-scan check, retention, held-upload expiry, placement, callbacks
GRANT SELECT, INSERT, UPDATE, DELETE ON scans, scan_findings, scan_events TO chitond_worker;
GRANT SELECT (id, callback_secret, revoked_at, expires_at) ON api_tokens TO chitond_worker;
GRANT SELECT, DELETE ON groups TO chitond_worker;               -- retired groups with no scan records
GRANT SELECT ON hash_blocklist, hash_blocklist_version TO chitond_worker;

-- Web: sign-in, dashboard, admin console, configuration
GRANT SELECT, INSERT, UPDATE, DELETE ON users, recovery_codes, sessions, oidc_grants, groups, memberships, api_tokens,
  settings, storage_locations, oidc_group_map, hash_blocklist TO chitond_web;
GRANT SELECT, UPDATE ON hash_blocklist_version TO chitond_web;
GRANT SELECT ON permission_levels, scan_findings, scan_events TO chitond_web;
GRANT SELECT, UPDATE ON scans TO chitond_web;                   -- placement actions on held uploads
GRANT SELECT, INSERT ON audit_log TO chitond_web;
