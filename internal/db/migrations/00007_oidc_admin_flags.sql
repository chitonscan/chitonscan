-- Whether an administrator flag was given by the OIDC provider (oidc.admin_groups, oidc.account_admin_groups). Such a
-- flag is the provider's to remove; one set by hand is never touched by it.

-- +goose Up
ALTER TABLE users
  ADD COLUMN is_admin_oidc boolean NOT NULL DEFAULT false,
  ADD COLUMN is_account_admin_oidc boolean NOT NULL DEFAULT false,
  ADD CONSTRAINT users_oidc_flags CHECK ((is_admin OR NOT is_admin_oidc) AND (is_account_admin OR NOT is_account_admin_oidc));
