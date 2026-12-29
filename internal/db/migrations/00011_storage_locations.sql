-- Storage locations have one owner and a flow, and their S3 keys are files, so the rows made before, and their stored
-- credentials, are deleted. Scans no longer reference a file already in a location.

-- +goose Up
DELETE FROM storage_locations;
ALTER TABLE storage_locations DROP COLUMN credentials;

UPDATE scans SET placement = 'none', placement_reason = NULL WHERE placement = 'failed';
ALTER TABLE scans DROP CONSTRAINT scans_placement_check;
ALTER TABLE scans
  ADD CONSTRAINT scans_placement_check
    CHECK (placement IN ('none', 'pending', 'done', 'held', 'discarded', 'expired', 'deleted')),
  DROP COLUMN by_reference,
  ADD COLUMN stored_at jsonb,      -- where a kept upload is: storage, credentials file, final name, ETag and version
  ADD COLUMN corrected_to text CHECK (corrected_to IN ('clean', 'pua', 'infected', 'unsure'));
CREATE INDEX scans_storage ON scans (storage, received_at DESC) WHERE storage IS NOT NULL;

CREATE TABLE result_corrections (
  sha256     char(64) NOT NULL,
  signature  text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  created_by uuid REFERENCES users ON DELETE SET NULL,
  PRIMARY KEY (sha256, signature)
);

INSERT INTO permission_levels VALUES ('admin', 30);

GRANT SELECT ON storage_locations TO chitond_ingress, chitond_worker;
GRANT UPDATE (stored_at) ON scans TO chitond_ingress;
GRANT SELECT ON result_corrections TO chitond_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON result_corrections TO chitond_web;
