-- A correction covers caution reasons as well as signatures, and says who made it. result_corrections is made again,
-- with its grants; nothing has written to it.

-- +goose Up
ALTER TABLE scans
  ADD COLUMN correction jsonb,      -- {result, by, at, note} of the correction of this scan, or of one that applied
  ADD COLUMN placement_change text CHECK (placement_change IN ('correct', 'delete'));
ALTER TABLE scan_findings ADD COLUMN corrected boolean NOT NULL DEFAULT false;

DROP TABLE result_corrections;
CREATE TABLE result_corrections (
  sha256     char(64) NOT NULL,
  kind       text NOT NULL CHECK (kind IN ('signature', 'caution')),
  name       text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  created_by uuid REFERENCES users ON DELETE SET NULL,
  by_name    text NOT NULL,
  note       text,
  PRIMARY KEY (sha256, kind, name)
);

GRANT SELECT ON result_corrections TO chitond_ingress, chitond_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON result_corrections TO chitond_web;
GRANT INSERT ON scan_events TO chitond_web;   -- the timeline entry of a correction
