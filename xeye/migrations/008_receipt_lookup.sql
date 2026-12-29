CREATE INDEX IF NOT EXISTS evidence_duplicate_lookup
ON evidence(sha256, case_id, created_at, id);
DROP INDEX IF EXISTS evidence_digest;
