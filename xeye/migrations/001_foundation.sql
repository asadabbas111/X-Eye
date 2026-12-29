CREATE TABLE users (
    id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
    admin INTEGER NOT NULL CHECK (admin IN (0,1))
);
CREATE TABLE sessions (
    digest TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), expires REAL NOT NULL
);
CREATE TABLE cases (
    id TEXT PRIMARY KEY, title TEXT NOT NULL, notes TEXT NOT NULL,
    legacy_source TEXT, archived INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0,1)),
    created_at TEXT NOT NULL
);
CREATE TABLE memberships (
    case_id TEXT NOT NULL REFERENCES cases(id), user_id TEXT NOT NULL REFERENCES users(id),
    role TEXT NOT NULL CHECK (role IN ('custodian','investigator','reviewer')),
    PRIMARY KEY (case_id,user_id)
);
CREATE TABLE blobs (
    sha256 TEXT PRIMARY KEY, md5 TEXT NOT NULL, byte_count INTEGER NOT NULL CHECK(byte_count > 0)
);
CREATE TABLE evidence (
    id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
    filename TEXT NOT NULL, sha256 TEXT NOT NULL REFERENCES blobs(sha256),
    received_by TEXT NOT NULL REFERENCES users(id), created_at TEXT NOT NULL,
    duplicate_of TEXT REFERENCES evidence(id), legacy_origin TEXT UNIQUE
);
CREATE INDEX evidence_case ON evidence(case_id,created_at,id);
CREATE INDEX evidence_digest ON evidence(sha256,case_id);
CREATE TABLE batches (
    id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
    requested_by TEXT NOT NULL REFERENCES users(id), created_at TEXT NOT NULL
);
CREATE TABLE jobs (
    id TEXT PRIMARY KEY, evidence_id TEXT NOT NULL REFERENCES evidence(id),
    run_as TEXT NOT NULL REFERENCES users(id),
    status TEXT NOT NULL CHECK(status IN ('queued','running','retry','succeeded','failed')),
    attempt INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL,
    progress INTEGER NOT NULL DEFAULT 0 CHECK(progress BETWEEN 0 AND 100),
    available_at REAL NOT NULL, lease_until REAL, lease_token TEXT,
    error_code TEXT, warnings TEXT NOT NULL DEFAULT '[]', parser TEXT,
    created_at TEXT NOT NULL, finished_at TEXT
);
CREATE INDEX job_claim ON jobs(status,available_at,created_at);
CREATE INDEX job_evidence ON jobs(evidence_id,status,created_at,id);
CREATE TABLE batch_items (
    batch_id TEXT NOT NULL REFERENCES batches(id), ordinal INTEGER NOT NULL, filename TEXT NOT NULL,
    evidence_id TEXT REFERENCES evidence(id), job_id TEXT REFERENCES jobs(id), error_code TEXT,
    CHECK ((job_id IS NOT NULL AND evidence_id IS NOT NULL AND error_code IS NULL)
        OR (job_id IS NULL AND evidence_id IS NULL AND error_code IS NOT NULL)),
    PRIMARY KEY(batch_id,ordinal)
);
CREATE TABLE artifacts (
    id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
    job_id TEXT NOT NULL REFERENCES jobs(id), type TEXT NOT NULL, value TEXT NOT NULL,
    normalized_value TEXT NOT NULL, source_evidence_id TEXT NOT NULL REFERENCES evidence(id),
    location TEXT NOT NULL, timestamp TEXT, original_timezone TEXT, extraction_method TEXT NOT NULL,
    confidence REAL NOT NULL CHECK(confidence BETWEEN 0 AND 1), pii INTEGER NOT NULL CHECK(pii IN (0,1)),
    created_at TEXT NOT NULL
);
CREATE INDEX artifact_timeline ON artifacts(case_id,timestamp,id) WHERE timestamp IS NOT NULL;
CREATE INDEX artifact_case ON artifacts(case_id,created_at,id);
CREATE INDEX artifact_run ON artifacts(job_id);
CREATE TABLE extraction_cache (
    cache_key TEXT PRIMARY KEY, payload BLOB NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE audit (
    seq INTEGER PRIMARY KEY, actor_id TEXT, case_id TEXT, evidence_id TEXT, action TEXT NOT NULL,
    at TEXT NOT NULL, sha256 TEXT, md5 TEXT, details TEXT NOT NULL,
    previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL UNIQUE
);
CREATE INDEX audit_case ON audit(case_id,seq);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
    BEGIN SELECT RAISE(ABORT,'audit is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
    BEGIN SELECT RAISE(ABORT,'audit is append-only'); END;
CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence
    BEGIN SELECT RAISE(ABORT,'evidence receipts are immutable'); END;
CREATE TRIGGER evidence_no_delete BEFORE DELETE ON evidence
    BEGIN SELECT RAISE(ABORT,'evidence receipts are immutable'); END;
CREATE TRIGGER blobs_no_update BEFORE UPDATE ON blobs
    BEGIN SELECT RAISE(ABORT,'vault digests are immutable'); END;
CREATE TRIGGER blobs_no_delete BEFORE DELETE ON blobs
    BEGIN SELECT RAISE(ABORT,'vault digests are immutable'); END;
