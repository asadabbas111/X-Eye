CREATE TABLE ai_model_registry (
    name TEXT NOT NULL, version TEXT NOT NULL, training_sha256 TEXT NOT NULL,
    trained_at TEXT NOT NULL, metadata TEXT NOT NULL,
    PRIMARY KEY(name,version)
);
CREATE TABLE ai_runs (
    id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
    user_id TEXT NOT NULL REFERENCES users(id), mode TEXT NOT NULL CHECK(mode IN ('analysis','summary','qa')),
    question TEXT, artifact_ids TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('queued','running','succeeded','failed')),
    progress INTEGER NOT NULL CHECK(progress BETWEEN 0 AND 100),
    attempts INTEGER NOT NULL DEFAULT 0, lease_token TEXT, lease_until REAL,
    snapshot_sha256 TEXT, model_versions TEXT, result TEXT, error_code TEXT, created_at TEXT NOT NULL,
    finished_at TEXT
);
CREATE INDEX ai_claim_next ON ai_runs(status,created_at,id);
CREATE INDEX ai_case_runs ON ai_runs(case_id,created_at,id);
CREATE TABLE ai_sources (
    run_id TEXT NOT NULL REFERENCES ai_runs(id), artifact_id TEXT NOT NULL REFERENCES artifacts(id),
    PRIMARY KEY(run_id,artifact_id)
);
CREATE TABLE ai_triage_feedback (
    run_id TEXT NOT NULL REFERENCES ai_runs(id), artifact_id TEXT NOT NULL REFERENCES artifacts(id),
    user_id TEXT NOT NULL REFERENCES users(id), relevant INTEGER NOT NULL CHECK(relevant IN (0,1)),
    features TEXT NOT NULL, at TEXT NOT NULL,
    PRIMARY KEY(run_id,artifact_id,user_id)
);
CREATE INDEX ai_indicator_by_case ON artifacts(type,normalized_value,case_id);
