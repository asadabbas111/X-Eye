CREATE TABLE IF NOT EXISTS source_status(
    source TEXT PRIMARY KEY, state TEXT NOT NULL, detail TEXT NOT NULL,
    robots TEXT NOT NULL, checked_at TEXT NOT NULL, records INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS request_log(
    seq INTEGER PRIMARY KEY, source TEXT NOT NULL, host_path TEXT NOT NULL, query_sha256 TEXT,
    at TEXT NOT NULL, state TEXT NOT NULL, http_status INTEGER
);
CREATE TRIGGER IF NOT EXISTS request_log_no_change BEFORE UPDATE ON request_log
BEGIN SELECT RAISE(ABORT,'public request log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS request_log_no_delete BEFORE DELETE ON request_log
BEGIN SELECT RAISE(ABORT,'public request log is append-only'); END;
CREATE TABLE IF NOT EXISTS robots(
    host TEXT PRIMARY KEY, rules TEXT NOT NULL, until REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS domain_clock(host TEXT PRIMARY KEY, next_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS response_cache(
    source TEXT NOT NULL, key TEXT NOT NULL, etag TEXT, modified TEXT,
    response_hash TEXT NOT NULL, fetched_at TEXT NOT NULL, records TEXT NOT NULL,
    PRIMARY KEY(source,key)
);
CREATE TABLE IF NOT EXISTS refresh_requests(
    id TEXT PRIMARY KEY, query TEXT, status TEXT NOT NULL, created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL, snapshot_id TEXT, lease_until REAL, detail TEXT,
    lease_token TEXT
);
CREATE INDEX IF NOT EXISTS pending_refresh ON refresh_requests(status,created_at);
CREATE TABLE IF NOT EXISTS schedule(name TEXT PRIMARY KEY, next_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS imported_snapshots(
    id TEXT PRIMARY KEY, created_at TEXT NOT NULL, imported_at TEXT NOT NULL, document_count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshot_members(
    snapshot_id TEXT NOT NULL REFERENCES imported_snapshots(id), doc_id TEXT NOT NULL,
    PRIMARY KEY(snapshot_id,doc_id)
);
CREATE TABLE IF NOT EXISTS public_docs(
    doc_id TEXT NOT NULL UNIQUE, source TEXT NOT NULL, url TEXT NOT NULL,
    category TEXT NOT NULL, retrieved_at TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL,
    payload TEXT NOT NULL, vector BLOB NOT NULL, model_version TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1))
);
CREATE INDEX IF NOT EXISTS public_by_url ON public_docs(url,active);
CREATE INDEX IF NOT EXISTS public_active ON public_docs(active,retrieved_at);
CREATE TABLE IF NOT EXISTS public_vectors(
    content TEXT NOT NULL, model_version TEXT NOT NULL, vector BLOB NOT NULL,
    PRIMARY KEY(content,model_version)
);
CREATE VIRTUAL TABLE IF NOT EXISTS public_fts USING fts5(title,body, tokenize='unicode61 remove_diacritics 2');
