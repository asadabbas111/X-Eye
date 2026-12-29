CREATE TABLE public_receipts (
    evidence_id TEXT PRIMARY KEY REFERENCES evidence(id),
    case_id TEXT NOT NULL REFERENCES cases(id),
    document_id TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    provenance TEXT NOT NULL,
    UNIQUE(case_id,document_id)
);
CREATE TRIGGER public_receipt_no_update BEFORE UPDATE ON public_receipts
    BEGIN SELECT RAISE(ABORT,'public capture provenance is append-only'); END;
CREATE TRIGGER public_receipt_no_delete BEFORE DELETE ON public_receipts
    BEGIN SELECT RAISE(ABORT,'public capture provenance is append-only'); END;
CREATE TABLE public_request_owners(
    job_id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), created_at TEXT NOT NULL
);
