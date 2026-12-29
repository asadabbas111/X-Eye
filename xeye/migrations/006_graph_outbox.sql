CREATE TABLE graph_outbox (
    case_id TEXT PRIMARY KEY REFERENCES cases(id), generation INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, attempts INTEGER NOT NULL DEFAULT 0,
    available_at REAL NOT NULL DEFAULT 0, error TEXT
);
CREATE INDEX graph_outbox_ready ON graph_outbox(available_at,updated_at,case_id);
INSERT INTO graph_outbox(case_id) SELECT id FROM cases;
CREATE TRIGGER graph_case_insert AFTER INSERT ON cases BEGIN
    INSERT INTO graph_outbox(case_id) VALUES(new.id);
END;
CREATE TRIGGER graph_case_update AFTER UPDATE OF notes,title,archived ON cases BEGIN
    INSERT INTO graph_outbox(case_id) VALUES(new.id) ON CONFLICT(case_id) DO UPDATE SET
        generation=generation+1,updated_at=CURRENT_TIMESTAMP,available_at=0,attempts=0,error=NULL;
END;
CREATE TRIGGER graph_extraction_terminal AFTER UPDATE OF status ON jobs
WHEN new.status IN ('failed','succeeded') AND new.status<>old.status BEGIN
    INSERT INTO graph_outbox(case_id) SELECT case_id FROM evidence WHERE id=new.evidence_id
    ON CONFLICT(case_id) DO UPDATE SET generation=generation+1,updated_at=CURRENT_TIMESTAMP,
        available_at=0,attempts=0,error=NULL;
END;
CREATE TRIGGER graph_analysis_terminal AFTER UPDATE OF status ON ai_runs
WHEN new.status='succeeded' AND old.status<>new.status AND new.mode<>'qa' BEGIN
    INSERT INTO graph_outbox(case_id) VALUES(new.case_id) ON CONFLICT(case_id) DO UPDATE SET
        generation=generation+1,updated_at=CURRENT_TIMESTAMP,available_at=0,attempts=0,error=NULL;
END;
