CREATE INDEX job_evidence_latest ON jobs(evidence_id,created_at DESC,id DESC);
CREATE INDEX artifact_dated_observation ON artifacts(case_id,timestamp,id)
    WHERE timestamp IS NOT NULL AND type='timestamp';
CREATE TRIGGER audit_append_only BEFORE INSERT ON audit
    WHEN new.seq != COALESCE((SELECT max(seq) FROM audit),0)+1
      OR new.previous_hash != COALESCE((SELECT event_hash FROM audit ORDER BY seq DESC LIMIT 1),
                                      '0000000000000000000000000000000000000000000000000000000000000000')
    BEGIN SELECT RAISE(ABORT,'audit must extend the current chain'); END;
