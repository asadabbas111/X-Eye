"""Authenticated local analysis API attached to the existing workbench."""

from __future__ import annotations

import json
from typing import Callable, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field

from xeye.auth import AccessDenied, Actor, require_case
from xeye.store import Store, audit, canonical, uid, utcnow


class RunInput(BaseModel):
    mode: Literal["analysis", "summary", "qa"] = "analysis"
    question: str | None = Field(default=None, max_length=500)
    artifact_ids: list[str] = Field(default_factory=list, max_length=200)


class FeedbackInput(BaseModel):
    artifact_id: str = Field(min_length=1, max_length=80)
    relevant: bool


def router(store: Store, principal: Callable) -> APIRouter:
    """Bind Phase 3 routes to Phase 2 case authorization and audit services."""
    api = APIRouter()
    current = Depends(principal)

    @api.get("/api/ai/models")
    def models(actor: Actor = current) -> dict:
        with store.connect() as db:
            rows = db.execute("SELECT metadata FROM ai_model_registry ORDER BY trained_at DESC,name,version").fetchall()
        return {"items": [json.loads(row["metadata"]) for row in rows]}

    @api.post("/api/cases/{case_id}/ai", status_code=202)
    def run(case_id: str, request: RunInput, actor: Actor = current) -> dict:
        question = (request.question or "").strip()
        if request.mode == "qa" and not question:
            raise HTTPException(422, "Enter a question about case evidence.")
        if any(len(item) > 80 for item in request.artifact_ids):
            raise HTTPException(422, "Invalid artifact identifier.")
        with store.connect(write=True) as db:
            case = require_case(db, actor, case_id, "investigator")
            if case["archived"]:
                raise HTTPException(409, "Case is archived.")
            count = db.execute(
                "SELECT count(*) FROM ai_runs WHERE case_id=? AND status IN ('queued','running')", (case_id,),
            ).fetchone()[0]
            if count >= 4:
                raise HTTPException(409, "This case already has four pending local analysis runs.")
            run_id = uid()
            db.execute(
                """INSERT INTO ai_runs(id,case_id,user_id,mode,question,artifact_ids,status,progress,created_at)
                   VALUES(?,?,?,?,?,?,'queued',0,?)""",
                (run_id, case_id, actor.id, request.mode, question if request.mode == "qa" else None,
                 canonical(sorted(set(request.artifact_ids))), utcnow()),
            )
            audit(db, actor.id, "ai.queued", case_id=case_id, details={"run_id": run_id, "mode": request.mode})
        return {"run_id": run_id, "status": "queued", "progress": 0}

    @api.get("/api/cases/{case_id}/ai")
    def history(case_id: str, after: str = Query(default="", max_length=80), limit: int = Query(20, ge=1, le=100),
                actor: Actor = current) -> dict:
        with store.connect() as db:
            require_case(db, actor, case_id, "investigator")
            rows = db.execute(
                """SELECT id,mode,status,progress,error_code,created_at,finished_at
                   FROM ai_runs WHERE case_id=? AND id>? ORDER BY id LIMIT ?""", (case_id, after, limit + 1),
            ).fetchall()
        return {"items": [dict(item) for item in rows[:limit]],
                "next_cursor": rows[limit - 1]["id"] if len(rows) > limit else None}

    @api.get("/api/ai/runs/{run_id}")
    def result(run_id: str, actor: Actor = current) -> dict:
        keys = ("id", "case_id", "mode", "status", "progress", "error_code", "snapshot_sha256", "created_at", "finished_at")
        with store.connect() as db:
            row = db.execute("SELECT * FROM ai_runs WHERE id=?", (run_id,)).fetchone()
            if row is None:
                raise AccessDenied()
            require_case(db, actor, row["case_id"], "investigator")
        output = {key: row[key] for key in keys}
        output["result"] = json.loads(row["result"]) if row["result"] else None
        return output

    @api.put("/api/ai/runs/{run_id}/feedback", status_code=204)
    def feedback(run_id: str, request: FeedbackInput, actor: Actor = current) -> Response:
        with store.connect(write=True) as db:
            row = db.execute("SELECT * FROM ai_runs WHERE id=?", (run_id,)).fetchone()
            if row is None:
                raise AccessDenied()
            require_case(db, actor, row["case_id"], "investigator")
            result = json.loads(row["result"]) if row["result"] else {}
            features = next((claim["features"] for claim in result.get("claims", ()) if claim["kind"] == "triage"
                             and claim["citations"][0]["artifact_id"] == request.artifact_id), None)
            if features is None:
                raise HTTPException(404, "A triage result for this artifact is unavailable.")
            db.execute(
                """INSERT INTO ai_triage_feedback VALUES(?,?,?,?,?,?)
                   ON CONFLICT(run_id,artifact_id,user_id) DO UPDATE SET
                   relevant=excluded.relevant,features=excluded.features,at=excluded.at""",
                (run_id, request.artifact_id, actor.id, int(request.relevant), canonical(features), utcnow()),
            )
            audit(db, actor.id, "ai.triage_feedback", case_id=row["case_id"],
                  details={"run_id": run_id, "artifact_id": request.artifact_id, "relevant": request.relevant})
        return Response(status_code=204)

    return api
