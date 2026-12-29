"""Authenticated local graph queries and investigator feedback."""

from __future__ import annotations

import time
from datetime import date
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from xeye.auth import AccessDenied, Actor, require_case
from xeye.store import Store, audit, canonical

from .db import GraphDB
from .queries import Filters, GraphView
from .service import Correlator


class Vote(BaseModel):
    """Review the specific version of an edge displayed in the graph."""

    decision: Literal["confirm", "reject"]
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")


class Export(BaseModel):
    """Request citations for a bounded export of the graph viewport."""

    links: list[str] = Field(max_length=2000)


def router(store: Store, graph: GraphDB, principal) -> APIRouter:
    """Register graph routes using the evidence workspace's existing authorization."""
    api = APIRouter(prefix="/api/graph", tags=["correlation"])
    current = Depends(principal)

    def view(actor: Actor) -> GraphView:
        if actor.admin:
            return GraphView(graph, None)
        with store.connect() as db:
            case_ids = {row["case_id"] for row in db.execute(
                "SELECT case_id FROM memberships WHERE user_id=?", (actor.id,))}
        return GraphView(graph, case_ids)

    def filters(source: Literal["", "uploaded", "public"] = "", indicator: str = Query("", max_length=50),
                start: date | None = None, end: date | None = None, minimum: float = Query(55, ge=0, le=100),
                focus: str = Query("", max_length=110)) -> Filters:
        if start and end and start > end:
            raise HTTPException(422, "Choose an end date on or after the start date.")
        return Filters(source, indicator, start.isoformat() if start else "", end.isoformat() if end else "", minimum, focus)

    selected = Depends(filters)

    @api.get("/status")
    def status(actor: Actor = current):
        scope = view(actor).private_ids
        with store.connect() as db:
            rows = db.execute("""SELECT COUNT(*) AS pending,
                 SUM(CASE WHEN error IS NOT NULL THEN 1 ELSE 0 END) AS retrying,
                 SUM(CASE WHEN available_at>? AND error IS NULL THEN 1 ELSE 0 END) AS leased
                 FROM graph_outbox WHERE (? IS NULL OR case_id IN (SELECT value FROM json_each(?)))""",
                              (time.time(), None if scope is None else 1, canonical(sorted(scope or ())))).fetchone()
        with graph.connect() as db:
            snapshot = db.execute("SELECT value FROM graph_meta WHERE key='public_snapshot'").fetchone()
        return {"pending": rows["pending"], "retrying": rows["retrying"] or 0,
                "running": rows["leased"] or 0, "public_snapshot": snapshot["value"] if snapshot else None}

    @api.get("/view")
    def page(options: Filters = selected, after: str = Query("", max_length=80), limit: int = Query(70, ge=1, le=150),
             actor: Actor = current):
        return view(actor).page(options, after, limit)

    @api.get("/cases")
    def choices(options: Filters = selected, q: str = Query("", max_length=100), after: str = Query("", max_length=110),
                limit: int = Query(50, ge=1, le=100), actor: Actor = current):
        return view(actor).case_choices(q, after, limit, options)

    @api.get("/expand/{case_id}")
    def expand(case_id: str, after: str = Query("", max_length=100), limit: int = Query(45, ge=1, le=80),
               indicator: str = Query("", max_length=50), actor: Actor = current):
        result = view(actor).expand(case_id, after, limit, indicator)
        if result is None:
            raise HTTPException(404, "Case unavailable.")
        return result

    @api.get("/edge/{identity}")
    def edge(identity: str, actor: Actor = current):
        result = view(actor).edge(identity, actor.id)
        if result is None:
            raise HTTPException(404, "Link unavailable.")
        cases = [case for case in (result["source"], result["target"]) if not case.startswith("public:")]
        allowed = actor.admin
        if not allowed:
            with store.connect() as db:
                roles = {row["case_id"] for row in db.execute(
                    "SELECT case_id FROM memberships WHERE user_id=? AND role IN ('investigator','custodian')",
                    (actor.id,))}
            allowed = all(case in roles for case in cases) if cases else bool(roles)
        result["review_allowed"] = allowed
        return result

    @api.post("/edge/{identity}/review", status_code=201)
    def review(identity: str, request: Vote, actor: Actor = current):
        if actor.role == "Viewer":
            raise AccessDenied()
        relation = edge(identity, actor)
        cases = [case for case in (relation["source"], relation["target"]) if not case.startswith("public:")]
        with store.connect(write=True) as db:
            for case_id in cases:
                require_case(db, actor, case_id, "investigator")
            if not cases and not actor.admin and not db.execute(
                "SELECT 1 FROM memberships WHERE user_id=? AND role IN ('investigator','custodian') LIMIT 1", (actor.id,)
            ).fetchone():
                raise HTTPException(403, "An investigator role is required.")
            result = Correlator(graph, public_rarity=False).review(identity, actor.id, request.decision, request.fingerprint)
            if result is None:
                raise HTTPException(409, "The link changed. Reopen it to review the new evidence.")
            for case_id in cases or [None]:
                audit(db, actor.id, "graph.link_reviewed", case_id=case_id,
                      details={"link_id": identity, "review_id": result["id"], "decision": request.decision})
        return result

    @api.get("/analytics")
    def analytics(options: Filters = selected, actor: Actor = current):
        return view(actor).analyze(options)

    @api.post("/export")
    def export(request: Export, actor: Actor = current):
        return {"items": view(actor).export(request.links)}

    @api.get("/path")
    def find_path(first: str = Query(max_length=110), second: str = Query(max_length=110),
                  mode: Literal["shortest", "strongest"] = "strongest", options: Filters = selected, actor: Actor = current):
        result = view(actor).path(first, second, options, mode)
        if result is None:
            raise HTTPException(404, "Case unavailable.")
        return result

    return api
