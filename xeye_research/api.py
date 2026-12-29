"""Offline workbench endpoints for research, source health and cited case import."""

from __future__ import annotations

import io
import json
import os
from typing import Callable

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from xeye.auth import AccessDenied, Actor
from xeye.store import Store, audit, utcnow
from xeye.vault import Vault

from .db import PublicDB
from .domain import canonical
from .search import HybridSearch


class ResearchInput(BaseModel):
    query: str = Field(min_length=3, max_length=850)
    limit: int = Field(default=8, ge=1, le=15)
    include_references: bool = False


class LiveInput(BaseModel):
    public_topic: str = Field(min_length=3, max_length=180)
    confirmed: bool = False


class ImportInput(BaseModel):
    case_id: str = Field(min_length=1, max_length=80)
    document_id: str = Field(pattern=r"^[0-9a-f]{64}$")


def router(store: Store, public: PublicDB, principal: Callable) -> APIRouter:
    """Mount an offline interface backed only by the public snapshot index."""
    api = APIRouter()
    current = Depends(principal)
    search = HybridSearch(public)
    vault = Vault(store)

    @api.get("/api/research/status")
    def status(actor: Actor = current):
        return {**public.health(), "live_enabled": os.getenv("XEYE_RESEARCH_LIVE") == "1"}

    @api.post("/api/research/search")
    def query(request: ResearchInput, actor: Actor = current):
        try:
            return search.search(request.query, request.limit, cases_only=not request.include_references)
        except (OSError, ValueError) as error:
            raise HTTPException(503, "The verified local model bundle or public index is unavailable.") from error

    @api.post("/api/research/live", status_code=202)
    def live(request: LiveInput, actor: Actor = current):
        if os.getenv("XEYE_RESEARCH_LIVE") != "1":
            raise HTTPException(409, "The workbench is in offline-snapshot mode.")
        if not request.confirmed:
            raise HTTPException(422, "Confirm the public-only topic before requesting connected lookup.")
        try:
            topic = search.online_topic(request.public_topic)
            job = public.queue(topic)
        except ValueError as error:
            raise HTTPException(422, str(error)) from error
        with store.connect(write=True) as db:
            db.execute("INSERT INTO public_request_owners VALUES(?,?,?)", (job, actor.id, utcnow()))
            audit(db, actor.id, "research.live_queued", details={"public_job_id": job})
        return {"id": job, "status": "queued", "public_topic": topic}

    @api.get("/api/research/live/{job_id}")
    def live_status(job_id: str, actor: Actor = current):
        with store.connect() as db:
            if not db.execute("SELECT 1 FROM public_request_owners WHERE job_id=? AND user_id=?",
                              (job_id, actor.id)).fetchone():
                raise AccessDenied()
        with public.connect() as db:
            row = db.execute("""SELECT id,status,updated_at,snapshot_id,detail FROM refresh_requests
                                WHERE id=?""", (job_id,)).fetchone()
            if row is None:
                raise AccessDenied()
            output = dict(row)
            output["indexed"] = bool(row["snapshot_id"] and db.execute(
                "SELECT 1 FROM imported_snapshots WHERE id=?", (row["snapshot_id"],)).fetchone())
        return output

    @api.post("/api/research/import", status_code=202)
    def attach(request: ImportInput, actor: Actor = current):
        try:
            source, bundle, _ = search.get(request.document_id)
        except KeyError as error:
            raise AccessDenied() from error
        captured = {
            "title": source.title, "reported_excerpt": source.text,
            "published_at": source.published_at,
        }
        provenance = {key: source.to_dict()[key] for key in (
            "source", "source_type", "category", "credibility", "license", "terms_url", "url", "retrieved_at",
            "payload_sha256", "content_sha256", "attribution", "retention", "portable", "revision_url",
        )}
        provenance["source_url"] = provenance.pop("url")
        provenance["document_id"] = source.id
        provenance["snapshot_id"] = bundle
        return vault.ingest(io.BytesIO(canonical(captured)), f"public-{source.id[:16]}.json",
                            request.case_id, actor, public_source=provenance)

    return api
