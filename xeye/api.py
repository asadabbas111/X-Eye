"""Local evidence API and Phase 2 workbench."""

from __future__ import annotations

import csv
import io
import json
import os
import sqlite3
import tempfile
import time
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException
from starlette.middleware.trustedhost import TrustedHostMiddleware
from xeye_ai.api import router as analysis_router
from xeye_graph.api import router as graph_router
from xeye_graph.db import GraphDB
from .collaboration_api import router as collaboration_router
from .privacy import PrivacyMiddleware
from xeye_research.api import router as research_router
from xeye_research.config import Config as ResearchConfig
from xeye_research.db import PublicDB

from .auth import AccessDenied, Actor, authenticate, login, logout, require_case
from .config import Settings
from .models import EvidenceError
from .store import Store, audit, canonical, uid, utcnow
from .vault import Vault, enqueue
from .views import artifacts_page, cursor_decode, job_view
from .worker import Worker
from .workspace_inventory import workspace_inventory

STATIC = Path(__file__).with_name("static")
PageSize = Annotated[int, Query(ge=1, le=200)]


class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(default="", max_length=6)


class CaseInput(BaseModel):
    title: str = Field(min_length=2, max_length=160)
    notes: str = Field(default="", max_length=10_000)


class MembershipInput(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    role: Literal["custodian", "investigator", "reviewer"]


class LimitBody:
    """Limit multipart bytes before spooling them to the host filesystem."""

    def __init__(self, app: Any, maximum: int) -> None:
        self.app, self.maximum = app, maximum

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = dict(scope.get("headers", []))
        content_length = headers.get(b"content-length", b"")
        is_form = b"multipart/form-data" in headers.get(b"content-type", b"").lower()
        ceiling = self.maximum if is_form else 128 * 1024
        if content_length.isdigit() and int(content_length) > ceiling:
            await JSONResponse({"detail": "request_size_limit"}, status_code=413)(scope, receive, send)
            return
        consumed = 0

        async def capped_receive() -> dict[str, Any]:
            nonlocal consumed
            item = await receive()
            consumed += len(item.get("body", b""))
            if consumed > ceiling:
                if is_form:
                    raise MultiPartException("request_size_limit")
                raise HTTPException(413, "request_size_limit")
            return item

        async def secured_send(item: dict[str, Any]) -> None:
            if item["type"] == "http.response.start":
                item["headers"] = [*item.get("headers", []), (b"cache-control", b"no-store"),
                                   (b"x-content-type-options", b"nosniff"), (b"x-frame-options", b"DENY")]
                if scope["path"] in {"/", "/docs"}:
                    item["headers"].append((b"content-security-policy", b"default-src 'self'; object-src 'none'; frame-ancestors 'none'"))
            await send(item)

        await self.app(scope, capped_receive, secured_send)


class RateLimit:
    """Small in-process request limiter; deployments should also limit at the proxy."""
    def __init__(self, app: Any, limit: int = 240, window: int = 60) -> None:
        self.app, self.limit, self.window = app, limit, window
        if limit < 1 or window < 1:
            raise ValueError("Rate-limit settings must be positive.")
        self.hits: OrderedDict[str, deque[float]] = OrderedDict()

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        now = time.monotonic()
        peer = scope.get("client") or ("unknown", 0)
        if peer[0] not in self.hits and len(self.hits) >= 2048:
            self.hits.popitem(last=False)
        bucket = self.hits.setdefault(peer[0], deque())
        self.hits.move_to_end(peer[0])
        while bucket and bucket[0] <= now - self.window:
            bucket.popleft()
        if len(bucket) >= self.limit:
            await JSONResponse({"detail": "rate_limit"}, status_code=429,
                               headers={"retry-after": str(self.window)})(scope, receive, send)
            return
        bucket.append(now)
        await self.app(scope, receive, send)


class BrowserOrigin:
    """Reject cross-origin browser mutations while permitting local API clients."""

    def __init__(self, app: Any, allowed: frozenset[str]) -> None:
        self.app, self.allowed = app, allowed

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") == "http" and scope["method"] in {"POST", "PUT", "PATCH", "DELETE"}:
            headers = dict(scope.get("headers", []))
            origin = headers.get(b"origin")
            host = headers.get(b"host", b"").decode("latin-1")
            same_origin = f"{scope.get('scheme', 'http')}://{host}"
            if origin is not None and origin.decode("latin-1") not in self.allowed | {same_origin}:
                await JSONResponse({"detail": "origin_denied"}, status_code=403)(scope, receive, send)
                return
        await self.app(scope, receive, send)


def _token(header: str | None) -> str:
    if header is None or not header.startswith("Bearer ") or not 20 <= len(header) <= 2048:
        raise HTTPException(401, "Local session required")
    return header.removeprefix("Bearer ")


def _cursor(value: str | None) -> tuple[str, str]:
    try:
        return cursor_decode(value)
    except ValueError as error:
        raise HTTPException(400, "invalid_cursor") from error


def create_app(settings: Settings | None = None, research_config: ResearchConfig | None = None,
               graph: GraphDB | None = None) -> FastAPI:
    """Create the workspace API with an isolated store for each application."""
    isolated = settings is not None and "XEYE_PUBLIC_DIR" not in os.environ
    settings = settings or Settings.from_env()
    store = Store(settings)
    vault = Vault(store)
    public = PublicDB(research_config or ResearchConfig.env(settings.root.parent / "public-research" if isolated else None))
    graph = graph or (GraphDB(settings.root / "phase5-graph.sqlite3") if isolated else GraphDB.configured(settings.root))

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        await run_in_threadpool(store.initialize)
        await run_in_threadpool(public.initialize)
        await run_in_threadpool(graph.initialize)
        yield

    api = FastAPI(title="X-Eye", version="7.0.0", lifespan=lifespan, docs_url=None, redoc_url=None)
    api.add_middleware(LimitBody, maximum=min(settings.max_request_bytes, settings.max_upload * settings.max_files) + 65_536)
    api.add_middleware(RateLimit, limit=int(os.getenv("XEYE_RATE_LIMIT", "240")))
    origins = os.getenv("XEYE_ALLOWED_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000")
    api.add_middleware(BrowserOrigin, allowed=frozenset(value.strip() for value in origins.split(",") if value.strip()))
    api.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    def principal(authorization: Annotated[str | None, Header()] = None) -> Actor:
        who = authenticate(store, _token(authorization))
        if who is None:
            raise HTTPException(401, "Invalid or expired session")
        return who

    Current = Depends(principal)

    @api.exception_handler(AccessDenied)
    async def denied(request: Request, error: AccessDenied) -> JSONResponse:
        return JSONResponse({"detail": "Case or resource unavailable"}, status_code=404)

    @api.exception_handler(EvidenceError)
    async def evidence_rejected(request: Request, error: EvidenceError) -> JSONResponse:
        code = str(error)
        status = 413 if code == "size_limit" else 409 if code.startswith(("vault_", "integrity_", "case_archived")) else 400
        return JSONResponse({"detail": code}, status_code=status)

    @api.get("/", include_in_schema=False)
    def home() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    @api.get("/docs", include_in_schema=False)
    def docs() -> FileResponse:
        return FileResponse(STATIC / "docs.html")

    @api.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": "7.0.0", "mode": "offline"}

    @api.get("/api/workspace/data-models")
    def data_models(actor: Actor = Current) -> dict:
        return workspace_inventory(store, public, show_paths=actor.admin)

    @api.post("/api/session")
    def create_session(request: Credentials) -> dict[str, Any]:
        result = login(store, request.username, request.password, request.code)
        if result is None:
            raise HTTPException(401, "Invalid local credentials")
        token, actor = result
        return {"token": token, "username": actor.username, "admin": actor.admin, "role": actor.role}

    @api.delete("/api/session", status_code=204)
    def end_session(authorization: Annotated[str | None, Header()] = None, actor: Actor = Current) -> Response:
        logout(store, actor, _token(authorization))
        return Response(status_code=204)

    @api.post("/api/cases", status_code=201)
    @api.post("/api/cases/manual", status_code=201, include_in_schema=False)
    def create_case(request: CaseInput, actor: Actor = Current) -> dict[str, Any]:
        if actor.role == "Viewer":
            raise AccessDenied()
        title = request.title.strip()
        if len(title) < 2:
            raise HTTPException(422, "Case title must contain at least two characters")
        case_id = uid()
        with store.connect(write=True) as db:
            db.execute("INSERT INTO cases(id,title,notes,created_at) VALUES(?,?,?,?)",
                       (case_id, title, request.notes, utcnow()))
            db.execute("INSERT INTO memberships VALUES(?,?,'custodian')", (case_id, actor.id))
            audit(db, actor.id, "case.created", case_id=case_id)
        return {"id": case_id, "title": title, "role": "custodian"}

    @api.get("/api/cases")
    def cases(q: str = Query(default="", max_length=120), after: str = Query(default="", max_length=80),
              limit: PageSize = 50, actor: Actor = Current) -> dict[str, Any]:
        with store.connect() as db:
            rows = db.execute(
                """SELECT c.id,c.title,c.created_at,c.archived,
                          CASE WHEN ? THEN 'custodian' ELSE m.role END AS role
                   FROM cases c LEFT JOIN memberships m ON m.case_id=c.id AND m.user_id=?
                   WHERE (? OR m.role IS NOT NULL) AND c.id>? AND instr(lower(c.title),lower(?))>0
                   ORDER BY c.id LIMIT ?""", (actor.admin, actor.id, actor.admin, after, q, limit + 1),
            ).fetchall()
        return {"items": [dict(row) for row in rows[:limit]],
                "next_cursor": rows[limit - 1]["id"] if len(rows) > limit else None}

    @api.get("/api/cases/{case_id}")
    def case_detail(case_id: str, actor: Actor = Current) -> dict[str, Any]:
        with store.connect() as db:
            row = dict(require_case(db, actor, case_id))
        if actor.admin:
            row["role"] = "custodian"
        if row["role"] == "reviewer":
            row["notes"] = ""
        return row

    @api.put("/api/cases/{case_id}/members")
    def grant(case_id: str, request: MembershipInput, actor: Actor = Current) -> dict[str, str]:
        with store.connect(write=True) as db:
            require_case(db, actor, case_id, "custodian")
            user = db.execute("SELECT id FROM users WHERE username=?", (request.username.strip().casefold(),)).fetchone()
            if user is None:
                raise HTTPException(404, "Local user not found")
            if user["id"] == actor.id and request.role != "custodian":
                raise HTTPException(409, "A custodian cannot demote their own case membership")
            db.execute("""INSERT INTO memberships VALUES(?,?,?) ON CONFLICT(case_id,user_id)
                          DO UPDATE SET role=excluded.role""", (case_id, user["id"], request.role))
            audit(db, actor.id, "case.membership_set", case_id=case_id, details={"user": user["id"], "role": request.role})
        return {"role": request.role}

    @api.delete("/api/cases/{case_id}", status_code=204)
    def archive(case_id: str, actor: Actor = Current) -> Response:
        with store.connect(write=True) as db:
            case = require_case(db, actor, case_id, "custodian")
            if not case["archived"]:
                db.execute("UPDATE cases SET archived=1 WHERE id=?", (case_id,))
                audit(db, actor.id, "case.archived", case_id=case_id)
        return Response(status_code=204)

    def submit_batch(case_id: str, actor: Actor, uploads: list[UploadFile]) -> dict[str, Any]:
        batch_id = uid()
        with store.connect(write=True) as db:
            if require_case(db, actor, case_id, "investigator")["archived"]:
                raise EvidenceError("case_archived")
            db.execute("INSERT INTO batches VALUES(?,?,?,?)", (batch_id, case_id, actor.id, utcnow()))
            audit(db, actor.id, "batch.created", case_id=case_id, details={"batch_id": batch_id, "files": len(uploads)})
        results = []
        ordered = sorted(enumerate(uploads), key=lambda item: Path(item[1].filename or "").suffix.lower()
                         in {".001", ".e01", ".ex01"})
        for index, upload in ordered:
            filename = upload.filename or "evidence"
            try:
                result = vault.ingest(upload.file, filename, case_id, actor, batch_id=batch_id, ordinal=index)
            except (EvidenceError, OSError, sqlite3.Error) as error:
                code = str(error) if isinstance(error, EvidenceError) else "ingest_io_error"
                with store.connect(write=True) as db:
                    db.execute("INSERT INTO batch_items VALUES(?,?,?,NULL,NULL,?)", (batch_id, index, filename[:240], code))
                    audit(db, actor.id, "evidence.ingest_rejected", case_id=case_id, details={"code": code, "batch_id": batch_id})
                result = {"error_code": code}
            results.append({"ordinal": index, **result})
        return {"batch_id": batch_id, "items": sorted(results, key=lambda item: item["ordinal"])}

    async def _uploads(request: Request, actor: Actor, case_id: str | None, single: bool) -> dict[str, Any]:
        if request.headers.get("content-type", "").split(";", 1)[0].lower() != "multipart/form-data":
            raise HTTPException(415, "multipart/form-data required")
        try:
            async with request.form(max_files=1 if single else settings.max_files, max_fields=4, max_part_size=8192) as form:
                uploads = [item for name, item in form.multi_items()
                           if name in ({"file"} if single else {"files"}) and isinstance(item, UploadFile)]
                if not uploads:
                    raise HTTPException(400, "Evidence file required")
                if case_id is None:
                    case_id = str(form.get("case_id", "")).strip()
                if not case_id:
                    raise HTTPException(422, "Choose a case before uploading evidence")
                if single:
                    return await run_in_threadpool(vault.ingest, uploads[0].file,
                                                   uploads[0].filename or "evidence", case_id, actor)
                return await run_in_threadpool(submit_batch, case_id, actor, uploads)
        except HTTPException as error:
            if error.detail == "request_size_limit":
                raise HTTPException(413, "request_size_limit") from error
            raise

    @api.post("/api/cases/{case_id}/evidence", status_code=202)
    async def upload(case_id: str, request: Request, actor: Actor = Current) -> dict[str, Any]:
        return await _uploads(request, actor, case_id, True)

    @api.post("/api/cases/evidence", status_code=202, include_in_schema=False)
    async def upload_legacy_route(request: Request, actor: Actor = Current) -> dict[str, Any]:
        return await _uploads(request, actor, None, True)

    @api.post("/api/cases/{case_id}/batches", status_code=202)
    async def upload_batch(case_id: str, request: Request, actor: Actor = Current) -> dict[str, Any]:
        return await _uploads(request, actor, case_id, False)

    @api.get("/api/batches/{batch_id}")
    def batch(batch_id: str, actor: Actor = Current) -> dict[str, Any]:
        with store.connect() as db:
            row = db.execute("SELECT * FROM batches WHERE id=?", (batch_id,)).fetchone()
            if row is None:
                raise AccessDenied()
            require_case(db, actor, row["case_id"])
            items = [dict(item) for item in db.execute(
                """SELECT i.*,j.status,j.progress,j.attempt,j.warnings,j.error_code AS job_error
                   FROM batch_items i LEFT JOIN jobs j ON j.id=i.job_id
                   WHERE i.batch_id=? ORDER BY ordinal""", (batch_id,),
            )]
        for item in items:
            item["warnings"] = json.loads(item["warnings"] or "[]")
            if item["status"] is None:
                item["status"], item["progress"] = "rejected", 100
        progress = sum(item["progress"] for item in items) // max(1, len(items))
        return {"id": batch_id, "progress": progress, "items": items}

    @api.get("/api/cases/{case_id}/evidence")
    def evidence_list(case_id: str, after: str = Query(default="", max_length=80),
                      limit: PageSize = 50, actor: Actor = Current) -> dict[str, Any]:
        with store.connect() as db:
            require_case(db, actor, case_id)
            rows = db.execute(
                """SELECT e.id,e.filename,e.created_at,e.sha256,b.md5,b.byte_count,e.duplicate_of,j.id AS job_id,
                          j.status,j.progress,j.media_bytes_read,j.media_bytes_total,j.error_code,j.warnings
                   FROM evidence e JOIN blobs b ON b.sha256=e.sha256
                   LEFT JOIN jobs j ON j.id=(SELECT id FROM jobs WHERE evidence_id=e.id ORDER BY created_at DESC,id DESC LIMIT 1)
                   WHERE e.case_id=? AND e.id>? ORDER BY e.id LIMIT ?""", (case_id, after, limit + 1),
            ).fetchall()
        return {"items": [{**dict(row), "warnings": json.loads(row["warnings"] or "[]")} for row in rows[:limit]],
                "next_cursor": rows[limit - 1]["id"] if len(rows) > limit else None}

    @api.get("/api/jobs/{job_id}")
    def job_detail(job_id: str, actor: Actor = Current) -> dict[str, Any]:
        with store.connect() as db:
            row = db.execute("""SELECT j.*,e.case_id FROM jobs j JOIN evidence e ON e.id=j.evidence_id
                                WHERE j.id=?""", (job_id,)).fetchone()
            if row is None:
                raise AccessDenied()
            require_case(db, actor, row["case_id"])
        return job_view(row)

    @api.post("/api/evidence/{evidence_id}/runs", status_code=202)
    def rerun(evidence_id: str, actor: Actor = Current) -> dict[str, str]:
        with store.connect(write=True) as db:
            row = db.execute("""SELECT e.*,b.md5 FROM evidence e JOIN blobs b ON b.sha256=e.sha256
                                WHERE e.id=?""", (evidence_id,)).fetchone()
            if row is None:
                raise AccessDenied()
            if require_case(db, actor, row["case_id"], "investigator")["archived"]:
                raise EvidenceError("case_archived")
            if db.execute("SELECT 1 FROM jobs WHERE evidence_id=? AND status IN ('queued','running','retry')",
                          (evidence_id,)).fetchone():
                raise HTTPException(409, "An analysis is already active")
            job_id = enqueue(db, evidence_id, actor.id, settings.max_attempts)
            audit(db, actor.id, "analysis.requested", case_id=row["case_id"], evidence_id=evidence_id,
                  sha256=row["sha256"], md5=row["md5"], details={"job_id": job_id})
        return {"job_id": job_id}

    @api.post("/api/evidence/{evidence_id}/archive-password")
    async def archive_password(evidence_id: str, request: Request, actor: Actor = Current) -> dict[str, str]:
        raw = bytearray()
        async for chunk in request.stream():
            if len(raw) + len(chunk) > 4096:
                raise HTTPException(422, "Invalid archive password")
            raw.extend(chunk)
        try:
            body = json.loads(raw)
            password = body["password"]
            if not isinstance(password, str) or not 1 <= len(password) <= 1024:
                raise ValueError
            password.encode("utf-8")
        except (KeyError, TypeError, ValueError):
            raise HTTPException(422, "Invalid archive password") from None

        def run() -> dict[str, str]:
            worker = Worker(store)
            with store.connect(write=True) as db:
                row = db.execute("SELECT case_id FROM evidence WHERE id=?", (evidence_id,)).fetchone()
                if row is None:
                    raise AccessDenied()
                if require_case(db, actor, row["case_id"], "investigator")["archived"]:
                    raise EvidenceError("case_archived")
                if db.execute("SELECT 1 FROM jobs WHERE evidence_id=? AND status IN ('queued','running','retry')",
                              (evidence_id,)).fetchone():
                    raise HTTPException(409, "An analysis is already active")
                if not db.execute("SELECT 1 FROM artifacts WHERE source_evidence_id=? AND type='encrypted_archive'",
                                  (evidence_id,)).fetchone():
                    raise HTTPException(409, "No encrypted archive was found in this evidence")
                job_id = enqueue(db, evidence_id, actor.id, 1)
                job = worker.start(db, job_id)
            worker.process_job(job, password)
            with store.connect() as db:
                result = db.execute("SELECT status FROM jobs WHERE id=?", (job_id,)).fetchone()
                locked = db.execute("SELECT 1 FROM artifacts WHERE job_id=? AND type='encrypted_archive'",
                                    (job_id,)).fetchone() is not None
            return {"job_id": job_id, "status": result["status"], "archive_status": "locked" if locked else "complete"}

        return await run_in_threadpool(run)

    @api.get("/api/evidence/{evidence_id}/download")
    def download(evidence_id: str, actor: Actor = Current) -> FileResponse:
        with store.connect() as db:
            row = db.execute("""SELECT e.*,b.md5,b.byte_count FROM evidence e JOIN blobs b ON b.sha256=e.sha256
                                WHERE e.id=?""", (evidence_id,)).fetchone()
            if row is None:
                raise AccessDenied()
            require_case(db, actor, row["case_id"], "investigator")
        temporary = tempfile.TemporaryDirectory(dir=settings.root / "scratch")
        copy = Path(temporary.name) / "download"
        try:
            vault.verified_copy(row, copy, actor.id, purpose="download")
        except BaseException:
            temporary.cleanup()
            raise
        return FileResponse(copy, filename=row["filename"], media_type="application/octet-stream",
                            background=BackgroundTask(temporary.cleanup))

    def read_findings(
        case_id: str, actor: Actor, order: str, after: str | None, limit: int,
        kind: str | None = None, run_id: str | None = None,
    ) -> dict[str, Any]:
        with store.connect() as db:
            case = require_case(db, actor, case_id)
            return artifacts_page(db, case_id, order=order, cursor=_cursor(after), limit=limit, kind=kind,
                                  redact=not actor.admin and case["role"] == "reviewer", run_id=run_id)

    @api.get("/api/cases/{case_id}/artifacts")
    def findings(case_id: str, cursor: str | None = None, limit: PageSize = 50,
                 type: str | None = Query(default=None, max_length=50), run_id: str | None = None,
                 actor: Actor = Current) -> dict[str, Any]:
        return read_findings(case_id, actor, "artifacts", cursor, limit, type, run_id)

    @api.get("/api/cases/{case_id}/timeline")
    def timeline(case_id: str, cursor: str | None = None, limit: PageSize = 50,
                 actor: Actor = Current) -> dict[str, Any]:
        return read_findings(case_id, actor, "timeline", cursor, limit)

    @api.get("/api/cases/{case_id}/windows-events.{format}")
    def windows_events(case_id: str, format: Literal["json", "csv"], cursor: str | None = None,
                       limit: PageSize = 50, actor: Actor = Current) -> Response:
        with store.connect(write=True) as db:
            require_case(db, actor, case_id, "investigator")
            page = artifacts_page(db, case_id, order="artifacts", cursor=_cursor(cursor), limit=limit,
                                  kind="windows_event", redact=False)
            audit(db, actor.id, "windows_events.exported", case_id=case_id,
                  details={"format": format, "records": len(page["items"])})
        for item in page["items"]:
            item["event"] = json.loads(item.pop("value"))
            item.pop("normalized_value")
        if format == "json":
            return JSONResponse(page)
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        fields = ("id", "timestamp", "original_timezone", "source_evidence_id", "sha256", "md5",
                  "location", "extraction_method", "processor_version", "event")
        writer.writerow(fields)
        for item in page["items"]:
            writer.writerow([canonical(item[key]) if isinstance(item[key], dict) else item[key] for key in fields])
        headers = {"Content-Disposition": 'attachment; filename="windows-events.csv"'}
        if page["next_cursor"]:
            headers["X-Next-Cursor"] = page["next_cursor"]
        return Response(buffer.getvalue(), media_type="text/csv", headers=headers)

    @api.get("/api/cases/{case_id}/custody")
    def custody(case_id: str, after: int = Query(default=0, ge=0), limit: PageSize = 50,
                actor: Actor = Current) -> dict[str, Any]:
        with store.connect() as db:
            require_case(db, actor, case_id, "custodian")
            rows = db.execute("""SELECT a.*,u.username AS actor FROM audit a LEFT JOIN users u ON u.id=a.actor_id
                                 WHERE a.case_id=? AND a.seq>? ORDER BY a.seq LIMIT ?""",
                              (case_id, after, limit + 1)).fetchall()
        return {"items": [{**dict(row), "details": json.loads(row["details"])} for row in rows[:limit]],
                "next_cursor": rows[limit - 1]["seq"] if len(rows) > limit else None}

    api.include_router(analysis_router(store, principal))
    api.include_router(research_router(store, public, principal))
    api.include_router(graph_router(store, graph, principal))
    api.include_router(collaboration_router(store, graph, public, principal))
    api.add_middleware(PrivacyMiddleware, store=store)
    api.mount("/static", StaticFiles(directory=STATIC), name="static")
    return api


app = create_app()
