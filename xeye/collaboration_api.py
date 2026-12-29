"""Case lifecycle, reports, dashboard, collaboration and audit endpoints."""
from __future__ import annotations
import hashlib
import csv
import io
import json
import sqlite3
import zipfile
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
import pyotp
from cryptography.fernet import Fernet
from .auth import Actor, AccessDenied, add_user, require_case
from .security import ROLES, secret, password_valid, totp_check
from .store import Store,audit,canonical,uid,utcnow,verify_ledger
from .collaboration import snapshot,mask,permitted_case,transfer
from .case_packages import export_package,import_package
from .reporting import render,stix_export
from xeye_graph.queries import GraphView, Filters


class Account(BaseModel):
    username: str=Field(min_length=1,max_length=64)
    password: str=Field(min_length=12,max_length=256)
    role: Literal["Admin","Lead Investigator","Analyst","Viewer"]="Analyst"


class Change(BaseModel):
    version: int=Field(ge=1)
    status: Literal["open","in_progress","review","closed"]="open"
    priority: Literal["low","normal","high","critical"]="normal"
    assignee: str | None=None
    tags: list[str]=Field(default_factory=list,max_length=30)


class Note(BaseModel):
    body: str=Field(min_length=1,max_length=20000)


class Member(BaseModel):
    username: str
    role: Literal["Lead Investigator","Analyst","Viewer"]


class Transfer(BaseModel):
    target: str
    evidence: list[str]=Field(min_length=1,max_length=200)


class Split(BaseModel):
    title: str=Field(min_length=2,max_length=160)
    evidence: list[str]=Field(min_length=1,max_length=200)


class Signoff(BaseModel):
    snapshot_sha256: str=Field(pattern="^[a-f0-9]{64}$")
    statement: str=Field(min_length=10,max_length=2000)


class TOTP(BaseModel):
    password: str
    code: str=""


def router(store: Store,graph,public,principal) -> APIRouter:
    """Mount Phase 6 routes behind local session authentication."""
    api=APIRouter(prefix="/api/workspace")
    current=Depends(principal)

    def require_admin(actor):
        if not actor.admin:
            raise AccessDenied()

    def reveal(actor):
        if actor.role not in {"Admin","Lead Investigator"}:
            raise AccessDenied()

    def capture(actor,case_id):
        try:
            return snapshot(store,actor,case_id)
        except ValueError as error:
            raise HTTPException(409,str(error)) from error

    def graph_for(actor,case_id):
        with store.connect() as db:
            scope=None if actor.admin else {row[0] for row in db.execute("SELECT case_id FROM memberships WHERE user_id=?",(actor.id,))}
        return GraphView(graph,scope).page(Filters(focus=case_id),limit=70)

    @api.get("/me")
    def me(actor:Actor=current):
        with store.connect() as db:
            row=db.execute("SELECT role,totp_enabled FROM user_security WHERE user_id=?",(actor.id,)).fetchone()
        return {"id":actor.id,"username":actor.username,**dict(row)}

    @api.post("/accounts",status_code=201)
    def account(body:Account,actor:Actor=current):
        require_admin(actor)
        try:
            user=add_user(store,body.username,body.password,body.role=="Admin")
        except (ValueError,sqlite3.IntegrityError) as error:
            raise HTTPException(409,"Account could not be created.") from error
        with store.connect(write=True) as db:
            db.execute("UPDATE user_security SET role=? WHERE user_id=?",(body.role,user.id))
            audit(db,actor.id,"account.role_assigned",details={"user":user.id,"role":body.role})
        return {"id":user.id,"role":body.role}

    @api.get("/accounts")
    def accounts(actor:Actor=current):
        require_admin(actor)
        with store.connect() as db:
            return {"items":[dict(row) for row in db.execute("SELECT u.id,u.username,r.role FROM users u JOIN user_security r ON r.user_id=u.id ORDER BY u.username")]}

    @api.post("/totp/enroll")
    def enroll(body:TOTP,actor:Actor=current):
        key=secret(store,"totp")
        with store.connect(write=True) as db:
            user=db.execute("SELECT password_hash FROM users WHERE id=?",(actor.id,)).fetchone()
            security=db.execute("SELECT * FROM user_security WHERE user_id=?",(actor.id,)).fetchone()
            if not password_valid(user["password_hash"],body.password) or security["totp_enabled"]:
                raise HTTPException(409,"Enrollment unavailable.")
            value=pyotp.random_base32()
            db.execute("UPDATE user_security SET totp_secret=? WHERE user_id=?",(Fernet(key.encode()).encrypt(value.encode()).decode(),actor.id))
            audit(db,actor.id,"totp.enrollment_started")
        return {"secret":value,"uri":pyotp.TOTP(value).provisioning_uri(actor.username,issuer_name="X-Eye")}

    @api.post("/totp/confirm")
    def confirm(body:TOTP,actor:Actor=current):
        key=secret(store,"totp")
        with store.connect(write=True) as db:
            user=db.execute("SELECT password_hash FROM users WHERE id=?",(actor.id,)).fetchone()
            row=db.execute("SELECT * FROM user_security WHERE user_id=?",(actor.id,)).fetchone()
            if not password_valid(user["password_hash"],body.password) or not row["totp_secret"]:
                raise HTTPException(400,"Enrollment unavailable.")
            pending={**dict(row),"totp_enabled":1}
            if not totp_check(db,pending,body.code,key):
                raise HTTPException(400,"Invalid code.")
            db.execute("UPDATE user_security SET totp_enabled=1 WHERE user_id=?",(actor.id,))
            db.execute("DELETE FROM sessions WHERE user_id=?",(actor.id,))
            audit(db,actor.id,"totp.enabled")
        return {"enabled":True,"message":"Sign in again with a fresh TOTP code."}

    @api.patch("/cases/{case_id}")
    def update(case_id:str,body:Change,actor:Actor=current):
        with store.connect(write=True) as db:
            permitted_case(db,actor,case_id,True)
            if body.assignee and not db.execute("SELECT 1 FROM memberships WHERE case_id=? AND user_id=?",(case_id,body.assignee)).fetchone():
                raise HTTPException(422,"Assignee must have case access.")
            if any(not tag.strip() or len(tag)>60 for tag in body.tags):
                raise HTTPException(422,"Tags must contain 1 to 60 characters.")
            result=db.execute("""UPDATE case_details SET status=?,priority=?,assignee=?,tags=?,version=version+1
                                WHERE case_id=? AND version=?""",(body.status,body.priority,body.assignee,canonical(sorted(set(body.tags))),case_id,body.version))
            if not result.rowcount:
                raise HTTPException(409,"Case changed. Refresh before saving.")
            audit(db,actor.id,"case.updated",case_id=case_id,details=body.model_dump())
        return {"version":body.version+1}

    @api.get("/cases/{case_id}")
    def detail(case_id:str,actor:Actor=current):
        with store.connect() as db:
            case=dict(permitted_case(db,actor,case_id))
            meta=dict(db.execute("SELECT * FROM case_details WHERE case_id=?",(case_id,)).fetchone())
            notes=[dict(row) for row in db.execute("SELECT * FROM case_notes WHERE case_id=? ORDER BY created_at,id",(case_id,))]
            members=[dict(row) for row in db.execute("SELECT m.*,u.username FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.case_id=?",(case_id,))]
        return {"case":case,"details":meta,"notes":notes,"members":members}

    @api.put("/cases/{case_id}/members")
    def members(case_id:str,body:Member,actor:Actor=current):
        role={"Lead Investigator":"custodian","Analyst":"investigator","Viewer":"reviewer"}[body.role]
        with store.connect(write=True) as db:
            permitted_case(db,actor,case_id,True)
            row=db.execute("SELECT id FROM users WHERE username=?",(body.username.strip().casefold(),)).fetchone()
            if not row:
                raise HTTPException(404,"User unavailable.")
            if row["id"]==actor.id and role!="custodian":
                raise HTTPException(409,"Keep an active lead investigator.")
            db.execute("INSERT INTO memberships VALUES(?,?,?) ON CONFLICT(case_id,user_id) DO UPDATE SET role=excluded.role",(case_id,row["id"],role))
            audit(db,actor.id,"case.membership_set",case_id=case_id,details={"user":row["id"],"role":body.role})
        return {"role":body.role}

    @api.post("/cases/{case_id}/notes",status_code=201)
    def note(case_id:str,body:Note,actor:Actor=current):
        identity=uid()
        with store.connect(write=True) as db:
            require_case(db,actor,case_id,"investigator")
            db.execute("INSERT INTO case_notes VALUES(?,?,?,?,?)",(identity,case_id,actor.id,body.body,utcnow()))
            audit(db,actor.id,"case.note_added",case_id=case_id,details={"note":identity})
        return {"id":identity}

    @api.post("/cases/{case_id}/merge")
    def merge(case_id:str,body:Transfer,actor:Actor=current):
        try:
            result=transfer(store,actor,case_id,body.target,body.evidence,"merged")
        except ValueError as error:
            raise HTTPException(409,str(error)) from error
        return {"target":body.target,"receipts":result}

    @api.post("/cases/{case_id}/split",status_code=201)
    def split(case_id:str,body:Split,actor:Actor=current):
        with store.connect(write=True) as db:
            permitted_case(db,actor,case_id,True)
            for identity in body.evidence:
                if not db.execute("SELECT 1 FROM evidence WHERE id=? AND case_id=?",(identity,case_id)).fetchone():
                    raise AccessDenied()
            target=hashlib.sha256(canonical((case_id,actor.id,body.title,sorted(set(body.evidence)))).encode()).hexdigest()[:32]
            db.execute("INSERT INTO cases(id,title,notes,created_at) VALUES(?,?,?,?) ON CONFLICT(id) DO NOTHING",(target,body.title,"Split from "+case_id,utcnow()))
            db.execute("INSERT INTO memberships VALUES(?,?,'custodian') ON CONFLICT DO NOTHING",(target,actor.id))
            audit(db,actor.id,"case.split_started",case_id=target,details={"source":case_id})
        return {"case_id":target,"receipts":transfer(store,actor,case_id,target,body.evidence,"split")}

    @api.get("/cases/{case_id}/snapshot")
    def digest(case_id:str,actor:Actor=current):
        data=capture(actor,case_id)
        return {"snapshot_sha256":data["snapshot_sha256"],"audit_head":data["audit_head"]}

    @api.post("/cases/{case_id}/signoff",status_code=201)
    def signoff(case_id:str,body:Signoff,actor:Actor=current):
        with store.connect() as db:
            permitted_case(db,actor,case_id,True)
        data=capture(actor,case_id)
        if data["snapshot_sha256"]!=body.snapshot_sha256:
            raise HTTPException(409,"Snapshot changed.")
        identity=uid()
        with store.connect(write=True) as db:
            db.execute("INSERT INTO report_signoffs VALUES(?,?,?,?,?,?)",(identity,case_id,body.snapshot_sha256,actor.id,body.statement,utcnow()))
            audit(db,actor.id,"report.signed",case_id=case_id,details=body.model_dump())
        return {"id":identity}

    @api.get("/cases/{case_id}/report/{format}")
    def report(case_id:str,format:Literal["pdf","docx"],appendix:bool=True,actor:Actor=current):
        data=capture(actor,case_id)
        relationship=graph_for(actor,case_id)
        if actor.role not in {"Admin","Lead Investigator"}:
            data=mask(data)
            relationship=mask(relationship)
        body=render(data,relationship,format,appendix=appendix)
        with store.connect(write=True) as db:
            audit(db,actor.id,"report.exported",case_id=case_id,details={"format":format,"snapshot":data["snapshot_sha256"],"pii_visible":actor.role in {"Admin","Lead Investigator"}})
        media="application/pdf" if format=="pdf" else "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        return Response(body,media_type=media,headers={"Content-Disposition":f'attachment; filename="case-{case_id}.{format}"'})

    @api.get("/cases/{case_id}/export/{format}")
    def export(case_id:str,format:Literal["json","csv","stix","package"],actor:Actor=current):
        if format in {"package","stix"}:
            reveal(actor)
        data=capture(actor,case_id)
        if format not in {"package","stix"} and actor.role not in {"Admin","Lead Investigator"}:
            data=mask(data)
        if format=="package":
            try:
                payload=export_package(store,data)
            except ValueError as error:
                raise HTTPException(409,str(error)) from error
            media="application/zip"
        elif format=="stix":
            payload=stix_export(data).encode()
            media="application/stix+json"
        elif format=="csv":
            stream=io.StringIO()
            writer=csv.DictWriter(stream,fieldnames=list(data["artifacts"][0]) if data["artifacts"] else ["id","type","value"])
            writer.writeheader()
            writer.writerows(data["artifacts"])
            payload=stream.getvalue().encode("utf-8-sig")
            media="text/csv"
        else:
            payload=canonical(data).encode()
            media="application/json"
        with store.connect(write=True) as db:
            audit(db,actor.id,"case.exported",case_id=case_id,details={"format":format,"snapshot":data["snapshot_sha256"]})
        return Response(payload,media_type=media,headers={"Content-Disposition":f'attachment; filename="case-{case_id}.{format}"'})

    @api.post("/import",status_code=201)
    async def ingest(request:Request,actor:Actor=current):
        reveal(actor)
        payload=await request.body()
        if len(payload)>128*1024*1024:
            raise HTTPException(413,"Package size limit.")
        try:
            return import_package(store,actor,payload)
        except (ValueError,KeyError,TypeError,zipfile.BadZipFile) as error:
            raise HTTPException(422,"Invalid case package.") from error

    @api.get("/audit")
    def events(case_id:str,q:str="",after:int=0,actor:Actor=current):
        with store.connect() as db:
            permitted_case(db,actor,case_id)
            rows=db.execute("SELECT * FROM audit WHERE case_id=? AND seq>? AND instr(lower(action),lower(?))>0 ORDER BY seq LIMIT 100",(case_id,after,q[:120])).fetchall()
        return {"items":[dict(row) for row in rows],"next":rows[-1]["seq"] if len(rows)==100 else None}

    @api.get("/audit/verify")
    def verify(actor:Actor=current):
        require_admin(actor)
        with store.connect() as db:
            count,head=verify_ledger(db)
        return {"valid":True,"entries":count,"head":head}

    @api.get("/dashboard")
    def dashboard(actor:Actor=current):
        with store.connect() as db:
            ids=[row[0] for row in db.execute("SELECT id FROM cases WHERE ? OR id IN (SELECT case_id FROM memberships WHERE user_id=?)",(actor.admin,actor.id))]
            scope=canonical(ids)
            cases=[dict(row) for row in db.execute("SELECT c.id,c.title,d.* FROM cases c JOIN case_details d ON d.case_id=c.id WHERE c.id IN (SELECT value FROM json_each(?)) AND c.archived=0 ORDER BY c.created_at DESC LIMIT 100",(scope,))]
            jobs=[dict(row) for row in db.execute("SELECT j.id,e.case_id,j.status,j.progress,j.error_code FROM jobs j JOIN evidence e ON e.id=j.evidence_id WHERE e.case_id IN (SELECT value FROM json_each(?)) AND j.status IN ('queued','running','retry','failed') ORDER BY j.created_at DESC LIMIT 50",(scope,))]
            indicators=[dict(row) for row in db.execute("SELECT type,normalized_value,COUNT(*) AS frequency FROM artifacts WHERE case_id IN (SELECT value FROM json_each(?)) AND type IN ('ipv4','ipv6','domain','sha256','email') GROUP BY type,normalized_value ORDER BY frequency DESC LIMIT 20",(scope,))]
            alerts=[dict(row) for row in db.execute("SELECT n.*,r.user_id IS NOT NULL AS seen FROM notifications n LEFT JOIN notification_reads r ON r.notification_id=n.id AND r.user_id=? WHERE n.case_id IN (SELECT value FROM json_each(?)) ORDER BY created_at DESC LIMIT 50",(actor.id,scope))]
        references=[row["reference"].split(":",1)[0] for row in alerts]
        visible={row["id"] for row in GraphView(graph,None if actor.admin else set(ids)).export(references)}
        alerts=[row for row in alerts if row["reference"].split(":",1)[0] in visible]
        registry=json.loads((__import__("pathlib").Path(__file__).resolve().parents[1]/"models/registry.json").read_bytes())
        return {"cases":cases,"queue":jobs,"alerts":alerts,"top_indicators":indicators,
                "models":{key:{"version":value["version"],"metrics":value.get("metrics",{})} for key,value in registry["models"].items()},
                "source_health":public.health()}

    @api.post("/alerts/{identity}/read")
    def seen(identity:str,actor:Actor=current):
        with store.connect(write=True) as db:
            row=db.execute("SELECT case_id FROM notifications WHERE id=?",(identity,)).fetchone()
            if not row:
                raise AccessDenied()
            permitted_case(db,actor,row["case_id"])
            db.execute("INSERT INTO notification_reads VALUES(?,?) ON CONFLICT DO NOTHING",(identity,actor.id))
        return {"read":True}

    return api

