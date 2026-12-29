"""Phase 6 end-to-end security, reports, transport and audit acceptance."""
from __future__ import annotations
import io
import json
import re
from pathlib import Path
import pytest
import jwt
import pyotp
from docx import Document
from pypdf import PdfReader
from xeye.auth import add_user
from xeye.security import HASHER
from xeye.worker import Worker
from xeye.store import verify_ledger
from xeye.api import create_app
from xeye_graph.db import GraphDB

def test_reports_exports_import_and_permissions(system,tmp_path):
    client,store,case,users,headers=system
    admin=headers["admin"]
    accounts={}
    for role in ("Lead Investigator","Analyst","Viewer"):
        result=client.post("/api/workspace/accounts",headers=admin,json={
            "username":role.replace(" ","").lower(),"password":"phase6 synthetic password","role":role})
        assert result.status_code==201,result.text
        name=role.replace(" ","").lower()
        login=client.post("/api/session",json={"username":name,"password":"phase6 synthetic password"})
        assert login.status_code==200,login.text
        accounts[role]={"Authorization":"Bearer "+login.json()["token"]}
        assert jwt.get_unverified_header(login.json()["token"])["alg"]=="HS256"
        member=client.put(f"/api/workspace/cases/{case}/members",headers=admin,json={"username":name,"role":role})
        assert member.status_code==200,member.text
    email_quote = "Please review the January expense ledger."
    chat_quote = "I placed the signed schedule in the shared folder."
    upload=client.post(f"/api/cases/{case}/batches",headers=admin,files=[
        ("files", ("sample.txt", b"2026-01-10T14:00:00Z Synthetic exercise. Email examiner@example.org. Contact username=demo_person. Server 185.199.108.153 and relay-demo.net. T1486 country=GB.")),
        ("files", ("ledger.eml", ("From: examiner@example.org\r\nTo: reviewer@example.org\r\n"
                                  "Subject: Expense ledger\r\n\r\n" + email_quote).encode())),
        ("files", ("chat.txt", ("16/01/2026, 14:00 - Jordan: " + chat_quote + "\n").encode())),
    ])
    assert upload.status_code==202,upload.text
    worker = Worker(store)
    while worker.process_one():
        pass
    from xeye_ai.service import AnalysisWorker
    request=client.post(f"/api/cases/{case}/ai",headers=admin,json={"mode":"summary"})
    assert request.status_code==202
    assert AnalysisWorker(store).process_one()
    result = client.get(f"/api/ai/runs/{request.json()['run_id']}", headers=admin).json()["result"]
    assert result["status"] == "complete"
    excerpts = {(item["category"], item["filename"], item["quote"]) for item in result["evidence_highlights"]}
    assert ("Email", "ledger.eml", email_quote) in excerpts
    assert ("Message", "chat.txt", chat_quote) in excerpts
    assert client.post(f"/api/workspace/cases/{case}/notes",headers=accounts["Analyst"],
                       json={"body":"Person Alice Example reviewed examiner@example.org. Evidence contains \x00."}).status_code==201
    assert client.post(f"/api/workspace/cases/{case}/notes",headers=accounts["Viewer"],json={"body":"Forbidden note"}).status_code==404
    for role in ("Analyst","Viewer"):
        response=client.get(f"/api/workspace/cases/{case}",headers=accounts[role])
        assert "Alice Example" not in response.text and "examiner@example.org" not in response.text
        assert client.get(f"/api/workspace/cases/{case}/export/package",headers=accounts[role]).status_code==404
        assert client.post("/api/workspace/accounts",headers=accounts[role],json={"username":"forbidden","password":"forbidden password"}).status_code==404
    metadata=client.get(f"/api/workspace/cases/{case}",headers=admin).json()
    update={"version":metadata["details"]["version"],"status":"review","priority":"high","tags":["synthetic"]}
    assert client.patch(f"/api/workspace/cases/{case}",headers=accounts["Lead Investigator"],json=update).status_code==200
    assert client.patch(f"/api/workspace/cases/{case}",headers=admin,json=update).status_code==409
    digest=client.get(f"/api/workspace/cases/{case}/snapshot",headers=admin).json()["snapshot_sha256"]
    signed=client.post(f"/api/workspace/cases/{case}/signoff",headers=admin,json={"snapshot_sha256":digest,"statement":"Reviewed the synthetic evidence and approve this snapshot."})
    assert signed.status_code==201,signed.text
    for format in ("pdf","docx"):
        report=client.get(f"/api/workspace/cases/{case}/report/{format}",headers=admin)
        assert report.status_code==200,report.text[:1000]
        (tmp_path/("sample."+format)).write_bytes(report.content)
        if format=="pdf":
            document=PdfReader(io.BytesIO(report.content))
            text="\n".join(page.extract_text() for page in document.pages)
        else:
            text="\n".join(p.text for p in Document(io.BytesIO(report.content)).paragraphs)
            assert r"Evidence contains \u0000." in text
        for required in ("Synthetic case", "Case overview", "Technical analysis", "Marked evidence", email_quote,
                         chat_quote, "Evidence inventory","Chain of custody","From Submitted copy",
                         "To Evidence Vault","Timeline","AI-GENERATED","Investigator sign-off",digest):
            assert required in text
        masked=client.get(f"/api/workspace/cases/{case}/report/{format}",headers=accounts["Viewer"])
        assert masked.status_code==200
        if format=="pdf":
            private_text="\n".join(page.extract_text() for page in PdfReader(io.BytesIO(masked.content)).pages)
            assert all(value not in private_text for value in ("examiner@example.org", "Alice Example", email_quote, chat_quote))
    brief=client.get(f"/api/workspace/cases/{case}/report/docx?appendix=false",headers=admin)
    assert brief.status_code==200
    brief_doc=Document(io.BytesIO(brief.content))
    headings={paragraph.text for paragraph in brief_doc.paragraphs if paragraph.style.name.startswith("Heading")}
    assert {"Case overview","Technical analysis","Chain of custody"} <= headings
    assert "Evidence appendix" not in headings and len(brief_doc.inline_shapes)==1
    from unittest.mock import patch
    with patch("socket.socket.connect",side_effect=AssertionError("Network disabled for STIX acceptance")):
        stix=client.get(f"/api/workspace/cases/{case}/export/stix",headers=admin)
    assert stix.status_code==200,stix.text
    from stix2validator import validate_string,ValidationOptions
    assert validate_string(stix.text,ValidationOptions(version="2.1",strict=False)).is_valid
    package=client.get(f"/api/workspace/cases/{case}/export/package",headers=admin)
    assert package.status_code==200
    imported=client.post("/api/workspace/import",headers={**admin,"Content-Type":"application/zip"},content=package.content)
    assert imported.status_code==201,imported.text
    assert imported.json()["case_id"]!=case
    assert client.get(f"/api/workspace/cases/{case}",headers=headers["outside"]).status_code==404
    assert client.get("/api/workspace/dashboard",headers=accounts["Viewer"]).status_code==200
    assert client.get("/api/workspace/audit/verify",headers=admin).json()["valid"]
    with store.connect() as db:
        assert verify_ledger(db)[0]>10
        assert db.execute("SELECT COUNT(*) FROM audit WHERE action='pii.authorized_view'").fetchone()[0]>0
        assert db.execute("SELECT password_hash FROM users WHERE id=?",(users["admin"].id,)).fetchone()[0].startswith("$argon2id")
    # All registered protected API operations reject missing authentication.
    application=create_app(store.settings)
    for path,operations in application.openapi()["paths"].items():
        if not path.startswith("/api/") or path in {"/api/health","/api/session"}:
            continue
        endpoint=re.sub(r"\{[^}]+\}",case,path)
        for method in {key.upper() for key in operations if key in {"get","post","put","patch","delete"}}:
            response=client.request(method,endpoint,json={}) if method in {"POST","PUT","PATCH"} else client.request(method,endpoint)
            assert response.status_code==401,(method,endpoint,response.status_code,response.text)

def test_totp_and_revocation(system):
    client,store,case,users,headers=system
    admin=headers["admin"]
    enrolled=client.post("/api/workspace/totp/enroll",headers=admin,json={"password":"synthetic test password"})
    assert enrolled.status_code==200,enrolled.text
    value=enrolled.json()["secret"]
    code=pyotp.TOTP(value).now()
    confirmed=client.post("/api/workspace/totp/confirm",headers=admin,json={"password":"synthetic test password","code":code})
    assert confirmed.status_code==200
    assert client.get("/api/workspace/me",headers=admin).status_code==401
    assert client.post("/api/session",json={"username":"admin","password":"synthetic test password","code":code}).status_code==401
    with store.connect() as db:
        secret=db.execute("SELECT totp_secret FROM user_security WHERE user_id=?",(users["admin"].id,)).fetchone()[0]
    assert value not in secret


def test_merge_split_retry_and_manifest_rejection(system):
    import zipfile
    client,store,case,users,headers=system
    admin=headers["admin"]
    response=client.post(f"/api/cases/{case}/batches",headers=admin,files={"files":("lineage.txt",b"Synthetic evidence for provenance testing. relay-audit.net")})
    assert response.status_code==202
    assert Worker(store).process_one()
    with store.connect() as db:
        original=dict(db.execute("SELECT * FROM evidence WHERE case_id=?",(case,)).fetchone())
    target=client.post("/api/cases",headers=admin,json={"title":"Merge target"}).json()["id"]
    request={"target":target,"evidence":[original["id"]]}
    first=client.post(f"/api/workspace/cases/{case}/merge",headers=admin,json=request)
    second=client.post(f"/api/workspace/cases/{case}/merge",headers=admin,json=request)
    assert first.status_code==second.status_code==200
    assert first.json()["receipts"]==second.json()["receipts"]
    split_request={"title":"Split target","evidence":[original["id"]]}
    first=client.post(f"/api/workspace/cases/{case}/split",headers=admin,json=split_request)
    second=client.post(f"/api/workspace/cases/{case}/split",headers=admin,json=split_request)
    assert first.status_code==second.status_code==201
    assert first.json()["case_id"]==second.json()["case_id"]
    with store.connect() as db:
        rows=db.execute("SELECT * FROM evidence WHERE sha256=?",(original["sha256"],)).fetchall()
        assert len(rows)==3
        assert db.execute("SELECT COUNT(*) FROM case_lineage").fetchone()[0]==2
        assert verify_ledger(db)[0]>0
    extractor=Worker(store)
    while extractor.process_one():
        pass
    from xeye_graph.worker import Worker as GraphWorker
    from xeye_graph.service import Correlator
    from xeye_research.db import PublicDB
    from xeye_research.config import Config
    correlate=GraphWorker(store,PublicDB(Config(store.settings.root.parent/"public-research")),Correlator(GraphDB.configured(store.settings.root)))
    while correlate.process_one():
        pass
    assert correlate.publish_alerts()>0
    assert correlate.publish_alerts()==0
    package=client.get(f"/api/workspace/cases/{case}/export/package",headers=admin).content
    content=io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(package)) as source, zipfile.ZipFile(content,"w") as target_zip:
        for name in source.namelist():
            target_zip.writestr(name,b"modified" if name=="case.json" else source.read(name))
    with store.connect() as db:
        before=db.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
    result=client.post("/api/workspace/import",headers=admin,content=content.getvalue())
    assert result.status_code==422
    with store.connect() as db:
        assert db.execute("SELECT COUNT(*) FROM cases").fetchone()[0]==before


def test_legacy_password_upgrade_and_jwt_tamper(system):
    import hashlib
    from xeye.auth import login,authenticate,logout
    client,store,case,users,headers=system
    salt=bytes.fromhex("45"*16)
    old=salt.hex()+":"+hashlib.scrypt(b"synthetic test password",salt=salt,n=2**14,r=8,p=1).hex()
    with store.connect(write=True) as db:
        db.execute("UPDATE users SET password_hash=? WHERE id=?",(old,users["outside"].id))
    token,actor=login(store,"outside","synthetic test password")
    assert authenticate(store,token)
    with store.connect() as db:
        assert db.execute("SELECT password_hash FROM users WHERE id=?",(actor.id,)).fetchone()[0].startswith("$argon2id")
    bad=token.rsplit(".",1)[0]+".invalid"
    assert authenticate(store,bad) is None
    logout(store,actor,token)
    assert authenticate(store,token) is None


