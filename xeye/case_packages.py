"""Manifest-verified local case packages with provenance-preserving receipt import."""
from __future__ import annotations
import hashlib
import io
import json
import zipfile
from .auth import Actor
from .store import Store, canonical, uid, utcnow, audit
from .vault import Digests, Vault
from .collaboration import snapshot, permitted_case


def export_package(store: Store, data: dict) -> bytes:
    """Archive exact originals with a manifest covering every payload member."""
    entries={"case.json":canonical(data).encode()}
    sizes={row["sha256"]:row["byte_count"] for row in data["evidence"]}
    if len(sizes)>498 or sum(sizes.values())+len(entries["case.json"])>120*1024*1024:
        raise ValueError("Case exceeds the 120 MiB or 498-original transport limit.")
    vault=Vault(store)
    for row in data["evidence"]:
        expected = Digests(row["sha256"], row["md5"], row["byte_count"])
        with vault.open_original(expected) as handle:
            raw = handle.read(expected.byte_count + 1)
        if hashlib.sha256(raw).hexdigest()!=row["sha256"] or hashlib.md5(raw,usedforsecurity=False).hexdigest()!=row["md5"]:
            raise ValueError("Evidence changed during package creation.")
        entries["evidence/"+row["sha256"]]=raw
    manifest={name:hashlib.sha256(payload).hexdigest() for name,payload in entries.items()}
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,"w",compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("manifest.json",canonical({"schema":1,"sha256":manifest}))
        for name,payload in entries.items():
            archive.writestr(name,payload)
    return stream.getvalue()


def import_package(store: Store, actor: Actor, payload: bytes) -> dict:
    """Preflight all members and digests before creating a new local case."""
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        members=archive.infolist()
        if len(members)>500 or len({item.filename for item in members})!=len(members):
            raise ValueError("Invalid package member count or duplicates.")
        if sum(item.file_size for item in members)>256*1024*1024:
            raise ValueError("Package expansion limit.")
        if any(item.flag_bits & 1 or item.is_dir() or item.filename.startswith(("/", "\\")) or
               "\\" in item.filename or ".." in item.filename.split("/") for item in members):
            raise ValueError("Unsafe package member.")
        manifest=json.loads(archive.read("manifest.json"))
        expected=manifest["sha256"]
        if manifest["schema"]!=1 or set(expected)!={item.filename for item in members}-{"manifest.json"}:
            raise ValueError("Incomplete manifest.")
        content={name:archive.read(name) for name in expected}
        if any(hashlib.sha256(content[name]).hexdigest()!=digest for name,digest in expected.items()):
            raise ValueError("Package digest mismatch.")
    data=json.loads(content["case.json"])
    for row in data["evidence"]:
        raw=content["evidence/"+row["sha256"]]
        if hashlib.sha256(raw).hexdigest()!=row["sha256"] or hashlib.md5(raw,usedforsecurity=False).hexdigest()!=row["md5"]:
            raise ValueError("Evidence digest mismatch.")
    package_digest=hashlib.sha256(payload).hexdigest()
    identity=hashlib.sha256((actor.id+package_digest).encode()).hexdigest()[:32]
    with store.connect(write=True) as db:
        previous=db.execute("SELECT * FROM package_imports WHERE digest=? AND actor=?",(package_digest,actor.id)).fetchone()
        if previous and previous["status"]=="completed":
            return {"case_id":previous["case_id"],"resumed":True}
        db.execute("INSERT INTO cases(id,title,notes,created_at) VALUES(?,?,?,?) ON CONFLICT(id) DO NOTHING",
                   (identity,data["case"]["title"],"Imported source case "+data["case"]["id"],utcnow()))
        db.execute("INSERT INTO memberships VALUES(?,?,'custodian')",(identity,actor.id))
        db.execute("INSERT INTO package_imports VALUES(?,?,?,'pending') ON CONFLICT DO NOTHING",(package_digest,actor.id,identity))
        db.execute("UPDATE case_details SET status='importing',priority=?,tags=? WHERE case_id=?",
                   (data["details"]["priority"],data["details"]["tags"],identity))
        for note in data["notes"]:
            note_id=hashlib.sha256((identity+note["id"]).encode()).hexdigest()[:32]
            db.execute("INSERT INTO case_notes VALUES(?,?,?,?,?) ON CONFLICT DO NOTHING",
                       (note_id,identity,actor.id,note["body"],note["created_at"]))
        audit(db,actor.id,"package.import_started",case_id=identity,details={"source_case":data["case"]["id"],"manifest":expected})
    vault=Vault(store)
    receipts=[]
    for row in data["evidence"]:
        receipt=vault.ingest(io.BytesIO(content["evidence/"+row["sha256"]]),row["filename"],identity,actor,
                             expected_sha=row["sha256"],legacy_origin="package:"+package_digest+":"+row["id"],public_source=json.loads(row["provenance"]) if row.get("provenance") else None)
        receipts.append(receipt)
    # Original case record is itself evidence and preserves historical artifact IDs and custody.
    historical=vault.ingest(io.BytesIO(content["case.json"]),"imported-case-provenance.json",identity,actor,legacy_origin="package:"+package_digest+":provenance")
    with store.connect(write=True) as db:
        db.execute("UPDATE package_imports SET status='completed' WHERE digest=? AND actor=?",(package_digest,actor.id))
        db.execute("UPDATE case_details SET status=? WHERE case_id=?",(data["details"]["status"],identity))
        audit(db,actor.id,"package.import_completed",case_id=identity,details={"source_snapshot":data["snapshot_sha256"],"provenance_evidence":historical["evidence_id"]})
    return {"case_id":identity,"evidence":receipts,"provenance":historical}

