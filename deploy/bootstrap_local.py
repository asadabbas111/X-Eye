"""Prepare a persistent synthetic demo for the local workbench."""
import json,os,secrets
from pathlib import Path
from fastapi.testclient import TestClient
from xeye.api import create_app
from xeye.config import Settings
from xeye.store import Store
from xeye.auth import add_user
from xeye.samples import generate
from xeye.worker import Worker
from xeye_ai.service import AnalysisWorker
from xeye_research.config import Config
from xeye_research.db import PublicDB
from xeye_research.search import HybridSearch
from xeye_research.__main__ import DEMO
from xeye_graph.db import GraphDB
from xeye_graph.service import Correlator
from xeye_graph.worker import Worker as GraphWorker

home=Path(os.environ["XEYE_LOCAL_HOME"])
settings=Settings.from_env()
store=Store(settings)
store.initialize()
access=home/"access.json"
if access.exists():
    credentials=json.loads(access.read_bytes())
else:
    credentials = {
        "username": os.getenv("XEYE_BOOTSTRAP_ADMIN", "xeye-admin"),
        "password": os.getenv("XEYE_BOOTSTRAP_PASSWORD") or secrets.token_urlsafe(16),
    }
    add_user(store,credentials["username"],credentials["password"],admin=True)
    fd = os.open(access, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(credentials, handle)
public=PublicDB(Config.env())
public.initialize()
with public.connect() as db:
    indexed=db.execute("SELECT COUNT(*) FROM public_docs").fetchone()[0]
if not indexed:
    print("Indexing the public knowledge snapshot...",flush=True)
    HybridSearch(public).index(DEMO)
app=create_app(settings,public.options)
marker=home/"seeded.json"
if os.getenv("XEYE_LOCAL_SEED_CASES", "1") != "0" and not marker.exists():
    print("Preparing synthetic investigations...",flush=True)
    with TestClient(app,base_url="http://127.0.0.1") as client:
        session=client.post("/api/session",json=credentials)
        assert session.status_code==200,session.text
        headers={"Authorization":"Bearer "+session.json()["token"]}
        cases=[]
        fixtures=Path("tests/fixtures/graph-demo")
        for title,name in (("Demo - Echo ransomware A","echo-a.txt"),("Demo - Echo ransomware B","echo-b.txt"),
                           ("Demo - Public LockBit context","public-context.txt")):
            case=client.post("/api/cases",headers=headers,json={"title":title}).json()["id"]
            cases.append(case)
            uploaded=client.post(f"/api/cases/{case}/batches",headers=headers,files={"files":(name,(fixtures/name).read_bytes())})
            assert uploaded.status_code==202,uploaded.text
        mixed=client.post("/api/cases",headers=headers,json={"title":"Demo - Mixed evidence and graceful failures"}).json()["id"]
        cases.append(mixed)
        folder=home/"sample-evidence"
        files=sorted(folder.iterdir()) if folder.exists() else generate(folder)
        for offset in range(0,len(files),16):
            response=client.post(f"/api/cases/{mixed}/batches",headers=headers,
                files=[("files",(item.name,item.read_bytes())) for item in files[offset:offset+16]])
            assert response.status_code==202,response.text
        extraction=Worker(store)
        while extraction.process_one():
            pass
        analysis=AnalysisWorker(store)
        for case in cases[:3]:
            response=client.post(f"/api/cases/{case}/ai",headers=headers,json={"mode":"analysis"})
            assert response.status_code==202,response.text
        while analysis.process_one():
            pass
        graph=GraphDB.configured(settings.root)
        graph.initialize()
        worker=GraphWorker(store,public,Correlator(graph))
        print("Building local relationships and alerts...",flush=True)
        worker.update_public()
        while worker.process_one():
            pass
        worker.publish_alerts()
        marker.write_text(json.dumps({"cases":cases,"mixed_files":len(files)}))
print("Local X-Eye workspace initialized.", flush=True)

