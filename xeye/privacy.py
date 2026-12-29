"""Uniform privacy handling for current and inherited JSON APIs."""
from __future__ import annotations
import json
from .auth import authenticate
from .collaboration import mask
from .store import audit,canonical

class PrivacyMiddleware:
    """Mask all structured responses for analyst and viewer accounts."""
    def __init__(self,app,store):
        self.app,self.store=app,store

    async def __call__(self,scope,receive,send):
        if scope["type"]!="http" or not scope["path"].startswith("/api/"):
            return await self.app(scope,receive,send)
        authorization=dict(scope.get("headers",[])).get(b"authorization",b"").decode()
        actor=authenticate(self.store,authorization[7:]) if authorization.startswith("Bearer ") else None
        if actor and actor.role in {"Analyst","Viewer"}:
            restricted=(scope["path"].endswith("/download") or "/original" in scope["path"] or "/windows-events" in scope["path"])
            if restricted:
                await send({"type":"http.response.start","status":404,"headers":[(b"content-type",b"application/json")]})
                await send({"type":"http.response.body","body":b'{"detail":"Lead Investigator role required for original evidence."}'})
                return
        start=None
        chunks=[]
        async def intercept(message):
            nonlocal start
            if message["type"]=="http.response.start":
                start=message
                if b"application/json" not in dict(message["headers"]).get(b"content-type",b""):
                    await send(message)
                return
            if start and b"application/json" in dict(start["headers"]).get(b"content-type",b""):
                chunks.append(message.get("body",b""))
                if message.get("more_body"):
                    return
                payload=b"".join(chunks)
                if actor and 200<=start["status"]<300:
                    if actor.role in {"Analyst","Viewer"}:
                        payload=canonical(mask(json.loads(payload))).encode()
                    elif scope["method"]=="GET" and scope["path"] not in {"/api/health","/api/workspace/audit/verify"}:
                        with self.store.connect(write=True) as db:
                            audit(db,actor.id,"pii.authorized_view",details={"path":scope["path"]})
                start["headers"]=[(k,v) for k,v in start["headers"] if k!=b"content-length"]+[(b"content-length",str(len(payload)).encode())]
                await send(start)
                await send({"type":"http.response.body","body":payload})
            else:
                await send(message)
        await self.app(scope,receive,intercept)

