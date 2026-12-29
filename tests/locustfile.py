"""Bounded localhost dashboard traffic with no evidence or case mutations."""

import os
from urllib.parse import urlsplit

from locust import HttpUser, between, task


class LocalWorkspace(HttpUser):
    wait_time = between(1.0, 2.0)

    def on_start(self):
        target = urlsplit(self.host or "")
        if target.scheme not in {"http", "https"} or target.hostname not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError("The X-Eye load test requires a loopback URL.")
        token = os.getenv("XEYE_LOAD_TOKEN", "")
        if token:
            self.client.headers["Authorization"] = f"Bearer {token}"

    @task(3)
    def health(self):
        self.client.get("/api/health")

    @task
    def page(self):
        self.client.get("/")

    @task(2)
    def dashboard(self):
        if "Authorization" in self.client.headers:
            self.client.get("/api/workspace/dashboard")
