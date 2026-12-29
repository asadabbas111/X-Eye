"""Benchmark real graph builds, incremental updates, queries, and browser frames."""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import re
import socket
import statistics
import threading
import time
from dataclasses import replace
from pathlib import Path

from xeye.api import create_app
from xeye.auth import add_user
from xeye.config import Settings
from xeye.store import Store
from xeye_research.config import Config

from .db import GraphDB
from .domain import Item, digest
from .queries import Filters, GraphView
from .service import Correlator
from .synthetic import network


def timed(action):
    """Measure the wall-clock duration of a complete operation."""
    start = time.perf_counter()
    result = action()
    return result, time.perf_counter() - start


def browser_run(settings: Settings, db: GraphDB, browser_path: str | None) -> dict:
    """Exercise the packaged React/Cytoscape canvas with a real Chromium renderer."""
    import uvicorn
    from playwright.sync_api import sync_playwright

    source = Store(settings)
    source.initialize()
    add_user(source, "benchmark", "local benchmark fixture password", admin=True)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    app = create_app(settings, Config(settings.root.parent / "public"), graph=db)
    server = uvicorn.Server(uvicorn.Config(app, log_level="error", access_log=False, ws="none"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    end = time.monotonic() + 15
    try:
        while not server.started and thread.is_alive() and time.monotonic() < end:
            time.sleep(.03)
        if not server.started:
            raise RuntimeError("Benchmark server failed to start")
        with sync_playwright() as plugin:
            browser = plugin.chromium.launch(executable_path=browser_path, headless=True,
                                             args=["--disable-background-networking"])
            page = browser.new_page(viewport={"width": 1440, "height": 1000}, accept_downloads=True)
            page.set_default_timeout(30_000)
            url = f"http://127.0.0.1:{port}/"
            page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(url) else route.abort())
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(url, wait_until="networkidle")
            page.get_by_label("Username").fill("benchmark")
            page.get_by_label("Password").fill("local benchmark fixture password")
            page.get_by_role("button", name="Sign in").click()
            started = time.perf_counter()
            page.get_by_role("button", name=re.compile("Relationship Graph$")).click()
            page.get_by_text(re.compile(r"^\d+ proposed links in this view\.$")).wait_for()
            canvas = page.locator(".graph-canvas canvas").first
            canvas.wait_for(state="visible")
            page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
            first_paint = 1000 * (time.perf_counter() - started)
            page.locator(".graph-canvas").scroll_into_view_if_needed()
            bounds = page.locator(".graph-canvas").bounding_box()
            assert bounds
            x, y = bounds["x"] + bounds["width"] * .5, bounds["y"] + bounds["height"] * .5
            page.mouse.move(x, y)
            page.evaluate("""() => {
                window.graphBenchFrames = [];
                const start = performance.now();
                function frame(t) {
                  window.graphBenchFrames.push(t);
                  if (t - start < 3500) requestAnimationFrame(frame);
                }
                requestAnimationFrame(frame);
            }""")
            for step in range(45):
                page.mouse.wheel(0, 60 if step % 2 else -60)
                page.wait_for_timeout(44)
            page.wait_for_function("window.graphBenchFrames.length > 1 && performance.now() - window.graphBenchFrames[0] >= 3500")
            frames = page.evaluate("window.graphBenchFrames")
            intervals = [second - first for first, second in zip(frames, frames[1:])]
            inventory = page.locator(".graph-access summary").first
            if not inventory.is_visible() or errors:
                raise AssertionError(errors or "Graph fallback list missing")
            # Smoke details and both export paths using a real browser download event.
            inventory.click()
            page.locator(".graph-access details").first.get_by_role("button", name="↔", exact=False).first.click()
            page.get_by_role("heading", name="Why these cases are linked").wait_for()
            with page.expect_download() as json_download:
                page.get_by_role("button", name="Export JSON").click()
            exported = json.loads(Path(json_download.value.path()).read_bytes())
            assert exported["explanations"] and exported["explanations"][0]["contributions"]
            with page.expect_download() as png_download:
                page.get_by_role("button", name="Export PNG").click()
            assert Path(png_download.value.path()).read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
            browser.close()
            return {"first_paint_ms": first_paint, "viewport_fps": 1000 / statistics.mean(intervals),
                    "p95_frame_ms": sorted(intervals)[math.ceil(.95 * len(intervals)) - 1],
                    "interactive_seconds": (frames[-1] - frames[0]) / 1000,
                    "viewport_link_budget": 70, "exports_and_drilldown": "passed"}
    finally:
        server.should_exit = True
        thread.join(timeout=8)
        listener.close()


def benchmark(target: int, workspace: Path, dsn: str, browser: bool, executable: str | None, seed: int) -> dict:
    """Benchmark a clean graph database against an exhaustive generated truth set."""
    if workspace.exists():
        raise FileExistsError(f"Benchmark directory already exists: {workspace}")
    workspace.mkdir(parents=True)
    db = GraphDB(workspace / "graph.sqlite3", dsn)
    db.initialize()
    with db.connect() as connection:
        if connection.execute("SELECT COUNT(*) AS n FROM graph_profiles").fetchone()["n"]:
            raise ValueError("Use an empty dedicated benchmark database.")
    profiles, planted = network(target, seed)
    engine = Correlator(db)
    build, build_seconds = timed(lambda: engine.update(profiles))
    with db.connect() as connection:
        stored = {record["id"] for record in connection.execute("SELECT id FROM graph_links")}
        typed_nodes = connection.execute("SELECT COUNT(*) AS n FROM graph_nodes").fetchone()["n"]
        typed_edges = connection.execute("SELECT COUNT(*) AS n FROM graph_adjacency").fetchone()["n"]
    changed = profiles[0]
    pointer = changed.items[0].citation
    changed = replace(changed, items=[*changed.items, Item("hash", digest((seed, "new receipt")), pointer)])
    incremental, incremental_seconds = timed(lambda: engine.update([changed]))
    view = GraphView(db, None)
    query_times = [timed(lambda: view.page(Filters(), limit=70))[1] * 1000 for _ in range(30)]
    _, analytics_seconds = timed(lambda: view.analyze(Filters()))
    left, right = profiles[0].id, profiles[1].id
    _, path_seconds = timed(lambda: view.path(left, right, Filters(), "strongest"))
    controls = len(profiles) * (len(profiles) - 1) // 2 - len(planted)
    result = {"target": target, "backend": "postgresql" if dsn else "sqlite",
              "case_nodes": len(profiles), "total_typed_nodes": typed_nodes, "adjacency_edges": typed_edges,
              "build_s": build_seconds, "build_candidates": build["candidate_pairs"],
              "incremental_ms": incremental_seconds * 1000, "incremental_pairs": incremental["candidate_pairs"],
              "query_p50_ms": statistics.median(query_times), "query_p95_ms": sorted(query_times)[28],
              "analytics_ms": analytics_seconds * 1000, "path_ms": path_seconds * 1000,
              "seed": seed, "planted_links": len(planted), "detected": len(planted & stored),
              "false_links": len(stored - planted), "negative_pairs": controls,
              "false_link_rate": len(stored - planted) / max(1, controls)}
    if browser:
        result["browser"] = browser_run(Settings(workspace / "vault-db"), db, executable)
    return result


def main() -> None:
    """Run independent benchmark sizes with a dedicated disposable data directory."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nodes", nargs="+", type=int, default=[100, 1000, 10000])
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=451)
    parser.add_argument("--browser", action="store_true")
    parser.add_argument("--browser-executable")
    parser.add_argument("--postgres", action="store_true", help="Use an empty database at XEYE_GRAPH_DSN for one size")
    args = parser.parse_args()
    dsn = os.getenv("XEYE_GRAPH_DSN", "") if args.postgres else ""
    if args.postgres and (not dsn or len(args.nodes) != 1):
        parser.error("Set XEYE_GRAPH_DSN to an empty loopback database and provide exactly one size.")
    report = {"environment": {"platform": platform.platform(), "logical_cpu_count": os.cpu_count(),
                              "python": platform.python_version()}, "measurements": []}
    for size in args.nodes:
        if not 1 <= size <= 100_000:
            parser.error("Use node targets between 1 and 100000.")
        result = benchmark(size, args.workspace / f"target-{size}", dsn, args.browser, args.browser_executable, args.seed)
        report["measurements"].append(result)
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
