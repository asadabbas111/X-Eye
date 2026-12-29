"""Measure the local dashboard and public health route with a small read-only load."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from statistics import median, quantiles
import time
from urllib.request import Request, urlopen


def main() -> None:
    """Authenticate once and report end-to-end read latencies."""
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--port", type=int, default=8000)
    cli.add_argument("--credentials", required=True, type=Path)
    args = cli.parse_args()
    base = f"http://127.0.0.1:{args.port}"
    login = Request(base + "/api/session", data=args.credentials.read_bytes(),
                    headers={"Content-Type": "application/json"})
    with urlopen(login, timeout=10) as response:
        token = json.load(response)["token"]

    def measure(path: str) -> tuple[str, float]:
        request = Request(base + path, headers={"Authorization": "Bearer " + token})
        start = time.perf_counter()
        with urlopen(request, timeout=15) as response:
            response.read()
        return path, (time.perf_counter() - start) * 1000

    routes = ["/", "/api/health", "/api/workspace/dashboard", "/api/graph/view"]
    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=4) as workers:
        samples = list(workers.map(measure, routes * 10))
    elapsed = time.perf_counter() - start
    measurements = {}
    for path in routes:
        durations = [value for route, value in samples if route == path]
        measurements[path] = {"p50_ms": round(median(durations), 2),
                              "p95_ms": round(quantiles(durations, n=20, method="inclusive")[18], 2)}
    print(json.dumps({"requests": len(samples), "failures": 0, "seconds": round(elapsed, 2),
                      "workers": 4, "latency": measurements}, indent=2))


if __name__ == "__main__":
    main()
