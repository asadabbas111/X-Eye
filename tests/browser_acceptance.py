"""Read-only Playwright acceptance against a seeded loopback X-Eye workspace."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def main() -> None:
    flags = argparse.ArgumentParser(description=__doc__)
    flags.add_argument("--port", type=int, default=8000)
    flags.add_argument("--credentials", required=True, type=Path)
    flags.add_argument("--chromium", type=Path)
    flags.add_argument("--screenshot", type=Path)
    args = flags.parse_args()
    base = f"http://127.0.0.1:{args.port}"
    credentials = json.loads(args.credentials.read_bytes())
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=args.chromium)
        page = browser.new_page(accept_downloads=True)
        page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(base + "/") else route.abort())
        page.goto(base + "/", wait_until="domcontentloaded")
        page.get_by_label("Username").fill(credentials["username"])
        page.get_by_label("Password").fill(credentials["password"])
        if os.getenv("XEYE_TEST_TOTP"):
            page.get_by_label("TOTP code, if enabled").fill(os.environ["XEYE_TEST_TOTP"])
        page.get_by_role("button", name="Sign in", exact=True).click()
        expect(page.get_by_role("heading", name="Recent investigations")).to_be_visible(timeout=30000)
        if args.screenshot:
            page.screenshot(path=args.screenshot)
        investigation = page.get_by_label("Current investigation")
        investigation.select_option(index=1)
        for section in ("Evidence Vault", "AI Analysis", "Public Research", "Relationship Graph",
                        "Reports & Exports", "Audit Trail"):
            page.get_by_role("button", name=section, exact=False).first.click()
            expect(page.get_by_role("heading", name=section, exact=True)).to_be_visible()
            if section == "Reports & Exports":
                with page.expect_download(timeout=30000) as pending:
                    page.get_by_role("button", name="Export PDF", exact=True).click()
                report = pending.value.path()
                with report.open("rb") as handle:
                    assert handle.read(4) == b"%PDF"
            if section == "Public Research":
                page.get_by_label("Describe the incident").fill("ransomware")
                with page.expect_response(lambda response: response.url.endswith("/api/research/search")) as found:
                    page.get_by_role("button", name="Search snapshot").click()
                assert found.value.ok
        browser.close()
    print("Playwright localhost navigation, offline search, and PDF export passed.")


if __name__ == "__main__":
    main()
