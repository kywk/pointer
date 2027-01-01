"""Run after node scripts/site/build.mjs, or pass a URL serving the assembled site."""
import os
import sys
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import expect, sync_playwright


def check(page, base):
    page.set_default_timeout(5000)
    page.goto(base)
    page.locator("#topologies summary").click()
    topology = page.locator('[data-topo="external-split"]')
    topology.click()
    page.locator("#tab-alerts").click()
    iframe = page.locator("#preview-panel iframe")
    demo = page.frame_locator("#preview-panel iframe")
    urgency = demo.locator(".filters select").nth(1)
    rows = demo.locator("main article.record a strong .mono")
    expect(rows).to_have_count(4)
    original = rows.all_text_contents()
    urgency.select_option("immediate")
    expect(rows).to_have_count(3)
    filtered = rows.all_text_contents()
    assert "CVE-2026-21408" in filtered and "CVE-2026-14210" not in filtered
    demo.locator('input[type="search"]').fill("draft")

    def switch(lang, tab, title):
        button = page.locator(f'.locale-btn[data-locale="{lang}"]:visible')
        button.click()
        expect(button).to_have_attribute("aria-pressed", "true")
        expect(page.locator(f"#tab-{tab}[aria-selected=true]")).to_have_text(title)
        expect(iframe).to_have_attribute("title", "Pointer · " + title)
        expect(demo.locator("html")).to_have_attribute("lang", lang)
        expect(topology).to_have_attribute("aria-selected", "true")
        expect(page.locator("#topoSummary")).to_have_text("compose.yaml + split.yaml")
        assert page.evaluate("localStorage.getItem('dogstack.locale')") is None

    for lang in ("zh-TW", "zh-TW", "en", "en"):
        switch(lang, "alerts", "Alerts" if lang == "en" else "告警")
        expect(urgency).to_have_value("immediate")
        expect(rows).to_have_text(filtered)
        expect(demo.locator('input[type="search"]')).to_have_value("draft")

    demo.get_by_text("Clear filters").click()
    expect(rows).to_have_text(original)
    demo.locator('main a[href$="/alerts/2"]').click()
    heading = demo.locator("main h1")
    expect(heading).to_contain_text("CVE-2026-19832")
    copy = page.locator("#copyQuickStartBtn")
    copy.click()
    expect(copy).to_have_text("Copied")
    switch("zh-TW", "report", "影響報告")
    expect(copy).to_have_text("已複製")
    copy.click()
    switch("zh-TW", "report", "影響報告")
    expect(copy).to_have_text("已複製")
    switch("en", "report", "Impact report")
    expect(copy).to_have_text("Copied")
    expect(copy).to_have_text("Copy", timeout=3000)
    expect(heading).to_contain_text("CVE-2026-19832")
    page.locator("#tab-overview").click()
    expect(heading).to_have_text("Overview")


def run(base):
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv("CHROME"))
        context = browser.new_context(viewport={"width": 1400, "height": 900},
                                      permissions=["clipboard-read", "clipboard-write"])
        check(context.new_page(), base)
        browser.close()
        print("Pointer homepage locale regression passed")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        run(sys.argv[1])
    else:
        site = Path(__file__).resolve().parents[2] / "_site"
        if not (site / "demo/index.html").is_file():
            sys.exit("Run node scripts/site/build.mjs first")
        with ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=site)) as server:
            Thread(target=server.serve_forever, daemon=True).start()
            try:
                run(f"http://127.0.0.1:{server.server_port}/")
            finally:
                server.shutdown()
