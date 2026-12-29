"""Regression for the static homepage; pass a URL serving site/ or Pages output."""
import os
import sys
from playwright.sync_api import expect, sync_playwright


def check(page, base):
    page.goto(base)
    en = page.locator('.locale-btn[data-locale="en"]').filter(visible=True)
    zh = page.locator('.locale-btn[data-locale="zh-TW"]').filter(visible=True)
    page.locator('[data-funnel-filter="low"]').click()
    page.locator('[data-topo="airgapped"]').click()
    page.locator("#rail-alerts").click()
    page.locator('[data-alert-filter="not_used"]').click()
    expect(page.locator("#alertFilterCount")).to_have_text("Showing 2 of 5 alerts")
    zh.click()
    expect(page.locator("#alertFilterCount")).to_have_text("顯示 2 / 5 筆範例告警")
    expect(page.locator("#rail-alerts")).to_have_attribute("aria-selected", "true")
    assert page.locator('[data-funnel-filter="low"]').evaluate("el => el.classList.contains('selected')")
    expect(page.locator('[data-topo="airgapped"]')).to_have_attribute("aria-selected", "true")
    page.locator("#rail-report").click()
    page.locator('[data-export-kind="Markdown"]').click()
    expect(page.locator("#exportToast")).to_contain_text("已產生")
    zh.click()
    expect(page.locator("#exportToast")).to_contain_text("已產生")
    en.click()
    expect(page.locator("#exportToast")).to_contain_text("Prepared Markdown")
    expect(page.locator("#rail-report")).to_have_attribute("aria-selected", "true")
    page.locator("#copyShaBtn").click()
    label = page.locator('#copyShaBtn [data-i18n="demo.copy"]')
    expect(label).to_have_text("Copied")
    zh.click()
    expect(label).to_have_text("已複製")
    expect(label).to_have_text("複製", timeout=3000)
    expect(page.locator("#exportToast")).to_contain_text("已產生")
    page.locator("#rail-overview").click()
    page.locator("#resetOverviewFilter").click()
    zh.click()
    en.click()
    expect(page.locator("#overviewAlertList .alert-row")).to_have_count(5)


if __name__ == "__main__":
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv("CHROME"), args=["--no-sandbox"])
        context = browser.new_context(viewport={"width": 1400, "height": 900}, permissions=["clipboard-read", "clipboard-write"])
        check(context.new_page(), sys.argv[1])
        print("Pointer homepage locale regression passed")
        browser.close()
