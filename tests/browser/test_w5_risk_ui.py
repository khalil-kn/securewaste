"""W5 (SCRUM-46): risk shown apart from the classification, honest when unknown, accessible, leak-free.

Real-browser checks (Playwright + Chromium). Skipped when Playwright or its browser is not installed.
Set SW_SCREENSHOT_DIR to keep a screenshot of every state for the Jira issue.
"""

import os
import threading
from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")
from werkzeug.serving import make_server  # noqa: E402

from securewaste import create_app  # noqa: E402
from securewaste.web import routes_insights  # noqa: E402
from securewaste.web.cloud_client import CloudError  # noqa: E402

EMAIL, CARD, KEY = "sana@example.tn", "4111 1111 1111 1111", "AKIAQ7WXR2T9ZP4LK5MD"
LEAKS = (EMAIL, CARD, "4111111111111111", KEY)
SHOTS = os.environ.get("SW_SCREENSHOT_DIR")


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as exc:  # noqa: BLE001 - no browser installed: skip, do not fail
            pytest.skip(f"Chromium unavailable: {type(exc).__name__}")
        yield b
        b.close()


@pytest.fixture
def serve(tmp_path, monkeypatch):
    servers = []

    def start(**config):
        app = create_app(
            {
                "TESTING": True,
                "WTF_CSRF_ENABLED": False,
                "STORAGE_DIR": tmp_path / "s",
                "DATABASE_PATH": tmp_path / "t.db",
            }
            | config
        )
        server = make_server("127.0.0.1", 0, app, threaded=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_port}"

    monkeypatch.setenv("SECUREWASTE_MODEL_PATH", os.environ.get("SECUREWASTE_MODEL_PATH", ""))
    yield start
    for s in servers:
        s.shutdown()


def shot(page, name):
    if SHOTS:
        Path(SHOTS).mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(Path(SHOTS) / f"{name}.png"), full_page=True)


def scan_txt(page, base, text):
    page.goto(f"{base}/upload")
    page.set_input_files("#file", files=[{"name": "note.txt", "mimeType": "text/plain", "buffer": text.encode()}])
    page.click("form.sw-drop button[type=submit]")
    page.wait_for_selector("h1")


# ---- local results page: score and reasons, separate from the classification ---------------------------


def test_high_and_low_risk_cards_are_separate_from_classification(browser, serve):
    base = serve()
    page = browser.new_page()
    seen = {}
    for name, text in (("low", f"Contact {EMAIL}"), ("high", f"Card {CARD} key {KEY}")):
        scan_txt(page, base, text)
        card = page.locator("section[aria-labelledby='sr-risk-title']")
        assert card.count() == 1
        seen[name] = card.locator(".sw-pill").text_content()
        assert "/100" in card.inner_text() and card.locator("ul").count() >= 1  # score and reasons
        # The classification lives outside the risk card: risk never rewrites the label.
        assert card.locator("text=Document classification").count() == 0
        assert page.locator("text=Document classification").count() >= 1
        assert not any(leak in page.content() for leak in LEAKS)
        shot(page, f"results-risk-{name}")
    assert seen["low"] != seen["high"] and "Critical" in seen["high"]


def test_unknown_risk_is_not_invented(browser, serve):
    base = serve(RISK_APPROVED=False)
    page = browser.new_page()
    scan_txt(page, base, f"Contact {EMAIL}")
    html = page.content()
    assert page.locator("text=Document classification").count() >= 1
    assert "/100" not in html and "Risk level:" not in html  # no default score or level
    assert EMAIL not in html
    shot(page, "results-risk-unknown")


def test_missing_model_still_shows_risk_and_says_so(browser, serve, tmp_path, monkeypatch):
    monkeypatch.setenv("SECUREWASTE_MODEL_PATH", str(tmp_path / "missing.pkl"))
    base = serve()
    page = browser.new_page()
    scan_txt(page, base, f"Contact {EMAIL} about payroll")
    assert "ML model unavailable; rule-based fallback" in page.content()
    assert page.locator("section[aria-labelledby='sr-risk-title']").count() == 1
    assert EMAIL not in page.content()
    shot(page, "results-missing-model")


# ---- dashboard: null risk, keyboard, mobile, contrast ---------------------------------------------------


def rows():
    out = []
    for i, risk in enumerate([None, "Low", "High", None, "Medium"]):
        out.append(
            {
                "event_id": f"00000000-0000-4000-8000-{i:012d}",
                "timestamp": "2026-12-03T10:00:00+00:00",
                "classification": ["Public", "Internal", "Confidential", "Highly Confidential", "Internal"][i],
                "risk": risk,
                "employee_id": None,
                "counts": {"email": i, "phone": 0, "keyword": 1},
            }
        )
    return out


@pytest.fixture
def dashboard(browser, serve, monkeypatch):
    data = rows()

    def fake(config, token, path, params=None):
        if token != "swt_org":  # noqa: S105 - dummy test value
            raise CloudError("unauthorized")
        if path == "/api/v1/stats":
            by_risk = {}
            for r in data:
                by_risk[r["risk"] or "unrated"] = by_risk.get(r["risk"] or "unrated", 0) + 1
            return {"totals": {"scans": 5}, "by_classification": {}, "by_risk": by_risk}
        if path == "/api/v1/scans":
            return {"items": data, "pagination": {"total": 5, "has_more": False}}
        if path == "/api/v1/audit/events":
            raise CloudError("forbidden")
        return data[0]

    monkeypatch.setattr(routes_insights, "get_json", fake)
    routes_insights._SESSIONS.clear()
    base = serve()
    page = browser.new_page(viewport={"width": 1280, "height": 900})
    page.goto(f"{base}/signin")
    page.fill("#token", "swt_org")
    page.click("button[type=submit]")
    page.wait_for_url("**/admin")
    return page, base


def test_null_risk_is_not_rated_and_never_low(dashboard):
    page, _ = dashboard
    cells = page.locator("tbody tr td:nth-child(4)").all_text_contents()
    assert [c.strip() for c in cells] == ["Not rated", "Low", "High", "Not rated", "Medium"]
    assert page.locator(".note div").filter(has_text="Not rated").inner_text().split()[0] == "2"
    shot(page, "dashboard-risk-states")


def test_keyboard_reaches_and_opens_scan_detail(dashboard):
    page, _ = dashboard
    for _ in range(40):
        page.keyboard.press("Tab")
        if page.evaluate("document.activeElement.textContent.trim().startsWith('Details')"):
            break
    else:
        pytest.fail("Details link not reachable with Tab")
    assert page.evaluate("getComputedStyle(document.activeElement).outlineStyle") != "none"  # visible focus
    page.keyboard.press("Enter")
    page.wait_for_selector("text=Scan detail")


def test_mobile_width_has_no_sideways_scroll(dashboard):
    page, _ = dashboard
    page.set_viewport_size({"width": 375, "height": 800})
    page.reload()
    assert page.evaluate("document.documentElement.scrollWidth") <= 375
    shot(page, "dashboard-mobile")


CONTRAST_JS = """
() => {
  const parse = s => s.match(/[\\d.]+/g).map(Number);
  const f = v => { v /= 255; return v <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; };
  const lum = ([r, g, b]) => {
    return .2126 * f(r) + .7152 * f(g) + .0722 * f(b); };
  const bg = el => { for (; el; el = el.parentElement) { const c = parse(getComputedStyle(el).backgroundColor);
    if (c.length < 4 || c[3] > 0.99) return c; } return [0, 0, 0]; };
  const bad = [];
  const selector = '.si-risk, .si-table td, .si-table th, .sw-lead, .note span, .sw-rail a, label';
  for (const el of document.querySelectorAll(selector)) {
    if (!el.textContent.trim()) continue;
    const a = lum(parse(getComputedStyle(el).color).slice(0, 3));
    const b = lum(bg(el).slice(0, 3));
    const ratio = (Math.max(a, b) + .05) / (Math.min(a, b) + .05);
    if (ratio < 4.5) bad.push(el.className + ' ' + ratio.toFixed(2));
  }
  return bad;
}
"""


def test_text_contrast_meets_aa(dashboard):
    page, _ = dashboard
    assert page.evaluate(CONTRAST_JS) == []
