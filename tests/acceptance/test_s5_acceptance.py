"""Sprint 5 end-to-end acceptance (SCRUM-38), local scanner side: A01-A07.

Each test drives the real app (Flask test client, temporary SQLite and storage) with fixed synthetic fixtures
and checks the expected outcome written in tests/fixtures/acceptance_s5/README.md. Cloud-side acceptance
(A08-A15) runs against PostgreSQL in cloud_api/tests and tests/unit/test_sync_service.py; see docs/acceptance-s5.md.
"""

import hashlib
import io
import re
from pathlib import Path

import pymupdf
import pytest

from scripts.make_fixtures import make_fixtures
from securewaste.core.ml_classifier import MODEL_PATH

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
HR = FIXTURES / "acceptance_s5" / "hr_detection_test.pdf"
MULTI = FIXTURES / "acceptance_s5" / "multipage_test.pdf"
RAW = ["sana@example.tn", "admin@example.tn", "support@example.com", "98 123 456", "22 345 678", "55 987 654", "3500"]


@pytest.fixture
def scan(app_factory):
    """POST a file to /documents and return (response, html). Config overrides go to the app."""

    def run(name, data, redact=False, **config):
        client = app_factory(WTF_CSRF_ENABLED=False, **config).test_client()
        form = {"file": (io.BytesIO(data), name)}
        if redact:
            form["redact_pdf"] = "yes"
        response = client.post("/documents", data=form, content_type="multipart/form-data")
        return response, response.get_data(as_text=True), client

    return run


def text_pdf(*pages, **save):
    doc = pymupdf.open()
    for text in pages:
        doc.new_page().insert_text((72, 72), text)
    return doc.tobytes(**save)


def visible(html):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


# --- A01 upload and extraction ---------------------------------------------------------------


@pytest.mark.parametrize(("name", "data"), [("hr.pdf", HR.read_bytes()), ("notes.txt", b"Contact sana@example.tn")])
def test_a01_valid_pdf_and_txt_are_scanned(scan, name, data):
    response, html, _ = scan(name, data)
    assert response.status_code == 200 and "Scan results" in html


@pytest.mark.parametrize(
    ("name", "data", "config", "status"),
    [
        ("evil.exe", b"MZ fictional", {}, 400),
        ("fake.pdf", b"not a pdf at all", {}, 400),
        ("broken.pdf", b"%PDF-1.7\n1 0 obj << broken", {}, 400),
        ("locked.pdf", text_pdf("x", encryption=pymupdf.PDF_ENCRYPT_AES_256, owner_pw="o", user_pw="u"), {}, 400),
        ("empty.txt", b"", {}, 400),
        ("latin1.txt", "caf\xe9".encode("latin-1"), {}, 400),
        ("multi.pdf", MULTI.read_bytes(), {"MAX_PDF_PAGES": 2}, 400),
        ("big.txt", b"a" * (1024 * 1024 + 1), {"MAX_CONTENT_LENGTH": 1024 * 1024, "MAX_UPLOAD_MB": 1}, 413),
    ],
)
def test_a01_bad_inputs_fail_safely(scan, name, data, config, status):
    response, html, _ = scan(name, data, **config)
    assert response.status_code == status
    assert "Traceback" not in html and "fictional" not in html  # no stack trace, no echoed content


def test_a01_image_only_pdf_is_refused_with_a_clear_status(scan):
    if not (FIXTURES / "image_only.pdf").exists():  # generated, git-ignored fixture
        make_fixtures()
    # OCR is out of MVP scope: a PDF without a text layer is refused (NO_TEXT_LAYER -> 422), never scanned as empty.
    response, html, _ = scan("scan.pdf", (FIXTURES / "image_only.pdf").read_bytes())
    assert response.status_code == 422 and "Traceback" not in html


# --- A02 detection and masking ---------------------------------------------------------------


def test_a02_findings_pages_and_masking(scan):
    _, html, _ = scan("hr.pdf", HR.read_bytes())
    text = visible(html)
    assert "Page 1" in text and "Page 2" in text
    assert text.count("Email") >= 4 and text.count("Phone") >= 3
    for raw in RAW:
        assert raw not in html, raw
    assert "s•••@e•••.tn" in html


def test_a02_multipage_page_numbers(scan):
    _, html, _ = scan("multi.pdf", MULTI.read_bytes())
    text = visible(html)
    assert "Page 2" in text and "Page 3" in text and "Page 1 " not in text.split("Detected information")[1][:40]
    assert "sarah@example.tn" not in html


# --- A03 four labels, A04 fallback -----------------------------------------------------------

LABEL_CASES = [
    ("Welcome to our website. Learn more about our products and services.", "Public"),
    ("The engineering team will review sprint progress on Thursday.", "Internal"),
    ("Employee salary review: the proposed annual compensation is 92000 dollars.", "Confidential"),
    ("AWS access key ID: AKIAQWERTYUIOPASDFGH.", "Highly Confidential"),
]


@pytest.mark.parametrize(("text", "label"), LABEL_CASES)
def test_a03_each_label_is_displayed_with_review_state(scan, text, label):
    _, html, _ = scan("doc.txt", text.encode())
    assert f">{label}<" in html
    assert "Human review required" in html or "Review reason" not in html


@pytest.mark.parametrize("model", ["missing.pkl", "empty.pkl"])
def test_a04_missing_or_broken_model_falls_back_and_keeps_findings(scan, monkeypatch, tmp_path, model):
    path = tmp_path / model
    if model == "empty.pkl":
        path.write_bytes(b"")
    monkeypatch.setenv("SECUREWASTE_MODEL_PATH", str(path))
    _, html, _ = scan("hr.pdf", HR.read_bytes())
    assert "rule-based fallback" in html and "Human review required" in html
    assert "s•••@e•••.tn" in html  # findings still shown
    assert MODEL_PATH.exists()  # the committed model is untouched


def test_a04_prediction_exception_is_explicit(scan, monkeypatch):
    def boom(_text):
        raise RuntimeError("model crashed")

    monkeypatch.setattr("securewaste.web.routes_documents.predict_classification_v3_dict", boom)
    _, html, _ = scan("hr.pdf", HR.read_bytes())
    assert "Document classification is unavailable" in html and "s•••@e•••.tn" in html
    assert "model crashed" not in html


# --- A05 independent risk --------------------------------------------------------------------


def test_a05_risk_follows_findings_not_label(scan):
    _, html, _ = scan("multi.pdf", MULTI.read_bytes())
    assert "Risk level: Low" in html or "Risk level: Informational" in html
    _, secret_html, _ = scan("cfg.txt", b"aws_access_key_id = AKIAQWERTYUIOPASDFGH")
    assert "Risk level: Critical" in secret_html


# --- A06 redaction ---------------------------------------------------------------------------


def test_a06_redaction_end_to_end_on_a_real_multi_page_pdf(scan, app_factory):
    response, html, client = scan("hr.pdf", HR.read_bytes(), redact=True)
    match = re.search(r"/documents/([\w-]+)/redact", html)
    assert response.status_code == 200 and match, "redaction link missing"
    page = client.get(f"/documents/{match.group(1)}/redact").get_data(as_text=True)
    scan_id = re.search(r'name="scan_id"\s+value="([^"]+)"', page).group(1)
    finding_ids = re.findall(r'name="finding_ids"\s+value="([^"]+)"', page)
    assert len(finding_ids) >= 7
    done = client.post(f"/documents/{match.group(1)}/redactions", data={"scan_id": scan_id, "finding_ids": finding_ids})
    assert done.status_code == 303
    result = client.get(done.headers["Location"])
    download = re.search(r'href="(/redactions/[\w-]+/download)"', result.get_data(as_text=True)).group(1)
    pdf = client.get(download)
    assert pdf.status_code == 200 and pdf.data.startswith(b"%PDF")
    with pymupdf.open(stream=pdf.data, filetype="pdf") as doc:
        text = " ".join(p.get_text() for p in doc)
        assert len(doc) == 2
    for raw in RAW:
        assert raw not in text, raw
    assert hashlib.sha256(HR.read_bytes()).hexdigest().startswith("9b64630daa365ec4")  # original unchanged


@pytest.mark.xfail(reason="D1: fixed on branch fix/scrum-40-db-auto-init; remove this marker once it is merged")
def test_a06_redaction_on_a_fresh_install_without_init_db(app_factory, tmp_path):
    from securewaste import create_app

    app = create_app(
        {
            "TESTING": True,
            "WTF_CSRF_ENABLED": False,
            "STORAGE_DIR": tmp_path / "fresh",
            "DATABASE_PATH": tmp_path / "fresh.db",
        }
    )
    form = {"file": (io.BytesIO(HR.read_bytes()), "hr.pdf"), "redact_pdf": "yes"}
    response = app.test_client().post("/documents", data=form, content_type="multipart/form-data")
    assert response.status_code == 200, "fresh install must not crash (defect D1)"


# --- A07 salary (Nour's security fix, PR #26) --------------------------------------------------------


def test_a07_salary_amount_is_not_shown_in_clear(scan):
    # D4, fixed by PR #26 (contextual salary detection).
    _, html, _ = scan("hr.pdf", HR.read_bytes())
    assert "3500" not in html
