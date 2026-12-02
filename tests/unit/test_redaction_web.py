"""Initial Flask tests for optional PDF redaction."""

from io import BytesIO


def test_upload_page_has_optional_redaction_checkbox(client):
    response = client.get("/upload")

    assert response.status_code == 200
    assert b'name="redact_pdf"' in response.data
    assert b'value="yes"' in response.data


def test_normal_txt_upload_still_works(no_csrf_client):
    response = no_csrf_client.post(
        "/documents",
        data={
            "file": (BytesIO(b"Public information"), "public.txt"),
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 200
    assert b"Scan results" in response.data


def test_txt_redaction_request_rejected(no_csrf_client):
    response = no_csrf_client.post(
        "/documents",
        data={
            "redact_pdf": "yes",
            "file": (BytesIO(b"Public information"), "public.txt"),
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert b"PDF" in response.data
