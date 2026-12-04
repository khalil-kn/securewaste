"""D1 (SCRUM-40): a fresh install must not crash before `flask init-db` has been run."""

import io

import pymupdf

from securewaste import create_app


def test_pdf_retention_works_on_a_fresh_database(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "WTF_CSRF_ENABLED": False,
            "STORAGE_DIR": tmp_path / "s",
            "DATABASE_PATH": tmp_path / "new.db",
        }
    )
    doc = pymupdf.open()
    doc.new_page().insert_text((72, 72), "Contact sana@example.tn")
    form = {"file": (io.BytesIO(doc.tobytes()), "a.pdf"), "redact_pdf": "yes"}
    response = app.test_client().post("/documents", data=form, content_type="multipart/form-data")
    assert response.status_code == 200
    assert "/redact" in response.get_data(as_text=True)


def test_existing_data_survives_the_schema_check(app_factory, tmp_path):
    app = app_factory()
    from securewaste.db import connection

    with app.app_context():
        db = connection.get_db()
        before = db.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]
        connection._ensured.clear()  # simulate a restart
        connection.close_db()
        assert connection.get_db().execute("SELECT count(*) FROM sqlite_master").fetchone()[0] == before
