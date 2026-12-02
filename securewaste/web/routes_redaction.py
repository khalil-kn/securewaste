"""Local PDF redaction endpoints."""

from flask import (
    Blueprint,
    abort,
    render_template,
)

from securewaste.db.connection import get_db
from securewaste.db.repositories import (
    get_document,
    get_latest_completed_scan,
    list_findings,
)

bp = Blueprint("redaction", __name__)


@bp.get("/documents/<document_id>/redact")
def select_findings(document_id):
    conn = get_db()

    document = get_document(conn, document_id)

    if document is None:
        abort(404)

    if document["file_type"] != "pdf":
        abort(409)

    scan = get_latest_completed_scan(conn, document_id)

    if scan is None:
        abort(409)

    findings = list_findings(conn, scan["id"])

    return render_template(
        "redact.html",
        document=document,
        scan_id=scan["id"],
        findings=findings,
        error=None,
    )



from flask import current_app, request, redirect, url_for
from securewaste.core.errors import ExtractionFailed
from securewaste.services.redaction_execution import execute_redaction


@bp.post("/documents/<document_id>/redactions")
def create_redaction(document_id):

    conn = get_db()
    document = get_document(conn, document_id)

    if document is None:
        abort(404)

    if document["file_type"] != "pdf":
        abort(409)

    scan = get_latest_completed_scan(conn, document_id)

    if scan is None:
        abort(409)

    if request.form.get("scan_id") != scan["id"]:
        abort(409)

    selected_ids = set(request.form.getlist("finding_ids"))

    if not selected_ids:
        abort(400)

    available = {
        row["id"]: row
        for row in list_findings(conn, scan["id"])
    }

    if not selected_ids.issubset(available):
        abort(400)

    selected = [
        row for finding_id, row in available.items()
        if finding_id in selected_ids
    ]

    try:
        redaction_id = execute_redaction(
            conn,
            current_app.config,
            document,
            scan,
            selected,
        )

    except FileNotFoundError:
        abort(404)

    except (ValueError, ExtractionFailed):
        abort(409)

    return redirect(
        url_for(
            "redaction.redaction_result",
            redaction_id=redaction_id,
        ),
        code=303,
    )



from securewaste.db.repositories import (
    get_redaction,
    list_redaction_items,
)


@bp.get("/redactions/<redaction_id>")
def redaction_result(redaction_id):

    conn = get_db()

    redaction = get_redaction(conn, redaction_id)

    if redaction is None:
        abort(404)

    items = list_redaction_items(conn, redaction_id)

    return render_template(
        "redaction_result.html",
        redaction=redaction,
        items=items,
    )



from pathlib import Path
from uuid import UUID
from flask import send_file
from werkzeug.utils import secure_filename


@bp.get("/redactions/<redaction_id>/download")
def download_redaction(redaction_id):

    conn = get_db()

    redaction = get_redaction(conn, redaction_id)

    if redaction is None:
        abort(404)

    if redaction["status"] != "verified":
        abort(404)

    document = get_document(conn, redaction["document_id"])

    if document is None:
        abort(404)

    try:
        expected_name = str(UUID(redaction_id)) + ".pdf"
    except ValueError:
        abort(404)

    if redaction["output_name"] != expected_name:
        abort(404)

    directory = (
        Path(current_app.config["STORAGE_DIR"])
        / "sanitized"
    ).resolve()

    output = directory / expected_name

    if output.is_symlink() or not output.is_file():
        abort(404)

    if output.resolve().parent != directory:
        abort(404)

    stem = secure_filename(
        Path(document["display_name"]).stem
    ) or "document"

    response = send_file(
        output,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=stem + "__SANITIZED.pdf",
        max_age=0,
        conditional=False,
        etag=False,
    )

    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"

    return response



from securewaste.services.document_deletion import remove_document


@bp.post("/documents/<document_id>/delete")
def delete_retained_document(document_id):

    try:
        deleted = remove_document(
            get_db(),
            current_app.config["STORAGE_DIR"],
            document_id,
        )

    except ValueError:
        abort(409)

    except OSError:
        current_app.logger.warning("Document deletion failed")
        abort(500)

    if not deleted:
        abort(404)

    return redirect(
        url_for("redaction.retained_documents"),
        code=303,
    )



from securewaste.db.repositories import (
    list_documents,
    list_document_redactions,
)


@bp.get("/documents")
def retained_documents():

    conn = get_db()

    documents = list_documents(conn)

    entries = [
        {
            "document": document,
            "redactions": list_document_redactions(
                conn, document["id"]
            ),
        }
        for document in documents
    ]

    return render_template(
        "retained_documents.html",
        entries=entries,
    )
