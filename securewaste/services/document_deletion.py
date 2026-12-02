"""Remove retained documents and their sanitized copies."""

from pathlib import Path
from uuid import UUID

from securewaste.db.repositories import (
    get_document,
    list_document_redactions,
    delete_document,
)


def validated_path(directory, filename, extension):

    expected = str(UUID(Path(filename).stem)) + extension

    if filename != expected:
        raise ValueError("Invalid stored filename")

    directory = Path(directory).resolve()
    target = directory / expected

    if target.is_symlink():
        raise ValueError("Symbolic links are not allowed")

    if target.resolve().parent != directory:
        raise ValueError("Invalid storage path")

    return target


def remove_document(conn, storage_dir, document_id):

    document = get_document(conn, document_id)

    if document is None:
        return False

    storage = Path(storage_dir)

    if document["file_type"] not in ("pdf", "txt"):
        raise ValueError("Invalid document type")

    original = validated_path(
        storage / "originals",
        document["stored_name"],
        "." + document["file_type"],
    )

    redactions = list_document_redactions(conn, document_id)

    outputs = []

    for redaction in redactions:

        expected = str(UUID(redaction["id"])) + ".pdf"

        if redaction["output_name"] != expected:
            raise ValueError("Invalid redaction filename")

        outputs.append(
            validated_path(
                storage / "sanitized",
                expected,
                ".pdf",
            )
        )

    for output in outputs:
        output.unlink(missing_ok=True)

    original.unlink(missing_ok=True)

    with conn:
        return delete_document(conn, document_id)
