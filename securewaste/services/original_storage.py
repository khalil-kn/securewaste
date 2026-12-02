"""Local storage of original PDFs for selective redaction."""

import hashlib
import os
from pathlib import Path
from uuid import UUID


def preserve_original(source, storage_dir, upload):
    """Preserve a validated PDF without overwriting another file."""

    source = Path(source)

    if upload.file_type != "pdf":
        raise ValueError("Only PDFs can be retained for redaction")

    expected_name = str(UUID(Path(upload.stored_name).stem)) + ".pdf"

    if upload.stored_name != expected_name:
        raise ValueError("Invalid stored filename")

    data = source.read_bytes()

    if len(data) != upload.size_bytes:
        raise ValueError("Original file size mismatch")

    if hashlib.sha256(data).hexdigest() != upload.sha256:
        raise ValueError("Original file integrity mismatch")

    directory = Path(storage_dir) / "originals"
    directory.mkdir(parents=True, exist_ok=True)

    destination = directory / expected_name

    os.link(source, destination)

    return destination
