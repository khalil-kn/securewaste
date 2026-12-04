"""Sprint 5 performance and reliability benchmark (SCRUM-40).

    python -m scripts.benchmark_s5                 # writes docs/evidence/s5/benchmark.{json,md}
    CLOUD_DATABASE_URL=postgresql://... python -m scripts.benchmark_s5   # also retests the cloud API after an outage

Measures upload-to-result wall time of POST /documents in-process (Flask test client, temporary SQLite/storage),
so network time is excluded. Each normal case: 1 warm-up, then 10 runs; median, min-max and p95 (nearest rank;
descriptive only at n=10). Outage and concurrency cases use isolated local servers only. Never logs content.
All inputs are generated synthetic data.
"""

from __future__ import annotations

import io
import json
import os
import platform
import re
import secrets
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import version
from pathlib import Path

import pymupdf
import requests
from werkzeug.serving import make_server

OUT = Path("docs/evidence/s5")
FIXTURES = Path("tests/fixtures")
RUNS = 10

os.environ.setdefault("SECUREWASTE_SECRET_KEY", "bench-" + secrets.token_hex(16))
os.environ.setdefault("SECUREWASTE_HMAC_KEY", "bench-" + secrets.token_hex(16))

from securewaste import create_app  # noqa: E402
from securewaste.db.connection import init_db  # noqa: E402

# --- inputs ------------------------------------------------------------------------------------


def pdf(pages: int, line: str = "Contact sana{i}@example.tn or +216 98 123 {i:03d}. Fictional test page {i}.") -> bytes:
    doc = pymupdf.open()
    for i in range(pages):
        doc.new_page().insert_text((72, 72), line.format(i=i % 1000))
    return doc.tobytes()


def inputs() -> dict[str, tuple[str, bytes]]:
    return {
        "TXT short (1 KB)": ("short.txt", ("Meeting notes. Contact sana@example.tn, +216 98 123 456.\n" * 18).encode()),
        "PDF 1 page": ("one.pdf", pdf(1)),
        "PDF 2 pages (F01 Google Docs)": ("hr.pdf", (FIXTURES / "acceptance_s5/hr_detection_test.pdf").read_bytes()),
        "PDF 3 pages (F02)": ("multi.pdf", (FIXTURES / "acceptance_s5/multipage_test.pdf").read_bytes()),
        "PDF 10 pages": ("ten.pdf", pdf(10)),
        "PDF 100 pages (page limit)": ("hundred.pdf", pdf(100)),
        "TXT 1.9 M chars (near text limit)": ("big.txt", (b"plain words without findings " * 66_000)[:1_900_000]),
    }


BOUNDARY = {
    "PDF 101 pages (over page limit)": ("over.pdf", pdf(101), {}),
    "File 10 MB + 1 byte (over size limit)": ("huge.txt", b"a" * (10 * 1024 * 1024 + 1), {}),
    "TXT 2,000,001 chars (over text limit)": ("toolong.txt", b"a" * 2_000_001, {}),
    "Malformed PDF": ("broken.pdf", b"%PDF-1.7\n1 0 obj << broken", {}),
    "Image-only PDF (no text layer)": ("scan.pdf", (FIXTURES / "image_only.pdf").read_bytes(), {}),
    "Empty TXT": ("empty.txt", b"", {}),
}


# --- helpers -----------------------------------------------------------------------------------


def summary(samples: list[float]) -> dict:
    ordered = sorted(samples)
    p95 = ordered[max(0, -(-95 * len(ordered) // 100) - 1)]  # nearest rank
    return {
        "n": len(samples),
        "median_ms": round(statistics.median(samples) * 1000, 1),
        "min_ms": round(ordered[0] * 1000, 1),
        "max_ms": round(ordered[-1] * 1000, 1),
        "p95_ms": round(p95 * 1000, 1),
    }


def scanner(tmp: Path, **config):
    app = create_app(
        {"TESTING": True, "WTF_CSRF_ENABLED": False, "STORAGE_DIR": tmp / "storage", "DATABASE_PATH": tmp / "t.db"}
        | config
    )
    with app.app_context():
        init_db()
    return app


def post(client, name: str, data: bytes):
    start = time.perf_counter()
    response = client.post("/documents", data={"file": (io.BytesIO(data), name)}, content_type="multipart/form-data")
    return time.perf_counter() - start, response.status_code


def measure(client, name: str, data: bytes, runs: int = RUNS) -> dict:
    post(client, name, data)  # warm-up
    results = [post(client, name, data) for _ in range(runs)]
    statuses = sorted({status for _, status in results})
    return summary([t for t, _ in results]) | {"bytes": len(data), "status": statuses,
                                                "success": sum(s == 200 for _, s in results)}  # fmt: skip


class Blackhole:
    """A TCP port that accepts connections but never answers (simulates a hung API or database)."""

    def __enter__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        return self

    def __exit__(self, *exc):
        self.sock.close()


def closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# --- scenarios ---------------------------------------------------------------------------------


def latency(tmp: Path) -> dict:
    client = scanner(tmp / "lat").test_client()
    return {label: measure(client, name, data) for label, (name, data) in inputs().items()}


def boundaries(tmp: Path) -> dict:
    client = scanner(tmp / "bnd").test_client()
    return {label: measure(client, name, data, runs=3) for label, (name, data, _cfg) in BOUNDARY.items()}


def fallback_and_offline(tmp: Path) -> dict:
    name, data = inputs()["PDF 2 pages (F01 Google Docs)"]
    out = {"Normal (model loaded, sync off)": measure(scanner(tmp / "n").test_client(), name, data)}
    os.environ["SECUREWASTE_MODEL_PATH"] = str(tmp / "missing.pkl")
    try:
        out["Model missing (rule fallback)"] = measure(scanner(tmp / "f").test_client(), name, data)
    finally:
        os.environ.pop("SECUREWASTE_MODEL_PATH")
    token = "bench-token-not-a-secret"  # noqa: S105
    sync = {"SYNC_ENABLED": True, "CLOUD_API_TOKEN": token, "SYNC_TIMEOUT_SECONDS": 3.0}
    refused = scanner(tmp / "r", CLOUD_API_URL=f"http://127.0.0.1:{closed_port()}", **sync).test_client()
    out["Cloud refused (port closed)"] = measure(refused, name, data, runs=3)
    with Blackhole() as hole:
        hung = scanner(tmp / "h", CLOUD_API_URL=f"http://127.0.0.1:{hole.port}", **sync).test_client()
        out["Cloud hung (timeout 3 s)"] = measure(hung, name, data, runs=3)
    return out


def database_outage() -> dict:
    from cloud_api.app import create_app as cloud_app
    from cloud_api.auth import Role, new_credential, parse_credentials
    from cloud_api.config import Settings

    token, entry = new_credential(Role.EMPLOYEE, "11111111-2222-3333-4444-555555555555", 3600)
    credentials = parse_credentials(entry)
    headers = {"Authorization": f"Bearer {token}"}

    def event():
        return {"event_id": str(uuid.uuid4()), "timestamp": "2026-12-04T10:00:00Z", "classification": "Internal",
                "risk": "Low", "counts": {"email": 1, "phone": 0, "keyword": 0}}  # fmt: skip

    def call(url: str, runs: int = 3) -> dict:
        client = cloud_app(Settings(database_url=url, auth_mode="environment"), credentials=credentials).test_client()
        results = []
        for _ in range(runs):
            start = time.perf_counter()
            status = client.post("/api/v1/scans", json=event(), headers=headers).status_code
            results.append((time.perf_counter() - start, status))
        return summary([t for t, _ in results]) | {"status": sorted({s for _, s in results})}

    out = {"DB refused (port closed)": call(f"postgresql://bench@127.0.0.1:{closed_port()}/none")}
    with Blackhole() as hole:
        out["DB hung (connect_timeout 5 s)"] = call(f"postgresql://bench@127.0.0.1:{hole.port}/none", runs=2)
    if os.environ.get("CLOUD_DATABASE_URL"):
        out["DB restored (real PostgreSQL)"] = call(os.environ["CLOUD_DATABASE_URL"])
    return out


def concurrency(tmp: Path) -> dict:
    app = scanner(tmp / "c")
    server = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}/documents"

    def one(k: int):
        body = " ".join(f"user{k}x{i}@example.tn" for i in range(k)).encode()  # request k has exactly k findings
        start = time.perf_counter()
        r = requests.post(url, files={"file": (f"c{k}.txt", body)}, timeout=60)
        found = re.search(r"Distinct findings</dt><dd[^>]*>(\d+)<", r.text)
        return time.perf_counter() - start, r.status_code, int(found.group(1)) if found else -1, k

    out = {}
    try:
        for workers in (1, 2, 5):
            with ThreadPoolExecutor(workers) as pool:
                rows = list(pool.map(one, range(1, workers + 1)))
            out[f"{workers} parallel request(s)"] = summary([t for t, *_ in rows]) | {
                "status": sorted({s for _, s, *_ in rows}),
                "isolated": all(found == k for _, _, found, k in rows),
            }
    finally:
        server.shutdown()
    return out


def environment() -> dict:
    commit = subprocess.run(  # noqa: S603
        ["git", "rev-parse", "--short", "HEAD"],  # noqa: S607 - developer tool, fixed arguments
        capture_output=True,
        text=True,
    ).stdout.strip()
    return {
        "commit": commit,
        "os": platform.platform(),
        "cpu_count": os.cpu_count(),
        "python": sys.version.split()[0],
        "packages": {p: version(p) for p in ("flask", "pymupdf", "scikit-learn", "psycopg", "werkzeug")},
        "sync_default": "disabled",
        "runs_per_case": RUNS,
    }


def render(results: dict) -> str:
    lines = ["# Sprint 5 benchmark results (generated)", "", "Generated by `python -m scripts.benchmark_s5`.", ""]
    lines += ["```json", json.dumps(results["environment"], indent=2), "```", ""]
    for section, rows in results.items():
        if section == "environment":
            continue
        keys = sorted({k for row in rows.values() for k in row}, key=lambda k: (not k.endswith("_ms"), k))
        lines += [f"## {section}", "", "| Case | " + " | ".join(keys) + " |", "|---" * (len(keys) + 1) + "|"]
        lines += [f"| {case} | " + " | ".join(str(row.get(k, "")) for k in keys) + " |" for case, row in rows.items()]
        lines.append("")
    return "\n".join(lines)


def main() -> None:
    if not (FIXTURES / "image_only.pdf").exists():  # generated, git-ignored fixture
        from scripts.make_fixtures import make_fixtures

        make_fixtures()
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        results = {
            "environment": environment(),
            "Latency (normal inputs)": latency(tmp),
            "Boundary, malformed and empty inputs": boundaries(tmp),
            "Model fallback and offline sync": fallback_and_offline(tmp),
            "Cloud API with database outage": database_outage(),
            "Concurrent requests (threaded local server)": concurrency(tmp),
        }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "benchmark.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    (OUT / "benchmark.md").write_text(render(results), encoding="utf-8")
    print(f"Wrote {OUT}/benchmark.json and {OUT}/benchmark.md")


if __name__ == "__main__":
    main()
