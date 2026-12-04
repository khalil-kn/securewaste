"""Sprint 5 independent holdout evaluation (SCRUM-40).

    python -m scripts.evaluate_holdout_s5

Runs the classifier exactly as the app does (predict_classification_v3_dict: ML + rules + review policy) and ML
only, for both committed models, on tests/fixtures/holdout_s5/holdout.jsonl. Writes:
  docs/evidence/s5/holdout_predictions.csv   one row per document and configuration
  docs/evidence/s5/holdout_risk.csv          risk score/level per document (findings only)
  docs/evidence/s5/ml-holdout-metrics.md     confusion matrices, per-class and macro metrics, review/fallback rates
A prediction that raises counts as the string "ERROR" (always wrong) so failures are never hidden.
Deterministic: no timestamps, fixed order.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
from contextlib import contextmanager
from pathlib import Path

from sklearn.metrics import classification_report, confusion_matrix

from scripts.evaluate_ml import MODELS, RANK
from securewaste.core.extraction import PageText
from securewaste.core.ml_classifier import LABELS, predict_classification_v3_dict
from securewaste.core.risk import assess
from securewaste.services.detect_service import detect_pages

HOLDOUT = Path("tests/fixtures/holdout_s5/holdout.jsonl")
OUT = Path("docs/evidence/s5")
SHORT = {"Public": "Pub", "Internal": "Int", "Confidential": "Conf", "Highly Confidential": "HConf", "ERROR": "Err"}


def load_holdout() -> list[dict]:
    return [json.loads(line) for line in HOLDOUT.read_text(encoding="utf-8").splitlines() if line.strip()]


@contextmanager
def model_path(path: Path):
    previous = os.environ.get("SECUREWASTE_MODEL_PATH")
    os.environ["SECUREWASTE_MODEL_PATH"] = str(path)
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("SECUREWASTE_MODEL_PATH", None)
        else:
            os.environ["SECUREWASTE_MODEL_PATH"] = previous


def predict(text: str, mode: str) -> dict:
    try:
        result = predict_classification_v3_dict(text)
    except Exception as exc:  # noqa: BLE001 - every failure must show up in the metrics
        return {"label": "ERROR", "confidence": None, "source": type(exc).__name__, "review": True, "reason": "error"}
    if mode == "ml":
        return {
            "label": result["ml_label"] or "ERROR",
            "confidence": result["ml_confidence"],
            "source": "ml_only",
            "review": None,
            "reason": "",
        }
    return {
        "label": result["label"],
        "confidence": result["confidence"],
        "source": result["decision_source"],
        "review": result["requires_review"],
        "reason": result["review_reason"] or "",
    }


def run() -> list[dict]:
    rows = []
    docs = load_holdout()
    for model, path in MODELS.items():
        with model_path(path):
            for mode in ("hybrid", "ml"):
                for doc in docs:
                    p = predict(doc["text"], mode)
                    rows.append({"model": model, "mode": mode, "id": doc["id"], "format": doc["format"],
                                 "expected": doc["label"], "predicted": p["label"],
                                 "confidence": "" if p["confidence"] is None else f"{p['confidence']:.3f}",
                                 "decision_source": p["source"], "requires_review": p["review"],
                                 "review_reason": p["reason"]})  # fmt: skip
    return rows


def _section(rows: list[dict], model: str, mode: str) -> list[str]:
    sel = [r for r in rows if r["model"] == model and r["mode"] == mode]
    y_true = [r["expected"] for r in sel]
    y_pred = [r["predicted"] for r in sel]
    report = classification_report(y_true, y_pred, labels=LABELS, output_dict=True, zero_division=0)
    matrix = confusion_matrix(y_true, y_pred, labels=[*LABELS, "ERROR"])
    under = [r for r in sel if r["predicted"] == "ERROR" or RANK[r["predicted"]] < RANK[r["expected"]]]
    over = [r for r in sel if r["predicted"] != "ERROR" and RANK[r["predicted"]] > RANK[r["expected"]]]
    n = len(sel)
    lines = [
        f"### {model} · {'hybrid, as used by the app' if mode == 'hybrid' else 'ML only'}",
        "",
        f"Accuracy **{report['accuracy']:.1%}** · macro F1 **{report['macro avg']['f1-score']:.3f}** · "
        f"under-classified **{len(under)}** · over-classified {len(over)} · errors "
        f"{sum(r['predicted'] == 'ERROR' for r in sel)} · n = {n}",
    ]
    if mode == "hybrid":
        review = sum(r["requires_review"] is True for r in sel)
        fallback = sum(r["decision_source"] == "rule_based" for r in sel)
        override = sum(r["decision_source"] == "rule_override" for r in sel)
        lines.append(
            f"Review rate {review / n:.0%} ({review}) · rule override {override / n:.0%} ({override}) · "
            f"model fallback {fallback / n:.0%} ({fallback})"
        )
    lines += ["", "| Class | Precision | Recall | F1 | Support |", "|---|---|---|---|---|"]
    for label in LABELS:
        m = report[label]
        cells = f"{m['precision']:.2f} | {m['recall']:.2f} | {m['f1-score']:.2f} | {m['support']:.0f}"
        lines.append(f"| {label} | {cells} |")
    m = report["macro avg"]
    lines.append(f"| **macro avg** | {m['precision']:.2f} | {m['recall']:.2f} | {m['f1-score']:.2f} | {n} |")
    heads = [SHORT[label] for label in [*LABELS, "ERROR"]]
    lines += ["", "Confusion matrix (rows = expected, columns = predicted):", "", "| | " + " | ".join(heads) + " |"]
    lines += ["|---" * (len(heads) + 1) + "|"]
    lines += [f"| **{heads[i]}** | " + " | ".join(map(str, row)) + " |" for i, row in enumerate(matrix[:4])]
    if under:
        lines += ["", "Under-classified (dangerous) documents: " + ", ".join(
            f"{r['id']} ({SHORT[r['expected']]}→{SHORT[r['predicted']]})" for r in under)]  # fmt: skip
    return [*lines, ""]


RISK_LEVELS = ("informational", "low", "medium", "high", "critical")


def risk_rows() -> list[dict]:
    """Risk is computed from detected findings only (no model); same engine and defaults as the app."""
    out = []
    for doc in load_holdout():
        findings = detect_pages([PageText(page_number=1, text=doc["text"])], [], 0.3, b"holdout-only-hmac-key")
        result = assess(findings)
        out.append({"id": doc["id"], "expected": doc["label"], "score": result.score, "level": result.level.value,
                    "categories": " ".join(sorted({f.category.value for f in findings}))})  # fmt: skip
    return out


def _risk_section(risks: list[dict]) -> list[str]:
    lines = [
        "### Risk engine on the same documents (findings only, no model)",
        "",
        "| Expected label | " + " | ".join(RISK_LEVELS) + " |",
        "|---" * (len(RISK_LEVELS) + 1) + "|",
    ]
    for label in LABELS:
        sel = [r for r in risks if r["expected"] == label]
        lines.append(f"| {label} | " + " | ".join(str(sum(r["level"] == lv for r in sel)) for lv in RISK_LEVELS) + " |")
    missed = [
        r["id"] for r in risks if r["expected"] == "Highly Confidential" and r["level"] not in ("high", "critical")
    ]
    lines += ["", f"Highly Confidential documents below *high* risk ({len(missed)}): " + (", ".join(missed) or "none")]
    return [*lines, ""]


def render(rows: list[dict], risks: list[dict]) -> str:
    digest = hashlib.sha256(HOLDOUT.read_bytes()).hexdigest()
    lines = [
        "# Sprint 5 holdout metrics (generated)",
        "",
        "Generated by `python -m scripts.evaluate_holdout_s5`; do not edit. Analysis: `docs/ml-evaluation-s5.md`.",
        f"Holdout SHA-256 `{digest}` · models: "
        + ", ".join(f"{m} `{hashlib.sha256(p.read_bytes()).hexdigest()[:16]}`" for m, p in MODELS.items()),
        "",
    ]
    for model in MODELS:
        for mode in ("hybrid", "ml"):
            lines += _section(rows, model, mode)
    lines += _risk_section(risks)
    return "\n".join(lines).rstrip() + "\n"


def main() -> None:
    rows, risks = run(), risk_rows()
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / "holdout_predictions.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    with (OUT / "holdout_risk.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(risks[0]))
        writer.writeheader()
        writer.writerows(risks)
    (OUT / "ml-holdout-metrics.md").write_text(render(rows, risks), encoding="utf-8")
    print(f"Wrote {OUT}/holdout_predictions.csv and {OUT}/ml-holdout-metrics.md")


if __name__ == "__main__":
    main()
