# ML evaluation on an independent holdout (SCRUM-40)

Owner: Khalil Knaissi · Date: 4 Dec 2026 · Release candidate: `main` @ `42dd7fb` · Status: **ready for peer review**

## 1. Summary

- On 100 new documents the classifier has never seen, the app's classifier (baseline-v1, hybrid) reaches
  **64% accuracy, macro F1 0.64**, and **under-classifies 24 documents**, 9 of them Highly Confidential shown as
  Internal. The earlier "87.5%, 0 under-classifications" came from the 40 realistic cases, which had been used
  while tuning the rules; it does not hold on fresh data.
- ML confidence never exceeds 0.46 (baseline) or 0.56 (v3) on this text, below the 0.60 review threshold, so
  **100% of documents are flagged for human review**. The flag currently carries no information.
- The **risk engine** (findings only, separate from the label) first caught only 6 of 25 secret documents. After
  fix D5 (tuned on a separate development set) it reaches **23 of 25 critical**, with **no new false alarms** on
  the 50 Public/Internal documents. Because risk is independent, it now flags most secrets even when the label
  is wrong.
- **Decision: keep baseline-v1 in production.** candidate-v3 scores higher (73%) but its training data is not in
  the repository and it makes worse mistakes (3 Highly Confidential documents shown as **Public**).

None of these numbers is a production accuracy claim (section 6).

## 2. Holdout

| Item | Value |
|---|---|
| File | `tests/fixtures/holdout_s5/holdout.jsonl` (rules and provenance in its README) |
| Size | 100 documents, 25 per label; 92 English, 8 French; 25+ formats (e-mail, chat, ticket, env file, memo, form…) |
| Labels | Written and frozen before any prediction; SHA-256 `134d7153…aef3d`, checked by a test |
| Independence | Hand-written, not from the training templates. 0 exact and 0 near-duplicates (similarity ≥ 0.85) against train/val/test and the 40 realistic cases; highest similarity 0.64 |
| Use | Evaluation only. Never used for training, tuning or threshold calibration |

## 3. Method

`python -m scripts.evaluate_holdout_s5` runs `predict_classification_v3_dict`, exactly the call the results
page makes (ML + rules + review policy), and the ML-only label, for both committed models. Metrics come from
`sklearn.metrics.classification_report` / `confusion_matrix` with label order Public, Internal, Confidential,
Highly Confidential and `zero_division=0`. A prediction that raises is counted as `ERROR` (always wrong); none
occurred. Review rate = `requires_review`; fallback rate = `decision_source == rule_based`. Every per-document
result is in `docs/evidence/s5/holdout_predictions.csv`. Output is deterministic.

## 4. Results

| Model | Mode | Accuracy | Macro F1 | Under-classified | Over-classified | Review | Rule override | Fallback |
|---|---|---|---|---|---|---|---|---|
| **baseline-v1 (production)** | **hybrid** | **64%** | **0.644** | **24** | 12 | 100% | 7% | 0% |
| baseline-v1 | ML only | 58% | 0.587 | 31 | 11 | – | – | – |
| candidate-v3 | hybrid | 73% | 0.731 | 20 | 7 | 100% | 3% | 0% |
| candidate-v3 | ML only | 72% | 0.724 | 22 | 6 | – | – | – |

Production configuration (baseline-v1, hybrid):

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| Public | 0.74 | 0.56 | 0.64 | 25 |
| Internal | 0.47 | 0.88 | 0.61 | 25 |
| Confidential | 0.75 | 0.48 | 0.59 | 25 |
| Highly Confidential | 0.89 | 0.64 | 0.74 | 25 |
| **Macro average** | 0.71 | 0.64 | **0.64** | 100 |

| expected ↓ / predicted → | Public | Internal | Confidential | Highly Conf. |
|---|---|---|---|---|
| **Public** | 14 | 6 | 4 | 1 |
| **Internal** | 3 | 22 | 0 | 0 |
| **Confidential** | 2 | 10 | 12 | 1 |
| **Highly Confidential** | 0 | 9 | 0 | 16 |

French documents: 50% correct (4/8) vs 65% for English, too few to conclude anything except that French is weak.

## 5. Error analysis

**Highly Confidential → Internal (9, the most dangerous).** H077 chat password, H085 `JWT_SIGNING_SECRET=`,
H086 French password, H087 GitLab token, H089 `PGPASSWORD=`, H090 TOTP seed, H094 cloud root password, H098 PIN,
H099 `SONAR_TOKEN=`. Cause: the hybrid's own sensitive-pattern regexes (`ml_classifier.py`) only know a few
exact forms (`password=`, AWS, `sk_live_`, private-key blocks), and the model has only seen generated templates.
Consequence: the label tells the user the document is merely Internal. **Mitigation now in place:** the
independent risk card. After fix D5 the detection engine finds a secret in 23 of 25 of these documents and
shows **Critical** risk whatever the label says.

**Confidential → Internal/Public (12).** Salaries, HR notes, medical leave, prices, legal and M&A text. These
have no detectable identifier; only the model can catch them, and it has learned "Confidential = card/IBAN/label"
from the templates. Consequence: the most common confidential documents of an SME are labelled too low.

**Public → higher (11) and Internal over-prediction.** Harmless text with words such as *password*, *IBAN* or
*security* is pushed up. Costs reviewer time, not data.

**Review flag.** Every document is flagged (low confidence), so a reviewer cannot use it to prioritise.

## 6. Limitations

- Synthetic, short, mostly English documents written by one person; not representative of real organisations,
  languages, scanned or long documents. **No real-world or production accuracy is claimed.**
- 25 documents per class: one document moves a class recall by 4 points.
- The holdout was inspected once to find the detection defect D5. D5 was then tuned only on a separate
  development set (`tests/unit/test_secret_rule_dev.py`), but the *after-fix* risk numbers are **not blind**
  any more. A new untouched holdout is needed before quoting them as final.
- candidate-v3's training data and script are not in the repository; its results cannot be reproduced.
- Jira sets no accuracy threshold; none is proposed as a pass mark here.

## 7. Recommendations (need team approval)

1. Make the hybrid classifier use the detection engine's findings as its rule floor (one source of truth for
   secrets). After fix D5 the engine finds a secret in 8 of the 9 dangerous errors above.
2. Recalibrate the review threshold on a separate development set, so the flag selects a minority of documents.
3. Add realistic Confidential training data (HR, salary, medical, legal, pricing) in English and French, then
   retrain reproducibly from committed data, and evaluate on a **new** holdout.
4. Keep baseline-v1 until (3) is done. Do not promote candidate-v3 without its data.

Evidence: `docs/evidence/s5/ml-holdout-metrics.md` (before fixes), `docs/evidence/s5/after-fixes/` (after D1/D3/D5),
`docs/evidence/s5/holdout_predictions.csv`, `docs/evidence/s5/holdout_risk.csv`.
