# Phase 1 — Dataset audit and model evaluation

**Audit date:** 2027-01-02  
**Status:** Reproducible audit and candidate benchmark completed. The candidate remains separate from production.

## Dataset quality

| Measure | Result |
|---|---:|
| Total URLs | 235,370 |
| Valid URL + binary label | 235,370 |
| Legitimate | 134,850 (57.29%) |
| Phishing | 100,520 (42.71%) |
| Exact duplicate rows | 0 |
| Normalized duplicate rows (including repeats) | 316 |
| Exact URL groups with conflicting labels | 0 |
| Normalized URL groups with conflicting labels | 0 |
| Train / test | 188,296 / 47,074 |
| Registered-domain overlap between train and test | 0 |

The reproducible output is committed as `ml/reports/dataset_audit.json`. The audit found no missing URLs, empty URLs, invalid labels, or unparseable hostnames.

## Critical dataset shortcut

| URL property | Legitimate | Phishing |
|---|---:|---:|
| Non-root path | 0 | 27,284 |
| Query string | 0 | 6,071 |
| HTTPS | 134,850 | 48,885 |
| HTTP | 0 | 51,635 |

This is a severe class/feature imbalance. In this dataset, a legitimate URL never has a path or query string, and no legitimate URL uses HTTP. A full-URL model can exploit these collection artefacts instead of learning robust phishing characteristics. A random or domain-separated test split from the same source does not remove this bias.

## Candidate benchmark — same held-out test rows

The full canonical URL candidate was trained on all 188,296 training records. Its operating threshold was selected on a separate domain-grouped validation set (27,197 records), maximizing F2 while keeping validation false-positive rate at or below 1%.

| Metric | Production hostname-only model | Full-URL candidate |
|---|---:|---:|
| Accuracy | 82.23% | 99.34% |
| Precision | 98.27% | 99.53% |
| Recall | 59.44% | 98.92% |
| F1 | 74.07% | 99.23% |
| F2 | 64.54% | 99.04% |
| ROC AUC | 90.57% | 99.74% |
| PR AUC | 91.13% | 99.79% |
| False-positive rate | 0.779% | 0.345% |
| False negatives | 8,155 | 217 |
| False positives | 210 | 93 |

**Interpretation:** The candidate is substantially better on this dataset's held-out split, but these results are not yet evidence of real-world generalization. The dataset's perfect separation of legitimate vs phishing URLs by path/query/scheme is enough to explain much of the apparent gain. Therefore the candidate is explicitly marked `candidate_not_promoted`; the production model and production model files were not changed.

The detailed evaluation, including threshold curve and exact same-test baseline comparison, is available in the GitHub Actions artifact named `phase1-detection-evaluation` for workflow run 53302901777.

## Phase 1 implementation

- Added a reproducible, read-only dataset audit.
- Added a side-effect-free registered-domain utility so importing audit/training helpers does not execute the data-splitting script or rewrite split files.
- Added a full-URL candidate trainer with domain-grouped threshold selection, final refit on all training rows, and same-test comparison against the current production model.
- Added automated tests for audit behavior, registered-domain grouping, DNS-unavailable review behavior, risk-band consistency, and known Google service domains.
- Added an opt-in GitHub Actions experiment job that publishes the audit, evaluation report, and candidate model as an artifact.
- Kept production model artifacts unchanged.

## Validation

- Python regression suite: **341 passed**.
- Dashboard JavaScript syntax checks: **passed**.
- Dataset audit workflow: **passed**.
- Candidate training and same-test benchmark: **completed successfully**.
- Train/test registered-domain overlap: **0**.

## Required before production promotion

1. Add a substantial, independently sourced benign URL corpus containing real paths and query strings (login, search, checkout, documentation, account pages, redirects, etc.).
2. Add phishing examples served over HTTPS and examples with root-only URLs, so scheme/path/query are not class shortcuts.
3. Preserve domain and time separation when creating a new benchmark.
4. Re-run the same baseline/candidate comparison on that refreshed dataset and review false positives and false negatives by structure and hosting platform.
5. Run temporal and independent external validation, then assess probability calibration.
6. Only promote a candidate if it improves recall without unacceptable false positives on those independent evaluations.

## Commands

```bash
python -m ml.dataset.audit_dataset
python -m ml.training.train_full_url_candidate
python -m pytest -q
```

The candidate writes `ml/models/url_full_candidate.joblib` and `ml/reports/url_full_candidate_evaluation.json`; neither replaces the production model.
