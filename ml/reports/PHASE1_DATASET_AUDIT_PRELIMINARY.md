# Phase 1 — Dataset audit: preliminary findings

**Source:** `ml/dataset/urls.csv` on `feat/monetization-foundation`  
**Audit date:** 2027-01-02  
**Status:** Preliminary static inspection. A reproducible CI workflow now runs the read-only audit, trains a separate candidate, and compares it with the production baseline on identical held-out test rows. Final numeric results are published as workflow artifacts; no model is promoted automatically.

## Dataset composition

| Measure | Result |
|---|---:|
| Total URLs | 235,370 |
| Legitimate (label 0) | 134,850 (57.29%) |
| Phishing (label 1) | 100,520 (42.71%) |
| Existing train split | 188,296 |
| Existing test split | 47,074 |
| Exact duplicate URL rows | 0 |
| Canonical duplicate groups (after scheme/www normalization) | 1,795 |
| Redundant rows in canonical duplicates | 1,806 |
| Canonical groups with conflicting labels | 42 |

The canonical duplicate check is intentionally stricter than exact string equality. For example, the same hostname/path represented with and without `www.` or with different explicit schemes can be a duplicate after normalization. The 42 conflicting-label groups need manual/source-level review; do not automatically choose a label.

## Important distribution warning

In this dataset snapshot:

| URL property | Legitimate | Phishing |
|---|---:|---:|
| Non-root path present | 0 | 28,507 |
| Query string present | 0 | 6,134 |
| HTTPS | 134,850 | 48,885 |
| HTTP | 0 | 51,635 |

This is a major dataset shortcut risk. A model trained on complete URL strings could learn that any non-root path or query means phishing, which would create false positives on normal login pages, search pages, product pages, and other legitimate URLs. Therefore the full-URL model added in this branch is a **candidate experiment only**, not a production replacement.

## Required remediation before model promotion

1. Resolve or quarantine the 42 canonical URL groups with conflicting labels using source timestamps and trusted labeling evidence.
2. Add independently sourced legitimate URLs containing realistic paths and query strings, including authentication, search, commerce, documentation, and redirect use cases.
3. Preserve domain/time separation when creating train, validation, and test partitions.
4. Compare hostname-only baseline and full-URL candidate on identical held-out examples.
5. Review false positives and false negatives by URL structure, hosting provider, domain age, and brand impersonation patterns.
6. Require the candidate to improve recall/F2 without exceeding the false-positive ceiling on the same test rows; do not rely on validation-only results.
7. Confirm all regression tests pass and review the candidate artifact before any production rollout.
8. Obtain a temporal or independent external benchmark before deployment.

## Reproducible commands

```bash
python -m ml.dataset.audit_dataset
python -m ml.training.train_full_url_candidate
python -m pytest -q tests/test_dataset_audit.py
```

The audit command writes `ml/reports/dataset_audit.json`. Candidate training writes `ml/models/url_full_candidate.joblib` and `ml/reports/url_full_candidate_evaluation.json`; it does not overwrite the current production model.

## Scope limitations

This static inspection does not establish whether any of the 42 conflicting labels are objectively wrong, nor does it establish current live maliciousness of a URL. URL threat status changes over time. It also does not substitute for executing the complete dataset audit, training candidate, full regression suite, and independent validation.
