"""Reproducible quality audit for the PhishGuard URL dataset.

Run from the repository root:
    python -m ml.dataset.audit_dataset

The audit is read-only with respect to source datasets and writes reports to
ml/reports/. It deliberately does not infer that a URL is malicious from
syntax alone; it reports data-quality and distribution signals for review.
"""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd

from ml.features.extract_features import normalize_url
from ml.training.domain_utils import get_domain_group

BASE_DIR = Path(__file__).resolve().parents[2]
DATASET_PATH = BASE_DIR / "ml" / "dataset" / "urls.csv"
SPLIT_DIR = BASE_DIR / "ml" / "dataset" / "splits"
REPORT_PATH = BASE_DIR / "ml" / "reports" / "dataset_audit.json"


def _safe_parse(value: str):
    try:
        parsed = urlsplit(normalize_url(value))
        return parsed if parsed.hostname else None
    except (TypeError, ValueError):
        return None


def audit_frame(df: pd.DataFrame, train: pd.DataFrame | None = None,
                test: pd.DataFrame | None = None) -> dict:
    required = {"url", "label"}
    missing_columns = sorted(required - set(df.columns))
    if missing_columns:
        raise ValueError(f"Dataset is missing required columns: {missing_columns}")

    work = df[["url", "label"]].copy()
    work["url"] = work["url"].astype("string").str.strip()
    labels = pd.to_numeric(work["label"], errors="coerce")
    valid_label = labels.isin([0, 1])
    nonempty_url = work["url"].notna() & work["url"].ne("")
    valid_rows = valid_label & nonempty_url
    work["label_numeric"] = labels
    work["normalized"] = work["url"].map(
        lambda value: normalize_url(value) if pd.notna(value) else ""
    )
    work["parsed"] = work["url"].map(
        lambda value: _safe_parse(value) if pd.notna(value) else None
    )
    work["hostname"] = work["parsed"].map(
        lambda parsed: parsed.hostname.lower() if parsed else ""
    )
    work["domain_group"] = work["url"].map(
        lambda value: get_domain_group(value) if pd.notna(value) else "unknown"
    )
    work["has_path"] = work["parsed"].map(
        lambda parsed: bool(parsed and parsed.path not in ("", "/"))
    )
    work["has_query"] = work["parsed"].map(
        lambda parsed: bool(parsed and parsed.query)
    )
    work["scheme"] = work["parsed"].map(
        lambda parsed: parsed.scheme.lower() if parsed else ""
    )

    valid = work.loc[valid_rows].copy()
    exact_duplicate_rows = int(valid["url"].duplicated(keep=False).sum())
    normalized_duplicate_rows = int(valid["normalized"].duplicated(keep=False).sum())
    exact_conflicts = int(
        (valid.groupby("url")["label_numeric"].nunique() > 1).sum()
    )
    normalized_conflicts = int(
        (valid.groupby("normalized")["label_numeric"].nunique() > 1).sum()
    )

    class_counts = {
        "legitimate_0": int((valid["label_numeric"] == 0).sum()),
        "phishing_1": int((valid["label_numeric"] == 1).sum()),
    }
    total_valid = len(valid)
    class_percentages = {
        key: round(value / total_valid * 100, 4) if total_valid else 0.0
        for key, value in class_counts.items()
    }

    def distribution(column: str) -> dict:
        grouped = valid.groupby([column, "label_numeric"], dropna=False).size()
        return {
            str(key): {
                "legitimate": int(grouped.get((key, 0), 0)),
                "phishing": int(grouped.get((key, 1), 0)),
            }
            for key in valid[column].value_counts(dropna=False).index
        }

    result = {
        "records": {
            "total": int(len(work)),
            "valid_url_and_binary_label": int(valid_rows.sum()),
            "invalid_or_missing_url_or_label": int((~valid_rows).sum()),
            "missing_url": int(work["url"].isna().sum()),
            "empty_url": int(work["url"].fillna("").eq("").sum()),
            "invalid_or_non_binary_label": int((~valid_label).sum()),
        },
        "classes": {"counts": class_counts, "percentages": class_percentages},
        "duplicates": {
            "exact_duplicate_rows_including_repeats": exact_duplicate_rows,
            "normalized_duplicate_rows_including_repeats": normalized_duplicate_rows,
            "exact_url_groups_with_conflicting_labels": exact_conflicts,
            "normalized_url_groups_with_conflicting_labels": normalized_conflicts,
        },
        "url_structure_by_class": {
            "path_presence": distribution("has_path"),
            "query_presence": distribution("has_query"),
            "scheme": distribution("scheme"),
        },
        "domains": {
            "unique_hostnames": int(valid["hostname"].nunique()),
            "unique_registered_domain_groups": int(valid["domain_group"].nunique()),
            "empty_or_unparseable_hostnames": int(valid["hostname"].eq("").sum()),
        },
        "split_integrity": None,
        "review_flags": [],
    }

    if train is not None and test is not None:
        for name, frame in (("train", train), ("test", test)):
            if not {"url", "label"}.issubset(frame.columns):
                raise ValueError(f"{name} split must contain url and label")
        train_groups = set(train["url"].map(get_domain_group))
        test_groups = set(test["url"].map(get_domain_group))
        overlap = sorted(train_groups & test_groups)
        result["split_integrity"] = {
            "train_records": int(len(train)),
            "test_records": int(len(test)),
            "train_domain_groups": int(len(train_groups)),
            "test_domain_groups": int(len(test_groups)),
            "overlapping_domain_groups": int(len(overlap)),
            "overlap_examples": overlap[:20],
        }

    flags = result["review_flags"]
    if exact_conflicts:
        flags.append("Exact URLs have conflicting labels; inspect and resolve before retraining.")
    if normalized_conflicts:
        flags.append("Canonicalized URLs have conflicting labels; inspect before retraining.")
    if result["duplicates"]["normalized_duplicate_rows_including_repeats"]:
        flags.append("Normalized duplicates exist; check whether deduplication happened before splitting.")
    if result["records"]["invalid_or_missing_url_or_label"]:
        flags.append("Invalid or missing URL/label rows exist.")
    if result["split_integrity"] and result["split_integrity"]["overlapping_domain_groups"]:
        flags.append("Registered-domain leakage exists between train and test.")
    path_dist = result["url_structure_by_class"]["path_presence"]
    query_dist = result["url_structure_by_class"]["query_presence"]
    if path_dist.get("False", {}).get("legitimate", 0) and not path_dist.get("True", {}).get("legitimate", 0):
        flags.append("Legitimate URLs may lack meaningful paths; full-URL models could learn a dataset shortcut.")
    if query_dist.get("False", {}).get("legitimate", 0) and not query_dist.get("True", {}).get("legitimate", 0):
        flags.append("Legitimate URLs may lack query strings; validate query-related signals on independent data.")

    return result


def main() -> None:
    if not DATASET_PATH.exists():
        raise FileNotFoundError(f"Dataset not found: {DATASET_PATH}")
    df = pd.read_csv(DATASET_PATH)
    train_path, test_path = SPLIT_DIR / "train.csv", SPLIT_DIR / "test.csv"
    train = pd.read_csv(train_path) if train_path.exists() else None
    test = pd.read_csv(test_path) if test_path.exists() else None
    report = audit_frame(df, train, test) if train is not None and test is not None else audit_frame(df)
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"Dataset audit saved to {REPORT_PATH}")


if __name__ == "__main__":
    main()
