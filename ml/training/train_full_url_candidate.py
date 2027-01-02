"""Train and evaluate a full-URL model as a candidate; never replace production.

Run:
    python -m ml.training.train_full_url_candidate

The candidate is accepted only after review of the untouched domain-separated
test results and independent temporal/external validation. This script writes
separate candidate artifacts and leaves the production model untouched.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import (
    accuracy_score, average_precision_score, confusion_matrix, f1_score,
    fbeta_score, precision_score, recall_score, roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler

from ml.features.extract_features import model_input, normalize_url
from ml.features.url_model_features import NumericURLFeatures
from ml.training.domain_utils import get_domain_group

BASE = Path(__file__).resolve().parents[2]
SPLITS = BASE / "ml" / "dataset" / "splits"
MODELS = BASE / "ml" / "models"
REPORTS = BASE / "ml" / "reports"
MAX_VALIDATION_FPR = 0.01
RANDOM_STATE = 42


def build_candidate() -> Pipeline:
    union = FeatureUnion([
        ("url_char_ngrams", TfidfVectorizer(
            analyzer="char", ngram_range=(2, 6), min_df=2,
            max_features=300_000, sublinear_tf=True, dtype=np.float32,
        )),
        ("numeric_url", Pipeline([
            ("extract", NumericURLFeatures()),
            ("scale", StandardScaler(with_mean=False)),
        ])),
    ])
    classifier = SGDClassifier(
        loss="log_loss", alpha=5e-5, max_iter=50, tol=1e-4,
        random_state=RANDOM_STATE, early_stopping=False,
        validation_fraction=0.1, n_iter_no_change=5, n_jobs=-1,
    )
    return Pipeline([("features", union), ("classifier", classifier)])


def _metrics(y_true, probabilities, threshold):
    predicted = probabilities >= threshold
    tn, fp, fn, tp = confusion_matrix(y_true, predicted, labels=[0, 1]).ravel()
    return {
        "accuracy": float(accuracy_score(y_true, predicted)),
        "precision": float(precision_score(y_true, predicted, zero_division=0)),
        "recall": float(recall_score(y_true, predicted, zero_division=0)),
        "f1": float(f1_score(y_true, predicted, zero_division=0)),
        "f2": float(fbeta_score(y_true, predicted, beta=2, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, probabilities)),
        "pr_auc": float(average_precision_score(y_true, probabilities)),
        "false_positive_rate": float(fp / (fp + tn)) if tn + fp else 0.0,
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
        "threshold": float(threshold),
    }


def _choose_threshold(y_true, probabilities):
    candidates = np.unique(np.quantile(probabilities, np.linspace(0.001, 0.999, 500)))
    rows = []
    for threshold in candidates:
        m = _metrics(y_true, probabilities, float(threshold))
        rows.append(m)
    acceptable = [row for row in rows if row["false_positive_rate"] <= MAX_VALIDATION_FPR]
    if not acceptable:
        raise RuntimeError("No validation threshold satisfies the configured FPR ceiling.")
    best = max(acceptable, key=lambda row: (row["f2"], row["precision"], row["recall"]))
    return best, rows


def main():
    train = pd.read_csv(SPLITS / "train.csv")
    test = pd.read_csv(SPLITS / "test.csv")
    for frame_name, frame in (("train", train), ("test", test)):
        if not {"url", "label"}.issubset(frame.columns):
            raise ValueError(f"{frame_name} split is missing url/label")
        if frame["url"].isna().any() or not set(frame["label"].unique()).issubset({0, 1}):
            raise ValueError(f"{frame_name} split contains invalid URLs or labels")

    # A URL model must see the complete canonical URL, not only its hostname.
    x_train = train["url"].map(normalize_url).to_numpy(dtype=object)
    x_test = test["url"].map(normalize_url).to_numpy(dtype=object)
    y_train = train["label"].to_numpy(dtype=int)
    y_test = test["label"].to_numpy(dtype=int)

    train_domains = set(train["url"].map(get_domain_group))
    test_domains = set(test["url"].map(get_domain_group))
    overlap = train_domains & test_domains
    if overlap:
        raise RuntimeError(
            f"Registered-domain leakage detected between train and test: {len(overlap)} groups."
        )

    # Keep domains disjoint between fit and threshold-selection validation.
    groups = train["url"].map(get_domain_group).to_numpy(dtype=object)
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.15, random_state=RANDOM_STATE)
    fit_idx, val_idx = next(splitter.split(x_train, y_train, groups=groups))
    model = build_candidate()
    started = time.time()
    model.fit(x_train[fit_idx].tolist(), y_train[fit_idx])

    val_prob = model.predict_proba(x_train[val_idx].tolist())[:, 1]
    best, threshold_curve = _choose_threshold(y_train[val_idx], val_prob)

    # Refit on all training domains after selecting the operating threshold.
    # The untouched test partition remains the only final evaluation set.
    model.fit(x_train.tolist(), y_train)
    elapsed = time.time() - started
    test_prob = model.predict_proba(x_test.tolist())[:, 1]
    test_metrics = _metrics(y_test, test_prob, best["threshold"])

    # Evaluate the current production model on the exact same held-out rows.
    # This is the fair comparison gate; do not compare metrics from different
    # splits or rely on the historical metadata alone.
    production_model_path = MODELS / "url_char_model.joblib"
    production_metadata_path = MODELS / "url_char_model_metadata.json"
    if not production_model_path.exists() or not production_metadata_path.exists():
        raise FileNotFoundError("Current production model and metadata are required for baseline comparison.")
    production_model = joblib.load(production_model_path)
    production_metadata = json.loads(production_metadata_path.read_text(encoding="utf-8"))
    baseline_threshold = float(production_metadata["threshold"])
    baseline_inputs = test["url"].map(model_input).tolist()
    baseline_probabilities_all = production_model.predict_proba(baseline_inputs)
    baseline_classes = list(production_model.named_steps["classifier"].classes_)
    baseline_phishing_index = baseline_classes.index(1)
    baseline_probabilities = baseline_probabilities_all[:, baseline_phishing_index]
    baseline_metrics = _metrics(y_test, baseline_probabilities, baseline_threshold)

    MODELS.mkdir(parents=True, exist_ok=True)
    REPORTS.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODELS / "url_full_candidate.joblib", compress=0)
    report = {
        "status": "candidate_not_promoted",
        "model_name": "Full canonical URL character n-gram TF-IDF + numeric URL features",
        "model_version": "candidate-1.0",
        "sklearn_version": sklearn.__version__,
        "training_seconds": round(elapsed, 2),
        "threshold_selection_fit_records": int(len(fit_idx)),
        "final_fit_records": int(len(train)),
        "validation_records": int(len(val_idx)),
        "test_records": int(len(test)),
        "threshold_selection": {
            "objective": "maximize F2 subject to validation false-positive-rate <= 1%",
            "validation_metrics": best,
        },
        "test_metrics": test_metrics,
        "production_baseline_same_test_rows": baseline_metrics,
        "candidate_minus_baseline": {
            key: round(test_metrics[key] - baseline_metrics[key], 6)
            for key in ("accuracy", "precision", "recall", "f1", "f2", "roc_auc", "pr_auc", "false_positive_rate")
        },
        "test_domain_groups": int(len(test_domains)),
        "train_test_domain_overlap": int(len(overlap)),
        "threshold_curve": threshold_curve,
        "promotion_requirements": [
            "Compare against current hostname-only production baseline on exactly the same held-out test rows.",
            "Review false positives and false negatives by URL structure and hosting platform.",
            "Run temporal and independent external validation before production promotion.",
            "Do not treat probability as calibrated confidence without a separate calibration assessment.",
        ],
    }
    (REPORTS / "url_full_candidate_evaluation.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print(json.dumps({k: v for k, v in report.items() if k != "threshold_curve"}, indent=2))
    print("Candidate artifacts saved; production model was not changed.")


if __name__ == "__main__":
    main()
