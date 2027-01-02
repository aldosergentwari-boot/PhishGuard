import pandas as pd

from ml.dataset.audit_dataset import audit_frame


def test_audit_detects_conflicting_labels_after_normalization():
    frame = pd.DataFrame({
        "url": ["example.com/login", "https://example.com/login", "good.example"],
        "label": [1, 0, 0],
    })
    report = audit_frame(frame)
    assert report["duplicates"]["normalized_url_groups_with_conflicting_labels"] == 1
    assert any("conflicting labels" in flag for flag in report["review_flags"])


def test_audit_reports_class_and_url_structure_distribution():
    frame = pd.DataFrame({
        "url": ["https://good.example", "https://bad.example/login?next=1"],
        "label": [0, 1],
    })
    report = audit_frame(frame)
    assert report["classes"]["counts"] == {"legitimate_0": 1, "phishing_1": 1}
    assert report["url_structure_by_class"]["path_presence"]["True"]["phishing"] == 1
    assert report["url_structure_by_class"]["query_presence"]["True"]["phishing"] == 1


def test_audit_rejects_missing_required_columns():
    frame = pd.DataFrame({"address": ["https://example.com"], "label": [0]})
    try:
        audit_frame(frame)
    except ValueError as error:
        assert "url" in str(error)
    else:
        raise AssertionError("Expected missing URL column to be rejected")
