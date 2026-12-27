import pytest

from backend.services.local_intelligence import LocalIntelligenceService


@pytest.fixture
def intelligence(tmp_path, monkeypatch):
    import backend.services.local_intelligence as module

    directory = tmp_path / "intelligence"
    monkeypatch.setattr(module, "INTELLIGENCE_DIR", directory)
    monkeypatch.setattr(module, "BLOCKLIST_FILE", directory / "blocklist.txt")
    monkeypatch.setattr(module, "ALLOWLIST_FILE", directory / "allowlist.txt")
    return LocalIntelligenceService()


@pytest.mark.parametrize(
    "url",
    [
        "https://paypal.com.security-check.example/login",
        "https://paypa1.com/login",
        "https://g00gle.com/account",
        "https://paypa1.example.com/login",
    ],
)
def test_brand_lookalike_domains_are_detected(intelligence, url):
    result = intelligence.analyze(url)
    assert result["brand_impersonation_match"] is True
    assert result["rule_risk_score"] >= 45


def test_credential_path_and_encoded_redirect_raise_local_risk(intelligence):
    result = intelligence.analyze(
        "https://example.com/login/verify?next=https%3A%2F%2Fevil.example"
    )
    names = {item["name"] for item in result["indicators"]}
    assert "Credential-related path" in names
    assert "Encoded redirect parameter" in names
    assert result["rule_risk_score"] >= 35


def test_allowlisted_domain_still_runs_url_heuristics(intelligence, monkeypatch):
    import backend.services.local_intelligence as module

    module.ALLOWLIST_FILE.write_text("example.com\n", encoding="utf-8")
    intelligence.reload_lists()
    result = intelligence.analyze("https://example.com/login/verify")
    assert result["allowlist_match"] is True
    assert result["rule_risk_score"] > 0
    assert any(item["name"] == "Credential-related path" for item in result["indicators"])


def test_normal_known_domains_do_not_match_typo_brand_rule(intelligence):
    result = intelligence.analyze("https://paypal.com/login")
    assert result["brand_impersonation_match"] is False


def test_shortened_links_are_not_silently_marked_low_risk(intelligence):
    result = intelligence.analyze("https://bit.ly/3example")
    assert result["rule_risk_score"] >= 35
    assert any(item["name"] == "URL shortener" for item in result["indicators"])


def test_legitimate_compound_brand_domains_are_not_flagged(intelligence):
    for url in (
        "https://googleusercontent.com/login",
        "https://googleapis.com/account",
    ):
        result = intelligence.analyze(url)
        assert result["brand_impersonation_match"] is False
