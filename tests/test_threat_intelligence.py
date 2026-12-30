from datetime import datetime, timedelta, timezone

from backend.services.threat_intelligence import ThreatIntelligenceService


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self.payload


def test_threat_intelligence_falls_back_cleanly_when_no_keys(monkeypatch):
    monkeypatch.delenv("GOOGLE_WEB_RISK_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_API_KEY", raising=False)
    monkeypatch.delenv("URLHAUS_AUTH_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_COMMERCIAL_AUTHORIZED", raising=False)
    monkeypatch.delenv("URLHAUS_COMMERCIAL_AUTHORIZED", raising=False)
    monkeypatch.delenv("OPENPHISH_COMMERCIAL_AUTHORIZED", raising=False)
    service = ThreatIntelligenceService()

    result = service.analyze("https://example.com")

    assert result["configured"] is False
    assert result["status"] == "not_configured"
    assert result["match"] is False
    assert result["providers"] == []


def test_urlhaus_positive_match_is_reported(monkeypatch):
    monkeypatch.delenv("GOOGLE_WEB_RISK_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_API_KEY", raising=False)
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-key")
    monkeypatch.setenv("URLHAUS_COMMERCIAL_AUTHORIZED", "true")

    def fake_post(*args, **kwargs):
        assert kwargs["headers"]["Auth-Key"] == "test-key"
        return FakeResponse({"query_status": "ok", "threat": "malware_download"})

    monkeypatch.setattr("backend.services.threat_intelligence.requests.post", fake_post)
    service = ThreatIntelligenceService()

    result = service.analyze("https://malicious.example/payload")

    assert result["configured"] is True
    assert result["match"] is True
    assert result["status"] == "match"
    assert result["providers"][0]["provider"] == "URLhaus"


def test_google_safe_browsing_positive_match_is_reported(monkeypatch):
    monkeypatch.delenv("GOOGLE_WEB_RISK_API_KEY", raising=False)
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", "test-key")
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_COMMERCIAL_AUTHORIZED", "true")
    monkeypatch.delenv("URLHAUS_AUTH_KEY", raising=False)

    def fake_post(*args, **kwargs):
        assert kwargs["params"] == {"key": "test-key"}
        return FakeResponse({"matches": [{"threatType": "SOCIAL_ENGINEERING"}]})

    monkeypatch.setattr("backend.services.threat_intelligence.requests.post", fake_post)
    service = ThreatIntelligenceService()

    result = service.analyze("https://malicious.example/login")

    assert result["match"] is True
    assert result["providers"][0]["details"] == ["SOCIAL_ENGINEERING"]


def test_community_providers_require_explicit_commercial_authorization(monkeypatch):
    monkeypatch.delenv("GOOGLE_WEB_RISK_API_KEY", raising=False)
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", "google-key")
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "urlhaus-key")
    monkeypatch.setenv("OPENPHISH_FEED_URL", "https://feed.example/feed.txt")
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_COMMERCIAL_AUTHORIZED", raising=False)
    monkeypatch.delenv("URLHAUS_COMMERCIAL_AUTHORIZED", raising=False)
    monkeypatch.delenv("OPENPHISH_COMMERCIAL_AUTHORIZED", raising=False)

    service = ThreatIntelligenceService()

    assert service.configured is False
    assert service.feed_url == ""
    overview = {item["name"]: item for item in service.provider_overview()}
    assert overview["Google Safe Browsing"]["ready"] is False
    assert overview["URLhaus"]["ready"] is False
    assert overview["OpenPhish feed"]["ready"] is False


def test_google_web_risk_positive_match_is_reported(monkeypatch):
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_API_KEY", raising=False)
    monkeypatch.delenv("URLHAUS_AUTH_KEY", raising=False)
    monkeypatch.setenv("GOOGLE_WEB_RISK_API_KEY", "web-risk-key")

    def fake_get(url, **kwargs):
        assert url == "https://webrisk.googleapis.com/v1/uris:search"
        assert kwargs["params"]["key"] == "web-risk-key"
        assert kwargs["params"]["uri"] == "https://malicious.example/login"
        return FakeResponse({
            "threat": {
                "threatTypes": ["SOCIAL_ENGINEERING"],
                "expireTime": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
            }
        })

    monkeypatch.setattr(
        "backend.services.threat_intelligence.requests.get", fake_get
    )
    service = ThreatIntelligenceService()
    result = service.analyze("https://malicious.example/login")

    assert result["configured"] is True
    assert result["match"] is True
    assert result["providers"][0]["provider"] == "Google Web Risk"
    assert result["providers"][0]["details"] == ["SOCIAL_ENGINEERING"]


def test_google_web_risk_expired_match_is_not_used(monkeypatch):
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_API_KEY", raising=False)
    monkeypatch.delenv("URLHAUS_AUTH_KEY", raising=False)
    monkeypatch.setenv("GOOGLE_WEB_RISK_API_KEY", "web-risk-key")

    def fake_get(url, **kwargs):
        return FakeResponse({
            "threat": {
                "threatTypes": ["SOCIAL_ENGINEERING"],
                "expireTime": "2020-01-01T00:00:00Z",
            }
        })

    monkeypatch.setattr(
        "backend.services.threat_intelligence.requests.get", fake_get
    )
    result = ThreatIntelligenceService().analyze(
        "https://expired-threat.example/"
    )

    assert result["match"] is False
    assert result["providers"][0]["status"] == "unavailable"
