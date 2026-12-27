from backend.services import threat_intelligence


def test_dns_tls_provider_is_included_in_online_keyless_checks(monkeypatch):
    for key in (
        "GOOGLE_WEB_RISK_API_KEY",
        "GOOGLE_SAFE_BROWSING_API_KEY",
        "URLHAUS_AUTH_KEY",
        "GOOGLE_SAFE_BROWSING_COMMERCIAL_AUTHORIZED",
        "URLHAUS_COMMERCIAL_AUTHORIZED",
        "OPENPHISH_COMMERCIAL_AUTHORIZED",
    ):
        monkeypatch.delenv(key, raising=False)
    service = threat_intelligence.ThreatIntelligenceService()
    service.google_key = ""
    service.urlhaus_key = ""
    service.feed_url = ""
    service.domain_age_enabled = False
    monkeypatch.setattr(
        threat_intelligence,
        "inspect_domain",
        lambda url: {
            "provider": "DNS and TLS inspection",
            "status": "ok",
            "dns_status": "ok",
            "tls_status": "valid",
            "addresses": ["8.8.8.8"],
            "signals": [],
        },
    )

    result = service.analyze("https://example.com", include_keyless=True)

    assert result["status"] == "checked_no_match"
    assert result["match"] is False
    assert result["providers"][0]["provider"] == "DNS and TLS inspection"
    assert result["providers"][0]["tls_status"] == "valid"


def test_provider_overview_lists_dns_tls_inspection(monkeypatch):
    for key in (
        "GOOGLE_WEB_RISK_API_KEY",
        "GOOGLE_SAFE_BROWSING_API_KEY",
        "URLHAUS_AUTH_KEY",
    ):
        monkeypatch.delenv(key, raising=False)
    service = threat_intelligence.ThreatIntelligenceService()
    providers = service.provider_overview()
    assert any(item["name"] == "DNS and TLS inspection" for item in providers)
