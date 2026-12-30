from backend.services import hybrid_service


class FakeModel:
    def __init__(self):
        self.seen = []

    def predict(self, url):
        self.seen.append(url)
        return {
            "prediction": "LEGITIMATE",
            "risk_score": 5,
            "indicators": [],
        }


class FakeLocal:
    def __init__(self):
        self.seen = []

    def analyze(self, url):
        self.seen.append(url)
        is_short = "bit.ly" in url
        return {
            "domain": "bit.ly" if is_short else "example.com",
            "rule_risk_score": 35 if is_short else 0,
            "blocklist_match": False,
            "allowlist_match": False,
            "brand_impersonation_match": False,
            "indicators": (
                [{"name": "URL shortener", "description": "hidden destination", "weight": 35}]
                if is_short else []
            ),
        }


class FakeThreat:
    def is_online(self):
        return True

    def analyze(self, url, include_keyless=False):
        return {
            "configured": False,
            "status": "checked_no_match",
            "match": False,
            "providers": [],
            "cached": False,
            "domain_age_days": None,
            "newly_registered": False,
        }


def test_online_short_link_is_scored_using_resolved_destination(monkeypatch):
    model = FakeModel()
    local = FakeLocal()
    monkeypatch.setattr(hybrid_service, "get_model_service", lambda: model)
    monkeypatch.setattr(hybrid_service, "get_local_intelligence_service", lambda: local)
    monkeypatch.setattr(hybrid_service, "get_threat_intelligence_service", lambda: FakeThreat())
    monkeypatch.setattr(
        hybrid_service,
        "resolve_redirect",
        lambda url: {
            "status": "resolved",
            "final_url": "https://example.com/welcome",
            "hops": [{"url": url, "status_code": 301}],
            "hop_count": 1,
        },
    )

    service = hybrid_service.HybridDetectionService()
    result = service.analyze("https://bit.ly/example", online=True)

    assert model.seen == ["https://example.com/welcome"]
    assert local.seen == [
        "https://bit.ly/example",
        "https://example.com/welcome",
    ]
    assert result["analyzed_url"] == "https://example.com/welcome"
    assert result["redirect_analysis"]["status"] == "resolved"
    assert result["final_prediction"] == "LEGITIMATE"
    assert "Short URL destination safely inspected" in result["indicators"]


def test_unresolved_short_link_keeps_suspicious_signal(monkeypatch):
    model = FakeModel()
    local = FakeLocal()
    monkeypatch.setattr(hybrid_service, "get_model_service", lambda: model)
    monkeypatch.setattr(hybrid_service, "get_local_intelligence_service", lambda: local)
    monkeypatch.setattr(hybrid_service, "get_threat_intelligence_service", lambda: FakeThreat())
    monkeypatch.setattr(
        hybrid_service,
        "resolve_redirect",
        lambda url: {
            "status": "blocked_or_unavailable",
            "final_url": None,
            "hops": [],
            "hop_count": 0,
            "reason": "unsafe destination",
        },
    )

    result = hybrid_service.HybridDetectionService().analyze(
        "https://bit.ly/example", online=True
    )

    assert result["analyzed_url"] == "https://bit.ly/example"
    assert result["final_prediction"] == "SUSPICIOUS"


def test_dns_and_tls_findings_are_exposed_in_scan_indicators(monkeypatch):
    model = FakeModel()
    local = FakeLocal()

    class ThreatWithDomainMetadata(FakeThreat):
        def analyze(self, url, include_keyless=False):
            return {
                "configured": False,
                "status": "checked_no_match",
                "match": False,
                "providers": [{
                    "provider": "DNS and TLS inspection",
                    "status": "ok",
                    "dns_status": "ok",
                    "tls_status": "valid",
                    "addresses": ["8.8.8.8"],
                    "signals": [],
                }],
                "cached": False,
                "domain_age_days": None,
                "newly_registered": False,
            }

    monkeypatch.setattr(hybrid_service, "get_model_service", lambda: model)
    monkeypatch.setattr(hybrid_service, "get_local_intelligence_service", lambda: local)
    monkeypatch.setattr(
        hybrid_service,
        "get_threat_intelligence_service",
        lambda: ThreatWithDomainMetadata(),
    )

    result = hybrid_service.HybridDetectionService().analyze(
        "https://example.com/", online=True
    )

    assert result["domain_intelligence"]["tls_status"] == "valid"
    assert "DNS records successfully resolved" in result["indicators"]
    assert "HTTPS certificate successfully validated" in result["indicators"]
