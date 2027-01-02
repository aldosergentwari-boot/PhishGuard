import pytest

from backend.services.email_analyzer import analyze_email


def test_sender_reply_to_mismatch_is_high_risk():
    result = analyze_email(
        "From: Security <alerts@trusted.example>\n"
        "Reply-To: attacker@other.example\n"
        "Subject: Please review\n\n"
        "Hello, please review this notice."
    )
    assert result["verdict"] == "SUSPICIOUS"
    assert any(item["code"] == "SENDER_REPLY_TO_MISMATCH" for item in result["signals"])


def test_authentication_failures_and_urgency_are_reported():
    result = analyze_email(
        "From: support@example.com\n"
        "Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail\n"
        "Subject: URGENT: verify your account immediately\n\n"
        "Action required."
    )
    codes = {item["code"] for item in result["signals"]}
    assert "EMAIL_AUTHENTICATION_FAILURE" in codes
    assert "URGENCY_LANGUAGE" in codes
    assert result["risk_score"] == 50


def test_links_are_analyzed_without_network_access(monkeypatch):
    import socket

    def no_network(*args, **kwargs):
        raise AssertionError("email analysis must not make network requests")

    monkeypatch.setattr(socket, "create_connection", no_network)
    result = analyze_email(
        "From: user@example.com\nSubject: Look here\n\n"
        "Visit http://192.0.2.10/login or https://bit.ly/abc"
    )
    assert result["links_checked"] == 2
    assert any("non-public IP address" in signal for item in result["link_findings"] for signal in item["signals"])
    assert any("URL-shortening" in signal for item in result["link_findings"] for signal in item["signals"])


def test_html_links_are_extracted_and_deduplicated():
    result = analyze_email(
        "From: user@example.com\nContent-Type: text/html; charset=utf-8\n\n"
        '<html><body><a href="http://example.com/login">Sign in</a></body></html>'
    )
    assert result["links_checked"] == 1
    assert result["link_findings"][0]["url"] == "http://example.com/login"


@pytest.mark.parametrize("value", ["", "   "])
def test_empty_email_is_rejected(value):
    with pytest.raises(ValueError):
        analyze_email(value)


def test_oversized_email_is_rejected():
    with pytest.raises(ValueError):
        analyze_email("x" * 1_000_001)
