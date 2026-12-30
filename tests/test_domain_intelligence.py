import socket

from backend.services import domain_intelligence


def test_dns_inspection_returns_public_addresses_without_tls_for_http(monkeypatch):
    def public_dns(host, port, type):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", port)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", public_dns)
    result = domain_intelligence.inspect_domain("http://example.com/")

    assert result["dns_status"] == "ok"
    assert result["addresses"] == ["8.8.8.8"]
    assert result["tls_status"] == "not_applicable"


def test_dns_inspection_does_not_connect_to_private_answers(monkeypatch):
    def private_dns(host, port, type):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port)),
        ]

    def unexpected(*args, **kwargs):
        raise AssertionError("TLS connection must not be attempted")

    monkeypatch.setattr(socket, "getaddrinfo", private_dns)
    monkeypatch.setattr(socket, "create_connection", unexpected)
    result = domain_intelligence.inspect_domain("https://internal.example/")

    assert result["dns_status"] == "non_public_answer"
    assert result["tls_status"] == "not_checked"


def test_dns_failure_is_reported_as_unavailable(monkeypatch):
    def failed_dns(*args, **kwargs):
        raise socket.gaierror("no answer")

    monkeypatch.setattr(socket, "getaddrinfo", failed_dns)
    result = domain_intelligence.inspect_domain("https://missing.example/")

    assert result["status"] == "partial"
    assert result["dns_status"] == "unavailable"


def test_non_http_url_is_not_applicable():
    result = domain_intelligence.inspect_domain("javascript:alert(1)")
    assert result["status"] == "not_applicable"
