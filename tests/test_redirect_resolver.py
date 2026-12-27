import socket

import pytest

from backend.services import redirect_resolver as resolver


def test_resolves_relative_redirects_without_fetching_page_body(monkeypatch):
    calls = []

    def fake_head(parsed, port, timeout):
        calls.append((parsed.hostname, parsed.path, port))
        if parsed.path == "/a":
            return 302, {"location": "/go?x=1"}
        return 200, {}

    monkeypatch.setattr(resolver, "_request_head", fake_head)
    result = resolver.resolve_redirect("https://short.example/a")

    assert result["status"] == "resolved"
    assert result["final_url"] == "https://short.example/go?x=1"
    assert result["hop_count"] == 1
    assert calls == [
        ("short.example", "/a", 443),
        ("short.example", "/go", 443),
    ]


def test_blocks_private_and_metadata_ip_addresses(monkeypatch):
    def private_dns(host, port, **kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", private_dns)
    with pytest.raises(resolver.RedirectResolutionError):
        resolver._resolve_public_ips("attacker.example", 443)

    with pytest.raises(resolver.RedirectResolutionError):
        resolver._resolve_public_ips("169.254.169.254", 80)


def test_blocks_redirect_to_private_network(monkeypatch):
    def fake_head(parsed, port, timeout):
        if parsed.hostname == "127.0.0.1":
            resolver._resolve_public_ips(parsed.hostname, port)
        return 302, {"location": "http://127.0.0.1/admin"}

    monkeypatch.setattr(resolver, "_request_head", fake_head)
    result = resolver.resolve_redirect("https://short.example/x")

    assert result["status"] == "blocked_or_unavailable"
    assert result["final_url"] is None
    assert "unsafe IP" in result["reason"]


def test_rejects_non_http_schemes_without_network_access(monkeypatch):
    def unexpected(*args, **kwargs):
        raise AssertionError("network request must not be attempted")

    monkeypatch.setattr(resolver, "_request_head", unexpected)
    result = resolver.resolve_redirect("javascript:alert(1)")

    assert result["status"] == "blocked_or_unavailable"
    assert result["final_url"] is None


def test_enforces_redirect_hop_limit(monkeypatch):
    def always_redirect(parsed, port, timeout):
        return 302, {"location": "/again"}

    monkeypatch.setattr(resolver, "_request_head", always_redirect)
    result = resolver.resolve_redirect("https://short.example/start", max_hops=1)

    assert result["status"] == "blocked_or_unavailable"
    assert "hop limit" in result["reason"]


def test_http_connection_uses_the_validated_ip_not_a_second_dns_lookup(monkeypatch):
    connected = []
    sent = []

    class FakeSocket:
        def settimeout(self, timeout):
            self.timeout = timeout

        def sendall(self, data):
            sent.append(data)

        def recv(self, size):
            return b"HTTP/1.1 200 OK\\r\\nContent-Length: 0\\r\\n\\r\\n"

        def close(self):
            pass

    def public_dns(host, port, type):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", port)),
        ]

    def fake_connect(address, timeout):
        connected.append(address)
        return FakeSocket()

    monkeypatch.setattr(socket, "getaddrinfo", public_dns)
    monkeypatch.setattr(socket, "create_connection", fake_connect)

    status, headers = resolver._request_head(
        resolver.urlparse("http://redirect.example/path"),
        80,
        1.0,
    )

    assert status == 200
    assert connected == [("8.8.8.8", 80)]
    assert b"Host: redirect.example" in sent[0]


def test_mixed_public_and_private_dns_answers_are_rejected(monkeypatch):
    def mixed_dns(host, port, type):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", port)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", mixed_dns)
    with pytest.raises(resolver.RedirectResolutionError):
        resolver._resolve_public_ips("mixed.example", 443)
