"""SSRF-resistant, header-only HTTP redirect inspection.

The resolver never downloads a page body, executes content, follows browser
scripts, or forwards cookies/authorization. Each hop is resolved and connected
to a validated public IP directly, avoiding proxy settings and DNS rebinding
between validation and connection.
"""
from __future__ import annotations

import ipaddress
import socket
import ssl
from urllib.parse import urljoin, urlparse, urlunparse


REDIRECT_STATUSES = {301, 302, 303, 307, 308}
MAX_REDIRECT_HOPS = 5
MAX_HEADER_BYTES = 16 * 1024
DEFAULT_TIMEOUT = 3.0


class RedirectResolutionError(Exception):
    """Raised when a redirect target cannot be safely inspected."""


def _validated_url(value: str):
    raw_value = str(value or "").strip()
    if any(ord(char) < 32 for char in raw_value):
        raise RedirectResolutionError("URL contains control characters.")
    parsed = urlparse(raw_value)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise RedirectResolutionError("Only HTTP and HTTPS URLs are supported.")
    if not parsed.hostname or parsed.username or parsed.password:
        raise RedirectResolutionError("URL host is missing or contains credentials.")
    try:
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError as exc:
        raise RedirectResolutionError("URL contains an invalid port.") from exc
    if not 1 <= port <= 65535:
        raise RedirectResolutionError("URL contains an invalid port.")
    # Fragments are client-side only and must not be sent to the server.
    parsed = parsed._replace(fragment="")
    return parsed, port


def _resolve_public_ips(hostname: str, port: int):
    try:
        literal = ipaddress.ip_address(hostname)
        addresses = [literal]
    except ValueError:
        try:
            records = socket.getaddrinfo(
                hostname, port, type=socket.SOCK_STREAM
            )
        except OSError as exc:
            raise RedirectResolutionError("DNS lookup failed.") from exc
        addresses = []
        for record in records:
            try:
                addresses.append(ipaddress.ip_address(record[4][0]))
            except ValueError:
                continue

    # Fail closed if ANY answer is non-public, rather than selecting a public
    # answer while ignoring a private/metadata answer from the same hostname.
    if not addresses or any(not address.is_global for address in addresses):
        raise RedirectResolutionError(
            "Redirect host resolves to a non-public or unsafe IP address."
        )

    unique = []
    seen = set()
    for address in addresses:
        if address.compressed not in seen:
            seen.add(address.compressed)
            unique.append(address)
    return unique


def _request_head(parsed, port: int, timeout: float):
    hostname = parsed.hostname
    wire_hostname = hostname.encode("idna").decode("ascii")
    addresses = _resolve_public_ips(wire_hostname, port)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    # Use IDNA form on the wire while retaining the Unicode hostname for
    # certificate verification and user-facing output.
    try:
        ip_address = ipaddress.ip_address(wire_hostname)
    except ValueError:
        ip_address = None
    host_header = f"[{wire_hostname}]" if ip_address and ip_address.version == 6 else wire_hostname
    default_port = 443 if parsed.scheme.lower() == "https" else 80
    if port != default_port:
        host_header = f"{host_header}:{port}"

    request = (
        f"HEAD {path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        "User-Agent: PhishGuard-SafeRedirectCheck/1.0\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii", errors="strict")

    last_error = None
    for address in addresses:
        raw = None
        connection = None
        try:
            # Connect to the already validated IP, not the hostname. This
            # prevents a second DNS lookup from being redirected internally.
            raw = socket.create_connection(
                (address.compressed, port), timeout=timeout
            )
            connection = raw
            if parsed.scheme.lower() == "https":
                context = ssl.create_default_context()
                connection = context.wrap_socket(
                    raw, server_hostname=wire_hostname
                )
            connection.settimeout(timeout)
            connection.sendall(request)

            data = bytearray()
            while b"\r\n\r\n" not in data:
                chunk = connection.recv(min(2048, MAX_HEADER_BYTES + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > MAX_HEADER_BYTES:
                    raise RedirectResolutionError("Response headers are too large.")

            header_blob = bytes(data).split(b"\r\n\r\n", 1)[0]
            lines = header_blob.decode("iso-8859-1").split("\r\n")
            if not lines:
                raise RedirectResolutionError("Empty HTTP response.")
            parts = lines[0].split(" ", 2)
            if len(parts) < 2 or not parts[1].isdigit():
                raise RedirectResolutionError("Invalid HTTP status line.")
            status = int(parts[1])
            headers = {}
            for line in lines[1:]:
                if ":" not in line:
                    continue
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()
            return status, headers
        except RedirectResolutionError:
            raise
        except (OSError, ssl.SSLError, UnicodeError) as exc:
            last_error = exc
        finally:
            try:
                if connection is not None:
                    connection.close()
                elif raw is not None:
                    raw.close()
            except OSError:
                pass

    raise RedirectResolutionError(
        f"Could not connect safely to redirect host: {last_error}"
    )


def resolve_redirect(url: str, *, max_hops: int = MAX_REDIRECT_HOPS,
                     timeout: float = DEFAULT_TIMEOUT):
    """Inspect HTTP redirect headers and return the final URL without fetching
    any page content. Errors are returned as a status, never treated as safe.
    """
    current = str(url or "").strip()
    chain = []

    try:
        for hop in range(max(0, min(int(max_hops), MAX_REDIRECT_HOPS)) + 1):
            parsed, port = _validated_url(current)
            status, headers = _request_head(parsed, port, timeout)
            chain.append({"url": current, "status_code": status})

            if status in {405, 501}:
                raise RedirectResolutionError(
                    "Destination does not support safe HEAD inspection."
                )

            if status not in REDIRECT_STATUSES:
                return {
                    "status": "resolved" if len(chain) > 1 else "not_redirect",
                    "final_url": current,
                    "hops": chain,
                    "hop_count": len(chain) - 1,
                }

            location = headers.get("location")
            if not location:
                raise RedirectResolutionError(
                    "Redirect response did not include a Location header."
                )
            if hop >= max_hops:
                raise RedirectResolutionError("Redirect hop limit exceeded.")

            next_url = urljoin(current, location)
            next_parsed, _ = _validated_url(next_url)
            # Normalize only the URL structure; preserve path/query semantics.
            current = urlunparse(next_parsed)

        raise RedirectResolutionError("Redirect hop limit exceeded.")
    except (RedirectResolutionError, ValueError, TypeError) as exc:
        return {
            "status": "blocked_or_unavailable",
            "final_url": None,
            "hops": chain,
            "hop_count": len(chain),
            "reason": str(exc),
        }
