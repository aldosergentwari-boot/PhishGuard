"""DNS and HTTPS certificate intelligence for public website domains.

This module performs metadata-only lookups. It never requests page content.
Connections are pinned to validated public IP addresses to avoid SSRF and
DNS-rebinding attacks.
"""
from __future__ import annotations

import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse


TIMEOUT_SECONDS = 3.0


def inspect_domain(url: str, *, timeout: float = TIMEOUT_SECONDS):
    parsed = urlparse(str(url or "").strip())
    scheme = parsed.scheme.lower()
    hostname = parsed.hostname
    if scheme not in {"http", "https"} or not hostname:
        return {
            "provider": "DNS and TLS inspection",
            "status": "not_applicable",
            "dns_status": "not_applicable",
            "tls_status": "not_applicable",
            "addresses": [],
            "signals": [],
        }

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        return {
            "provider": "DNS and TLS inspection",
            "status": "not_applicable",
            "dns_status": "invalid_url",
            "tls_status": "not_checked",
            "addresses": [],
            "signals": ["Invalid URL port"],
        }

    try:
        literal = ipaddress.ip_address(hostname)
        addresses = [literal]
    except ValueError:
        try:
            wire_hostname = hostname.encode("idna").decode("ascii")
            records = socket.getaddrinfo(
                wire_hostname, port, type=socket.SOCK_STREAM
            )
            addresses = []
            for record in records:
                try:
                    address = ipaddress.ip_address(record[4][0])
                    if address not in addresses:
                        addresses.append(address)
                except ValueError:
                    continue
        except (OSError, UnicodeError):
            return {
                "provider": "DNS and TLS inspection",
                "status": "partial",
                "dns_status": "unavailable",
                "tls_status": "not_checked",
                "addresses": [],
                "signals": ["DNS lookup unavailable"],
            }

    if not addresses:
        return {
            "provider": "DNS and TLS inspection",
            "status": "partial",
            "dns_status": "unavailable",
            "tls_status": "not_checked",
            "addresses": [],
            "signals": ["No DNS address records returned"],
        }

    if any(not address.is_global for address in addresses):
        return {
            "provider": "DNS and TLS inspection",
            "status": "partial",
            "dns_status": "non_public_answer",
            "tls_status": "not_checked",
            "addresses": [address.compressed for address in addresses],
            "signals": ["Domain resolves to a non-public address"],
        }

    result = {
        "provider": "DNS and TLS inspection",
        "status": "ok",
        "dns_status": "ok",
        "tls_status": "not_applicable" if scheme != "https" else "unavailable",
        "addresses": [address.compressed for address in addresses],
        "signals": [],
    }

    if scheme != "https":
        return result

    wire_hostname = hostname.encode("idna").decode("ascii")
    last_error = None
    for address in addresses:
        raw = None
        tls_socket = None
        try:
            raw = socket.create_connection(
                (address.compressed, port), timeout=timeout
            )
            context = ssl.create_default_context()
            tls_socket = context.wrap_socket(raw, server_hostname=wire_hostname)
            certificate = tls_socket.getpeercert()
            not_after = certificate.get("notAfter")
            expiry = (
                datetime.fromtimestamp(
                    ssl.cert_time_to_seconds(not_after), tz=timezone.utc
                ).isoformat()
                if not_after else None
            )
            result["tls_status"] = "valid"
            result["certificate_expires_at"] = expiry
            result["certificate_subject"] = certificate.get("subject", [])
            return result
        except (OSError, ssl.SSLError, ValueError) as exc:
            last_error = str(exc)
        finally:
            try:
                if tls_socket is not None:
                    tls_socket.close()
                elif raw is not None:
                    raw.close()
            except OSError:
                pass

    result["status"] = "partial"
    result["tls_status"] = "invalid_or_unavailable"
    result["signals"].append("HTTPS certificate could not be validated")
    result["tls_error"] = (last_error or "TLS inspection failed")[:240]
    return result
