"""Safe, non-network email phishing triage.

This module parses message text only. It never fetches links, loads remote
resources, opens attachments, or executes HTML.
"""
from __future__ import annotations

import ipaddress
import re
from email import policy
from email.parser import Parser
from email.utils import getaddresses
from html.parser import HTMLParser
from urllib.parse import urlparse

MAX_EMAIL_CHARS = 1_000_000
MAX_LINKS = 100
URGENCY_TERMS = (
    "urgent", "immediately", "verify your account", "account suspended",
    "password expires", "payment failed", "confirm your identity",
    "action required", "limited time", "unusual activity",
)
SHORTENER_HOSTS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "shorturl.at",
}


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() not in {"a", "area"}:
            return
        for key, value in attrs:
            if key.lower() == "href" and value:
                self.links.append(value.strip())


def _domains(header_value):
    result = []
    for _, address in getaddresses([str(header_value or "")]):
        if "@" not in address:
            continue
        domain = address.rsplit("@", 1)[1].strip().strip(">").lower().rstrip(".")
        if domain:
            result.append(domain.encode("idna").decode("ascii"))
    return result


def _extract_links(message):
    links = []
    for part in message.walk():
        if part.get_content_type() not in {"text/plain", "text/html"}:
            continue
        try:
            body = part.get_content()
        except (LookupError, UnicodeError, AttributeError):
            payload = part.get_payload(decode=True) or b""
            body = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
        if part.get_content_type() == "text/html":
            parser = _LinkParser()
            try:
                parser.feed(str(body))
                links.extend(parser.links)
            except Exception:
                pass
        links.extend(re.findall(r"https?://[^\s<>\"']+", str(body), flags=re.I))
        if len(links) >= MAX_LINKS:
            break
    unique = []
    seen = set()
    for link in links:
        cleaned = link.rstrip(".,);]")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            unique.append(cleaned)
        if len(unique) >= MAX_LINKS:
            break
    return unique


def _url_signals(value):
    signals = []
    try:
        parsed = urlparse(value)
        host = (parsed.hostname or "").lower().rstrip(".")
        if parsed.scheme.lower() not in {"http", "https"} or not host:
            return ["Non-standard or malformed link"]
        if parsed.username or parsed.password:
            signals.append("Link contains embedded credentials")
        try:
            address = ipaddress.ip_address(host)
            if address.is_global:
                signals.append("Link uses a raw IP address")
            else:
                signals.append("Link targets a non-public IP address")
        except ValueError:
            if host.startswith("xn--") or ".xn--" in host:
                signals.append("Link uses an internationalized/punycode hostname")
            if any(host == item or host.endswith("." + item) for item in SHORTENER_HOSTS):
                signals.append("Link uses a URL-shortening service")
        if parsed.scheme.lower() != "https":
            signals.append("Link does not use HTTPS")
    except ValueError:
        signals.append("Malformed link")
    return signals


def analyze_email(raw_message: str):
    """Return explainable triage signals from an RFC 5322 message string."""
    if not isinstance(raw_message, str):
        raise TypeError("Email content must be text.")
    if not raw_message.strip():
        raise ValueError("Email content cannot be empty.")
    if len(raw_message) > MAX_EMAIL_CHARS:
        raise ValueError("Email content exceeds the 1 MB analysis limit.")

    message = Parser(policy=policy.default).parsestr(raw_message, headersonly=False)
    from_domains = _domains(message.get("From", ""))
    reply_domains = _domains(message.get("Reply-To", ""))
    signals = []
    risk = 0

    if from_domains and reply_domains and not set(from_domains).intersection(reply_domains):
        signals.append({
            "code": "SENDER_REPLY_TO_MISMATCH",
            "severity": "high",
            "description": "Reply-To domain differs from the sender domain.",
        })
        risk += 35

    auth_results = " ".join(str(value) for value in message.get_all("Authentication-Results", []))
    auth_results += " " + " ".join(str(value) for value in message.get_all("ARC-Authentication-Results", []))
    auth_lower = auth_results.lower()
    failed = [name for name in ("spf", "dkim", "dmarc") if re.search(rf"\b{name}=fail\b", auth_lower)]
    if failed:
        signals.append({
            "code": "EMAIL_AUTHENTICATION_FAILURE",
            "severity": "high",
            "description": "Authentication-Results reports failure for: " + ", ".join(failed).upper() + ".",
        })
        risk += min(30, 10 * len(failed))

    subject = str(message.get("Subject", ""))
    try:
        body = "\n".join(str(part.get_content()) for part in message.walk()
                         if part.get_content_type() in {"text/plain", "text/html"})
    except (LookupError, UnicodeError, AttributeError):
        body = ""
    text = (subject + "\n" + body).lower()
    matched_urgency = [term for term in URGENCY_TERMS if term in text]
    if matched_urgency:
        signals.append({
            "code": "URGENCY_LANGUAGE",
            "severity": "medium",
            "description": "Message contains pressure or account-action language.",
        })
        risk += min(20, 5 * len(matched_urgency))

    links = _extract_links(message)
    link_findings = []
    for link in links:
        findings = _url_signals(link)
        if findings:
            link_findings.append({"url": link[:2048], "signals": findings})
            risk += min(15, 5 * len(findings))
    if link_findings:
        signals.append({
            "code": "SUSPICIOUS_LINKS",
            "severity": "high" if any("non-public IP" in s for item in link_findings for s in item["signals"]) else "medium",
            "description": f"{len(link_findings)} link(s) contain potentially risky URL characteristics.",
        })

    risk = min(100, risk)
    verdict = "PHISHING" if risk >= 60 else "SUSPICIOUS" if risk >= 25 else "NO_STRONG_SIGNALS"
    return {
        "success": True,
        "analysis_type": "email_phishing_triage",
        "verdict": verdict,
        "risk_score": risk,
        "signals": signals,
        "link_findings": link_findings,
        "links_checked": len(links),
        "limitations": [
            "This is heuristic triage, not proof that a message is malicious or safe.",
            "SPF, DKIM and DMARC are assessed only when results are present in the supplied headers.",
            "Links are inspected as text only; no destination is opened or contacted.",
            "Attachments and visual content are not analyzed.",
        ],
    }
