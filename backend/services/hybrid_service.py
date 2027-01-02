import ipaddress

from backend.services.model_service import get_model_service
from backend.services.local_intelligence import get_local_intelligence_service
from backend.services.threat_intelligence import get_threat_intelligence_service
from backend.services.redirect_resolver import resolve_redirect


RULE_THRESHOLD = 50
PHISHING_ML_THRESHOLD = 80

# Risk bands shown to the user. The label and the number must always agree:
#   LEGITIMATE : below SUSPICIOUS_RISK_MIN
#   SUSPICIOUS : SUSPICIOUS_RISK_MIN up to (but not including) PHISHING_RISK_MIN
#   PHISHING   : PHISHING_RISK_MIN and above
SUSPICIOUS_RISK_MIN = 35
PHISHING_RISK_MIN = PHISHING_ML_THRESHOLD
SUSPICIOUS_RISK_MAX = PHISHING_RISK_MIN - 0.01

# A domain registered very recently is shown with at least this risk.
NEW_DOMAIN_RISK_MIN = 50

# Result of the online lookups when online mode is off or there is no internet.
OFFLINE_THREAT_RESULT = {
    "configured": False,
    "status": "not_configured",
    "match": False,
    "providers": [],
    "cached": False,
    "domain_age_days": None,
    "newly_registered": False,
}

# Hosts where anybody can publish content.
SHARED_PLATFORM_HOSTS = (
    "docs.google.com", "sites.google.com", "forms.gle", "drive.google.com",
    "storage.googleapis.com", "storage.cloud.google.com", "script.google.com",
    "s3.amazonaws.com", "amazonaws.com", "ipfs.io", "cloudflare-ipfs.com",
    "web.app", "firebaseapp.com", "github.io", "herokuapp.com", "blogspot.com",
    "weebly.com", "wixsite.com", "000webhostapp.com",
)


def _on_shared_platform(hostname):
    return any(
        hostname == h or hostname.endswith("." + h)
        for h in SHARED_PLATFORM_HOSTS
    )


# Address ranges that only exist inside a home or company network.
# (Documentation ranges such as 192.0.2.0/24 are deliberately NOT listed:
# they are used as stand-ins for public IPs in examples and tests.)
_INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "fc00::/7",
    )
)


def _is_non_public_ip(hostname):
    """True for IPs that are only reachable inside a local network
    (192.168.x.x, 10.x.x.x, 172.16-31.x.x ...), loopback and link-local.

    These addresses are not websites on the internet, so the ML model alone
    cannot prove they are phishing.
    """
    try:
        address = ipaddress.ip_address((hostname or "").strip("[]"))
    except ValueError:
        return False

    if (
        address.is_loopback
        or address.is_link_local
        or address.is_unspecified
        or address.is_multicast
    ):
        return True

    return any(
        address.version == network.version and address in network
        for network in _INTERNAL_NETWORKS
    )


class HybridDetectionService:
    def __init__(self):
        self.model_service = get_model_service()
        self.local_service = get_local_intelligence_service()
        self.threat_service = get_threat_intelligence_service()

    def analyze(self, url, online=False):
        """Analyze a URL.

        online=False : only the local ML model, local rules and local lists.
                       No network request is made.
        online=True  : also ask the online sources (reputation feeds and
                       domain age) when the internet is reachable. Without
                       internet the analysis silently falls back to offline.
        """
        internet = None
        online_used = False

        if online:
            check = getattr(self.threat_service, "is_online", None)
            internet = bool(check()) if callable(check) else True
            online_used = internet

        # Resolve known short URLs only when online inspection was requested.
        # The resolver performs header-only requests and validates every hop
        # against public IP ranges before connecting.
        redirect_result = None
        analysis_url = url
        initial_local_result = self.local_service.analyze(url)
        initial_indicators = {
            item.get("name")
            for item in initial_local_result.get("indicators", [])
        }
        if online_used and "URL shortener" in initial_indicators:
            redirect_result = resolve_redirect(url)
            if redirect_result.get("status") in {"resolved", "not_redirect"}:
                analysis_url = redirect_result.get("final_url") or url

        ml_result = self.model_service.predict(analysis_url)
        local_result = (
            initial_local_result
            if analysis_url == url
            else self.local_service.analyze(analysis_url)
        )

        if online_used:
            threat_result = self.threat_service.analyze(
                analysis_url,
                include_keyless=True
            )
        else:
            threat_result = dict(OFFLINE_THREAT_RESULT)

        if redirect_result is not None:
            threat_result["redirect_resolution"] = redirect_result

        ml_is_phishing = ml_result["prediction"] == "PHISHING"

        domain_intelligence = next(
            (
                provider for provider in threat_result.get("providers", [])
                if provider.get("provider") == "DNS and TLS inspection"
            ),
            None,
        )
        dns_unavailable = bool(
            domain_intelligence
            and domain_intelligence.get("dns_status") == "unavailable"
        )

        rule_is_phishing = (
            local_result["rule_risk_score"] >= RULE_THRESHOLD
            or local_result.get("brand_impersonation_match", False)
        )

        blocklist_match = local_result["blocklist_match"]
        external_match = threat_result["match"]

        brand_match = local_result.get("brand_impersonation_match", False)

        allowlist_match = (
            local_result["allowlist_match"]
            and not _on_shared_platform(local_result["domain"])
        )

        trusted_domain_override = (
            allowlist_match
            and not (blocklist_match or external_match or brand_match)
            and local_result["rule_risk_score"] < SUSPICIOUS_RISK_MIN
        )
        ml_confidence_applicable = not trusted_domain_override

        if trusted_domain_override:
            ml_is_phishing = False
            rule_is_phishing = False
            brand_match = False

        # A very new domain is a strong sign of a fresh phishing site.
        # Trusted (allowlisted) domains are never treated as "new".
        new_domain = bool(
            threat_result.get("newly_registered")
            and not trusted_domain_override
        )

        final_risk_score = max(
            ml_result["risk_score"],
            local_result["rule_risk_score"],
            100 if external_match or blocklist_match else 0,
            85 if brand_match else 0,
            NEW_DOMAIN_RISK_MIN if new_domain else 0,
        )

        # Round first: the label must be decided from the same number that
        # the user sees (34.996 is shown as 35.0, so it must count as 35).
        final_risk_score = round(final_risk_score, 2)

        # A trusted (allowlisted) domain is neutralised BEFORE the label is
        # chosen, so a high ML score can no longer turn it into SUSPICIOUS.
        # Its risk is shown as 0; the raw ML score stays in ml_result.
        if trusted_domain_override:
            final_risk_score = 0

        # Evidence that does not come from the ML model alone.
        indicator_names = {
            item.get("name")
            for item in local_result.get("indicators", [])
        }
        is_shortener = "URL shortener" in indicator_names
        is_non_public_ip = _is_non_public_ip(local_result["domain"])

        strong_evidence = (
            blocklist_match
            or external_match
            or brand_match
            or local_result["rule_risk_score"] >= RULE_THRESHOLD
        )

        # DNS failure is not proof of phishing, but it cannot validate a URL.
        # If meaningful ML risk is also present, require manual verification.
        dns_unavailable_review = (
            dns_unavailable
            and not trusted_domain_override
            and not strong_evidence
            and not ml_is_phishing
            and ml_result["risk_score"] >= 15
        )

        # A shortener hides its destination and a private IP is not an
        # internet website. With only the ML score as proof, the honest
        # answer is SUSPICIOUS, not a confirmed PHISHING.
        ml_only_ambiguous = (
            (is_shortener or is_non_public_ip)
            and not strong_evidence
        )

        brand_on_shared_platform = (
            brand_match
            and _on_shared_platform(local_result["domain"])
        )

        # Confirmed threat sources receive the PHISHING classification.
        # Strong ML results can also receive PHISHING.
        if blocklist_match or external_match:
            final_prediction = "PHISHING"

        # A well-known brand name used on a domain that is not the brand's
        # own is the classic phishing pattern. On shared platforms
        # (github.io, web.app ...) anybody can pick any sub-domain, so a
        # brand there is only suspicious.
        elif brand_match and not brand_on_shared_platform:
            final_prediction = "PHISHING"

        elif (
            ml_is_phishing
            and ml_result["risk_score"] >= PHISHING_ML_THRESHOLD
            and not ml_only_ambiguous
        ):
            final_prediction = "PHISHING"

        # Registered only days ago AND the ML model already sees phishing.
        elif new_domain and ml_is_phishing and not ml_only_ambiguous:
            final_prediction = "PHISHING"

        elif (
            ml_is_phishing
            or rule_is_phishing
            or brand_match
            or new_domain
            or dns_unavailable_review
            or final_risk_score >= SUSPICIOUS_RISK_MIN
        ):
            final_prediction = "SUSPICIOUS"

        else:
            final_prediction = "LEGITIMATE"

        # Keep the number inside the band of its label.
        if final_prediction == "PHISHING":
            final_risk_score = max(final_risk_score, PHISHING_RISK_MIN)
        elif final_prediction == "SUSPICIOUS":
            final_risk_score = min(
                max(final_risk_score, SUSPICIOUS_RISK_MIN),
                SUSPICIOUS_RISK_MAX,
            )

        decision_sources = []

        if ml_is_phishing:
            decision_sources.append("Character n-gram ML model")

        if rule_is_phishing:
            decision_sources.append("Local URL and brand-impersonation rules")

        if ml_only_ambiguous and ml_is_phishing:
            if is_shortener:
                decision_sources.append(
                    "Short link hides its real destination"
                )
            else:
                decision_sources.append(
                    "Private network address, not a public website"
                )

        if new_domain:
            decision_sources.append(
                "Domain age check (newly registered domain)"
            )

        if dns_unavailable:
            decision_sources.append(
                "DNS lookup unavailable; domain ownership and destination could not be verified"
            )

        if redirect_result and redirect_result.get("status") == "resolved":
            decision_sources.append("Safe redirect destination inspection")

        if blocklist_match:
            decision_sources.append("Local blocklist")

        if external_match:
            decision_sources.extend(
                provider["provider"]
                for provider in threat_result["providers"]
                if provider.get("match")
            )

        if trusted_domain_override:
            decision_sources.append("Trusted domain (local allowlist)")

        domain_intelligence = next(
            (
                provider for provider in threat_result.get("providers", [])
                if provider.get("provider") == "DNS and TLS inspection"
            ),
            None,
        )
        domain_indicators = []
        if domain_intelligence:
            if domain_intelligence.get("dns_status") == "ok":
                domain_indicators.append("DNS records successfully resolved")
            if domain_intelligence.get("tls_status") == "valid":
                domain_indicators.append("HTTPS certificate successfully validated")
            domain_indicators.extend(domain_intelligence.get("signals", []))

        if not decision_sources:
            decision_sources.append(
                "No threat detected by configured checks"
            )

        if online_used:
            detection_mode = "HYBRID_ONLINE_AND_OFFLINE"
        elif online:
            detection_mode = "OFFLINE_FALLBACK_NO_INTERNET"
        else:
            detection_mode = "OFFLINE_ML_AND_LOCAL_RULES"

        if final_prediction == "PHISHING":
            message = (
                "A phishing threat was detected. Do not open this URL "
                "or enter sensitive information."
            )
        elif final_prediction == "SUSPICIOUS":
            if dns_unavailable_review:
                message = (
                    "The domain could not be verified through DNS and the URL "
                    "has additional risk signals. Treat it as suspicious until "
                    "you verify it through an official source."
                )
            else:
                message = (
                    "This URL has suspicious indicators. Verify the website "
                    "carefully before proceeding."
                )
        else:
            message = (
                "No threat was found by the enabled checks. "
                "This does not guarantee the URL is safe."
            )

        return {
            "url": url,
            "final_prediction": final_prediction,
            "final_risk_score": round(min(final_risk_score, 100), 2),
            "ml_result": ml_result,
            "ml_confidence_applicable": ml_confidence_applicable,
            "local_intelligence": local_result,
            "threat_intelligence": threat_result,
            "redirect_analysis": redirect_result,
            "domain_intelligence": domain_intelligence,
            "analyzed_url": analysis_url,
            "decision_sources": decision_sources,
            "indicators": (
                (list(ml_result.get("indicators", [])) if ml_confidence_applicable else [])
                + [
                    item.get("name", str(item))
                    for item in local_result.get("indicators", [])
                ]
                + (
                    ["Matched an external threat-intelligence database"]
                    if external_match else []
                )
                + (
                    [
                        "Domain registered only "
                        f"{threat_result.get('domain_age_days')} day(s) ago"
                    ]
                    if new_domain else []
                )
                + (
                    ["Short URL destination safely inspected"]
                    if redirect_result and redirect_result.get("status") == "resolved"
                    else []
                )
                + domain_indicators
            ),
            "detection_mode": detection_mode,
            "internet_required": False,
            "online": {
                "requested": bool(online),
                "internet": internet,
                "used": online_used,
                "domain_age_days": threat_result.get("domain_age_days"),
            },
            "message": message,
        }


_hybrid_service = None


def get_hybrid_service():
    global _hybrid_service

    if _hybrid_service is None:
        _hybrid_service = HybridDetectionService()

    return _hybrid_service
