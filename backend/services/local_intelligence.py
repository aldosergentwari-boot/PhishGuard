import re
import unicodedata

from backend.config import BASE_DIR
from ml.features.extract_features import (
    extract_features,
    parse_url
)

try:
    import tldextract
    _domain_extractor = tldextract.TLDExtract(suffix_list_urls=())
except ImportError:
    _domain_extractor = None

BRAND_DOMAINS = {
    "paypal": {"paypal.com"},
    "google": {"google.com", "googleusercontent.com", "googleapis.com"},
    "youtube": {"youtube.com"},
    "microsoft": {
        "microsoft.com", "live.com", "office.com",
        "microsoftonline.com", "office365.com", "microsoft365.com"
    },
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.co.jp"},
    "facebook": {"facebook.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "ebay": {"ebay.com"},
    "yahoo": {"yahoo.com"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "irembo": {"irembo.gov.rw"},
    "rra": {"rra.gov.rw"},
    "mtn": {"mtn.co.rw", "mtn.com"},
    "airtel": {"airtel.co.rw", "airtel.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "att": {"att.com", "att.net"},
    "bradesco": {
        "banco.bradesco", "bradesco.bradesco", "bradesco.com.br",
        "bradescoasset.com.br", "bradescobbi.com.br", "bradescobank",
    },
}
BRAND_OFFICIAL_URLS = {
    "paypal": "https://www.paypal.com/",
    "google": "https://www.google.com/",
    "youtube": "https://www.youtube.com/",
    "microsoft": "https://www.microsoft.com/",
    "apple": "https://www.apple.com/",
    "amazon": "https://www.amazon.com/",
    "facebook": "https://www.facebook.com/",
    "instagram": "https://www.instagram.com/",
    "whatsapp": "https://www.whatsapp.com/",
    "netflix": "https://www.netflix.com/",
    "linkedin": "https://www.linkedin.com/",
    "dropbox": "https://www.dropbox.com/",
    "dhl": "https://www.dhl.com/",
    "fedex": "https://www.fedex.com/",
    "ebay": "https://www.ebay.com/",
    "yahoo": "https://www.yahoo.com/",
    "binance": "https://www.binance.com/",
    "coinbase": "https://www.coinbase.com/",
    "irembo": "https://irembo.gov.rw/",
    "rra": "https://www.rra.gov.rw/",
    "mtn": "https://www.mtn.com/",
    "airtel": "https://www.airtel.com/",
    "steam": "https://store.steampowered.com/",
    "att": "https://www.att.com/",
    "bradesco": "https://banco.bradesco/",
}

BRAND_ACTION_WORDS = (
    "login", "signin", "verify", "verification", "secure", "account",
    "password", "update", "confirm", "recover", "wallet", "support",
    "suspended", "unlock", "billing", "payment", "webscr",
    "refund", "reward", "winner", "promo", "claim", "prize", "giveaway", "help",
    "acesso", "entrar", "senha", "conta", "pagamento",
)



_CONFUSABLES = str.maketrans({
    "0": "o", "1": "l", "3": "e", "5": "s",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "х": "x", "і": "i", "ј": "j", "у": "y",
})
_CREDENTIAL_PATH_WORDS = (
    "login", "log-in", "signin", "sign-in", "verify", "verification",
    "account", "password", "reset", "authenticate", "auth", "webmail",
    "wallet", "billing", "payment", "secure", "session", "recover",
)
_SENSITIVE_QUERY_KEYS = {
    "redirect", "redirect_uri", "return", "returnurl", "next", "continue",
    "url", "target", "dest", "destination", "callback", "to",
}


def _domain_skeleton(value):
    value = unicodedata.normalize("NFKC", str(value or "")).casefold()
    return value.translate(_CONFUSABLES)


def _edit_distance_at_most_one(first, second):
    if first == second:
        return True
    if abs(len(first) - len(second)) > 1:
        return False
    if len(first) > len(second):
        first, second = second, first
    i = j = differences = 0
    while i < len(first) and j < len(second):
        if first[i] == second[j]:
            i += 1
            j += 1
            continue
        differences += 1
        if differences > 1:
            return False
        if len(first) == len(second):
            i += 1
        j += 1
    return True


INTELLIGENCE_DIR = (
    BASE_DIR / "ml" / "dataset" / "intelligence"
)

BLOCKLIST_FILE = INTELLIGENCE_DIR / "blocklist.txt"
ALLOWLIST_FILE = INTELLIGENCE_DIR / "allowlist.txt"


class LocalIntelligenceService:

    def __init__(self):

        INTELLIGENCE_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        BLOCKLIST_FILE.touch(exist_ok=True)
        ALLOWLIST_FILE.touch(exist_ok=True)

        self.blocklist = self._load_domains(BLOCKLIST_FILE)
        self.allowlist = self._load_domains(ALLOWLIST_FILE)

    @staticmethod
    def _normalize_domain(domain):

        domain = domain.strip().lower().rstrip(".")

        domain = domain.removeprefix("*.")

        while domain.startswith("www."):
            domain = domain[4:]

        return domain

    @classmethod
    def _load_domains(cls, file_path):

        domains = set()

        with open(file_path, "r", encoding="utf-8") as file:

            for line in file:

                domain = line.strip()

                if not domain or domain.startswith("#"):
                    continue

                # Support full URLs in domain lists
                if "://" in domain:
                    domain = parse_url(domain).hostname or domain

                domain = cls._normalize_domain(domain)

                if domain:
                    domains.add(domain)

        return domains

    @staticmethod
    def _get_hostname(url):

        parsed = parse_url(url)

        hostname = parsed.hostname or ""

        return LocalIntelligenceService._normalize_domain(
            hostname
        )

    @staticmethod
    def _matches_domain(hostname, domain_set):

        for domain in domain_set:

            if hostname == domain:
                return True

            if hostname.endswith("." + domain):
                return True

        return False

    def reload_lists(self):

        self.blocklist = self._load_domains(BLOCKLIST_FILE)
        self.allowlist = self._load_domains(ALLOWLIST_FILE)

    @staticmethod
    def _registrable_domain(hostname):
        if not hostname:
            return ""
        if _domain_extractor is not None:
            extracted = _domain_extractor(hostname)
            if extracted.top_domain_under_public_suffix:
                return extracted.top_domain_under_public_suffix.lower()
        parts = hostname.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else hostname

    @classmethod
    def _brand_impersonation(cls, hostname, url):
        """Flag brand names used on unrelated domains, not official domains."""
        if not hostname:
            return None
        registered = cls._registrable_domain(hostname)
        # Match complete hostname labels rather than arbitrary substrings.
        # This avoids treating legitimate domains such as googleusercontent.com
        # as brand impersonation merely because they contain "google".
        host_tokens = set(re.split(r"[-_.]", hostname))
        url_lower = url.lower()

        # Identify labels placed BEFORE the registrable domain. A brand used as
        # an exact subdomain label on an unrelated registrable domain is itself
        # a strong impersonation signal (e.g. ebay.scammer.com), even when the
        # URL has no /login or /verify path.
        subdomain_labels = set()
        if registered and hostname.endswith("." + registered):
            subdomain_part = hostname[: -(len(registered) + 1)]
            subdomain_labels = set(subdomain_part.split("."))

        for brand, official_domains in BRAND_DOMAINS.items():
            if any(registered == official or registered.endswith("." + official)
                   for official in official_domains):
                continue

            # Short names (att, rra, mtn) must be a WHOLE word.
            brand_in_host = brand in host_tokens

            exact_brand_subdomain = brand in subdomain_labels
            action_in_url = any(word in url_lower for word in BRAND_ACTION_WORDS)
            registered_label = registered.split(".", 1)[0]
            skeleton_brand = _domain_skeleton(brand)
            candidate_labels = [registered_label, *subdomain_labels]
            lookalike_brand = (
                len(brand) >= 5
                and any(
                    label != brand
                    and (
                        _domain_skeleton(label) == skeleton_brand
                        or _edit_distance_at_most_one(
                            _domain_skeleton(label), skeleton_brand
                        )
                    )
                    for label in candidate_labels
                )
            )

            embedded_brand_with_action = (
                len(brand) >= 5
                and any(
                    skeleton_brand in _domain_skeleton(label)
                    for label in candidate_labels
                    if _domain_skeleton(label) != skeleton_brand
                )
                and action_in_url
            )

            if (
                exact_brand_subdomain
                or lookalike_brand
                or embedded_brand_with_action
                or (brand_in_host and action_in_url)
            ):
                reason = (
                    "Brand name used as a subdomain on an unrelated domain."
                    if exact_brand_subdomain else
                    "Domain combines a known brand name with access or account language."
                    if embedded_brand_with_action else
                    "Domain closely imitates a known brand name."
                    if lookalike_brand else
                    "Brand name combined with account/security language on an unrelated domain."
                )
                return {
                    "brand": brand,
                    "domain": registered,
                    "official_url": BRAND_OFFICIAL_URLS.get(brand),
                    "reason": reason,
                }
        return None

    def analyze(self, url):

        features = extract_features(url)

        hostname = self._get_hostname(url)
        brand_match = self._brand_impersonation(hostname, url)

        is_blocklisted = self._matches_domain(
            hostname,
            self.blocklist
        )

        is_allowlisted = self._matches_domain(
            hostname,
            self.allowlist
        )

        score = 0
        indicators = []

        # Blocklist always takes priority
        if is_blocklisted:

            score = 100

            indicators.append({
                "name": "Blocklist match",
                "description": (
                    "This domain exists in the local blocklist."
                ),
                "weight": 100
            })

        # Evaluate URL-level evidence even for allowlisted domains. The hybrid
        # decision applies the trusted-domain exception only when no strong
        # local or external threat evidence exists.
        else:

            if features["has_ip"]:

                score += 20

                indicators.append({
                    "name": "IP address",
                    "description": (
                        "The URL uses an IP address instead of a domain."
                    ),
                    "weight": 20
                })

            if features["has_at_symbol"]:

                score += 20

                indicators.append({
                    "name": "At symbol",
                    "description": (
                        "The URL contains an @ symbol."
                    ),
                    "weight": 20
                })

            if features["has_punycode"]:

                score += 35

                indicators.append({
                    "name": "Punycode",
                    "description": (
                        "The domain contains an encoded internationalized label that may imitate another domain."
                    ),
                    "weight": 35
                })

            if features["uses_shortener"]:

                score += 35

                indicators.append({
                    "name": "URL shortener",
                    "description": (
                        "The shortened URL hides its final destination; verify it before opening."
                    ),
                    "weight": 35
                })

            suspicious_count = min(
                features["suspicious_word_count"],
                3
            )

            if suspicious_count:

                weight = suspicious_count * 5
                score += weight

                indicators.append({
                    "name": "Suspicious keywords",
                    "description": (
                        f"{suspicious_count} suspicious keyword(s) detected."
                    ),
                    "weight": weight
                })

            parsed = parse_url(url)
            path_lower = (parsed.path or "").casefold()
            query_lower = (parsed.query or "").casefold()
            credential_terms = sorted({
                word for word in _CREDENTIAL_PATH_WORDS
                if word in path_lower.split("/")
            })
            if credential_terms:
                weight = min(20, len(credential_terms) * 7)
                score += weight
                indicators.append({
                    "name": "Credential-related path",
                    "description": "The URL path contains sign-in, account, or credential-related terms.",
                    "weight": weight,
                })

            query_keys = {
                part.split("=", 1)[0].strip().casefold()
                for part in (parsed.query or "").split("&") if part
            }
            if query_keys & _SENSITIVE_QUERY_KEYS and any(
                token in query_lower for token in ("http%3a", "https%3a", "://", "%2f%2f")
            ):
                score += 15
                indicators.append({
                    "name": "Encoded redirect parameter",
                    "description": "A query parameter appears to carry an encoded external redirect destination.",
                    "weight": 15,
                })

            if any(ord(char) > 127 for char in hostname):
                score += 15
                indicators.append({
                    "name": "Unicode domain characters",
                    "description": "The domain contains non-ASCII characters that may be used to imitate another domain.",
                    "weight": 15,
                })

            if features["num_subdomains"] >= 3:

                score += 10

                indicators.append({
                    "name": "Multiple subdomains",
                    "description": (
                        "The URL contains three or more subdomains."
                    ),
                    "weight": 10
                })

            if features["url_length"] > 100:

                score += 5

                indicators.append({
                    "name": "Long URL",
                    "description": (
                        "The URL is unusually long."
                    ),
                    "weight": 5
                })

            if features["url_entropy"] >= 4.2:

                score += 10

                indicators.append({
                    "name": "High URL entropy",
                    "description": (
                        "The URL contains high character randomness."
                    ),
                    "weight": 10
                })

        if brand_match:
            score += 45
            indicators.append({
                "name": "Possible brand impersonation",
                "description": brand_match["reason"],
                "weight": 45
            })

        score = min(score, 100)

        return {
            "domain": hostname,
            "rule_risk_score": score,
            "blocklist_match": is_blocklisted,
            "allowlist_match": is_allowlisted,
            "brand_impersonation_match": bool(brand_match),
            "brand_impersonation": brand_match,
            "indicators": indicators,
            "lists": {
                "blocklist_entries": len(self.blocklist),
                "allowlist_entries": len(self.allowlist)
            }
        }


_local_intelligence = None


def get_local_intelligence_service():

    global _local_intelligence

    if _local_intelligence is None:

        _local_intelligence = LocalIntelligenceService()

    return _local_intelligence
