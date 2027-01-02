"""Side-effect-free registered-domain grouping shared by training and audits."""
from urllib.parse import urlparse

import tldextract

# Never fetch the public suffix list at runtime; use the packaged snapshot.
_extract_domain = tldextract.TLDExtract(suffix_list_urls=())


def get_domain_group(url):
    """Return a registered domain so related URLs stay in one data split."""
    value = str(url or "").strip()
    if not value:
        return "unknown"
    try:
        parsed = urlparse(value if "://" in value else "//" + value)
        hostname = parsed.hostname
        if not hostname:
            return value.lower()
        hostname = hostname.lower().strip(".")
        registered = _extract_domain(hostname).top_domain_under_public_suffix
        if registered:
            return registered.lower()
        return hostname
    except Exception:
        return value.lower()
