"""Country-aware currency quotes for subscription requests.

USD remains the authoritative plan currency. Local amounts are display/payment
quotes only and are locked onto each request when it is submitted.
"""
from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
from threading import Lock
from urllib.error import URLError
from urllib.request import Request, urlopen
import json
import time

_COUNTRIES_URL = "https://restcountries.com/v3.1/all?fields=name,cca2,currencies"
_RATES_URL = "https://open.er-api.com/v6/latest/USD"
_TIMEOUT_SECONDS = 5
_COUNTRY_TTL_SECONDS = 24 * 60 * 60
_RATE_TTL_SECONDS = 60 * 60
_lock = Lock()
_cache = {"countries": None, "countries_at": 0.0, "rates": None, "rates_at": 0.0}

_CURATED_COUNTRIES = [
    {"code": "RW", "name": "Rwanda", "currency": "RWF"},
    {"code": "US", "name": "United States", "currency": "USD"},
    {"code": "GB", "name": "United Kingdom", "currency": "GBP"},
    {"code": "CA", "name": "Canada", "currency": "CAD"},
    {"code": "AU", "name": "Australia", "currency": "AUD"},
    {"code": "NZ", "name": "New Zealand", "currency": "NZD"},
    {"code": "KE", "name": "Kenya", "currency": "KES"},
    {"code": "UG", "name": "Uganda", "currency": "UGX"},
    {"code": "TZ", "name": "Tanzania", "currency": "TZS"},
    {"code": "NG", "name": "Nigeria", "currency": "NGN"},
    {"code": "ZA", "name": "South Africa", "currency": "ZAR"},
    {"code": "GH", "name": "Ghana", "currency": "GHS"},
    {"code": "IN", "name": "India", "currency": "INR"},
    {"code": "JP", "name": "Japan", "currency": "JPY"},
    {"code": "CN", "name": "China", "currency": "CNY"},
    {"code": "SG", "name": "Singapore", "currency": "SGD"},
    {"code": "AE", "name": "United Arab Emirates", "currency": "AED"},
    {"code": "SA", "name": "Saudi Arabia", "currency": "SAR"},
    {"code": "DE", "name": "Germany", "currency": "EUR"},
    {"code": "FR", "name": "France", "currency": "EUR"},
    {"code": "IT", "name": "Italy", "currency": "EUR"},
    {"code": "ES", "name": "Spain", "currency": "EUR"},
    {"code": "NL", "name": "Netherlands", "currency": "EUR"},
    {"code": "IE", "name": "Ireland", "currency": "EUR"},
    {"code": "CH", "name": "Switzerland", "currency": "CHF"},
    {"code": "SE", "name": "Sweden", "currency": "SEK"},
    {"code": "NO", "name": "Norway", "currency": "NOK"},
    {"code": "BR", "name": "Brazil", "currency": "BRL"},
    {"code": "MX", "name": "Mexico", "currency": "MXN"},
    {"code": "TR", "name": "Türkiye", "currency": "TRY"},
    {"code": "EG", "name": "Egypt", "currency": "EGP"},
    {"code": "MA", "name": "Morocco", "currency": "MAD"},
    {"code": "ID", "name": "Indonesia", "currency": "IDR"},
    {"code": "MY", "name": "Malaysia", "currency": "MYR"},
    {"code": "PK", "name": "Pakistan", "currency": "PKR"},
    {"code": "BD", "name": "Bangladesh", "currency": "BDT"},
    {"code": "PH", "name": "Philippines", "currency": "PHP"},
    {"code": "TH", "name": "Thailand", "currency": "THB"},
    {"code": "KR", "name": "South Korea", "currency": "KRW"},
    {"code": "IL", "name": "Israel", "currency": "ILS"},
]

def _fetch_json(url):
    request = Request(url, headers={"User-Agent": "PhishGuard/1.0", "Accept": "application/json"})
    with urlopen(request, timeout=_TIMEOUT_SECONDS) as response:
        if response.status != 200:
            raise URLError(f"Unexpected HTTP status: {response.status}")
        return json.loads(response.read().decode("utf-8"))


def get_countries(force_refresh=False):
    """Return the curated international country list without relying on a live API."""
    return [dict(country) for country in _CURATED_COUNTRIES]


def get_usd_rates(force_refresh=False):
    now = time.time()
    with _lock:
        cached = _cache["rates"]
        fresh = cached and now - _cache["rates_at"] < _RATE_TTL_SECONDS
    if fresh and not force_refresh:
        return cached

    try:
        payload = _fetch_json(_RATES_URL)
        rates = payload.get("rates") if isinstance(payload, dict) else None
        if payload.get("result") != "success" or not isinstance(rates, dict):
            raise ValueError("Exchange-rate provider did not return usable rates")
        normalized = {
            str(code).upper(): float(value)
            for code, value in rates.items()
            if len(str(code)) == 3 and isinstance(value, (int, float)) and value > 0
        }
        normalized["USD"] = 1.0
        updated = payload.get("time_last_update_utc") or datetime.now(timezone.utc).isoformat()
        result = {"rates": normalized, "updated_at": str(updated), "source": "open.er-api.com"}
        with _lock:
            _cache.update(rates=result, rates_at=now)
        return result
    except Exception:
        with _lock:
            if _cache["rates"]:
                return _cache["rates"]
        return {"rates": {"USD": 1.0}, "updated_at": None, "source": "USD fallback"}


def get_currency_options():
    countries = get_countries()
    rates = get_usd_rates()
    return {
        "success": True,
        "base_currency": "USD",
        "countries": countries,
        "rate_updated_at": rates["updated_at"],
        "rate_source": rates["source"],
        "available_currencies": sorted(rates["rates"].keys()),
    }


def build_subscription_quote(plan_id, country_code, currency_code=None):
    from backend.services.plan_service import PLANS

    plan_id = str(plan_id or "").strip().lower()
    if plan_id not in ("pro", "business"):
        raise ValueError("Choose Pro or Business.")
    country_code = str(country_code or "").strip().upper()
    if len(country_code) != 2:
        raise ValueError("Choose a valid country.")

    countries = get_countries()
    country = next((item for item in countries if item["code"] == country_code), None)
    if not country:
        raise ValueError("The selected country is not available. Refresh the country list and try again.")

    local_currency = country["currency"].upper()
    chosen_currency = str(currency_code or local_currency).strip().upper()
    if chosen_currency not in ("USD", local_currency):
        raise ValueError("Choose USD or the selected country's local currency.")

    rate_data = get_usd_rates()
    local_rate = float(rate_data["rates"].get(local_currency, 0) or 0)
    local_quote_available = local_currency == "USD" or local_rate > 0
    if not local_quote_available and chosen_currency != "USD":
        raise ValueError(f"A current exchange rate for {local_currency} is not available. You can select USD instead.")

    base_amount = Decimal(str(PLANS[plan_id]["price_usd"]))
    local_amount = (
        (base_amount * Decimal(str(local_rate))).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        if local_quote_available else None
    )
    chosen_rate = 1.0 if chosen_currency == "USD" else local_rate
    amount = base_amount if chosen_currency == "USD" else local_amount
    return {
        "plan_id": plan_id,
        "country_code": country_code,
        "country_name": country["name"],
        "local_currency": local_currency,
        "currency_code": chosen_currency,
        "base_amount_usd": float(base_amount),
        "amount": float(amount),
        "local_amount": float(local_amount) if local_amount is not None else None,
        "local_quote_available": local_quote_available,
        "exchange_rate": float(chosen_rate),
        "local_exchange_rate": float(local_rate) if local_quote_available else None,
        "exchange_rate_updated_at": rate_data["updated_at"],
        "exchange_rate_source": rate_data["source"],
    }
