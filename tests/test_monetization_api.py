import pytest

from backend.app import create_app


@pytest.fixture
def client(tmp_path, monkeypatch):
    import backend.database.auth_service as auth_module
    monkeypatch.setattr(auth_module, "DATABASE_PATH", tmp_path / "auth_test.db")
    app = create_app()
    app.config.update(TESTING=True, SECRET_KEY="test-secret")
    with app.test_client() as test_client:
        yield test_client


def _csrf(client):
    response = client.get("/api/auth/csrf")
    assert response.status_code == 200
    return response.get_json()["csrf_token"]


def test_plan_catalog_has_confirmed_seven_month_business_term(client):
    response = client.get("/api/billing/plans")
    assert response.status_code == 200
    plans = response.get_json()["plans"]
    assert plans["free"]["price_usd"] == 0
    assert plans["pro"]["price_usd"] == 7.45
    assert plans["pro"]["billing_interval_months"] == 1
    assert plans["business"]["price_usd"] == 24.45
    assert plans["business"]["billing_interval_months"] == 7


def test_anonymous_visitors_receive_guest_plan(client):
    response = client.get("/api/billing/me")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["authenticated"] is False
    assert payload["plan"]["plan_id"] == "guest"
    assert payload["usage"]["scans_limit"] == 10


def test_registration_creates_free_subscription(client):
    token = _csrf(client)
    response = client.post(
        "/api/auth/register",
        json={"email": "tester@example.com", "password": "correct horse battery"},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 201
    assert response.get_json()["plan"] == "free"
    me = client.get("/api/auth/me").get_json()
    assert me["authenticated"] is True
    assert me["subscription"]["plan_id"] == "free"


def test_auth_mutations_require_csrf(client):
    response = client.post(
        "/api/auth/register",
        json={"email": "tester@example.com", "password": "correct horse battery"},
    )
    assert response.status_code == 403


def test_paid_checkout_cannot_be_activated_by_client(client):
    token = _csrf(client)
    registered = client.post(
        "/api/auth/register",
        json={"email": "tester@example.com", "password": "correct horse battery"},
        headers={"X-CSRF-Token": token},
    )
    assert registered.status_code == 201
    token = _csrf(client)
    response = client.post(
        "/api/billing/checkout",
        json={"plan_id": "business", "price_usd": 0.01},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 410
    assert client.get("/api/billing/me").get_json()["plan"]["plan_id"] == "free"



def test_ads_are_disabled_by_default(client, monkeypatch):
    for key in ("ADS_ENABLED", "ADSENSE_APPROVED", "ADS_CONSENT_CONFIGURED", "ADSENSE_CLIENT_ID", "ADSENSE_SLOT_ID"):
        monkeypatch.delenv(key, raising=False)
    response = client.get("/api/ads/config")
    assert response.status_code == 200
    assert response.get_json()["enabled"] is False


def test_ads_require_approval_and_valid_publisher_configuration(client, monkeypatch):
    monkeypatch.setenv("ADS_ENABLED", "true")
    monkeypatch.setenv("ADSENSE_APPROVED", "true")
    monkeypatch.setenv("ADSENSE_CLIENT_ID", "ca-pub-1234567890123456")
    monkeypatch.setenv("ADSENSE_SLOT_ID", "1234567890")
    # Publisher approval alone is insufficient: a certified CMP must be installed.
    monkeypatch.setenv("ADS_CONSENT_CONFIGURED", "true")
    response = client.get("/api/ads/config")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["enabled"] is True
    assert payload["provider"] == "adsense"
    assert payload["client_id"] == "ca-pub-1234567890123456"


def test_ads_never_enable_without_publisher_approval(client, monkeypatch):
    monkeypatch.setenv("ADS_ENABLED", "true")
    monkeypatch.setenv("ADSENSE_APPROVED", "false")
    monkeypatch.setenv("ADSENSE_CLIENT_ID", "ca-pub-1234567890123456")
    monkeypatch.setenv("ADSENSE_SLOT_ID", "1234567890")
    monkeypatch.setenv("ADS_CONSENT_CONFIGURED", "true")
    response = client.get("/api/ads/config")
    assert response.status_code == 200
    assert response.get_json()["enabled"] is False


def test_ads_remain_disabled_until_certified_consent_platform_is_configured(client, monkeypatch):
    monkeypatch.setenv("ADS_ENABLED", "true")
    monkeypatch.setenv("ADSENSE_APPROVED", "true")
    monkeypatch.setenv("ADSENSE_CLIENT_ID", "ca-pub-1234567890123456")
    monkeypatch.setenv("ADSENSE_SLOT_ID", "1234567890")
    monkeypatch.delenv("ADS_CONSENT_CONFIGURED", raising=False)
    payload = client.get("/api/ads/config").get_json()
    assert payload["enabled"] is False
    assert payload["client_id"] is None
    assert payload["consent_configured"] is False


def test_payment_history_requires_sign_in(client):
    response = client.get("/api/billing/payments")
    assert response.status_code == 401


def test_payment_history_returns_only_the_signed_in_users_records(client):
    token = _csrf(client)
    registered = client.post(
        "/api/auth/register",
        json={"email": "payments@example.com", "password": "correct horse battery"},
        headers={"X-CSRF-Token": token},
    )
    assert registered.status_code == 201
    from backend.database.auth_service import auth_service
    with auth_service.connection() as db:
        db.execute(
            """INSERT INTO payment_transactions
            (user_id,plan_id,tx_ref,amount,currency,payment_method,status,created_at,updated_at)
            VALUES (1,'pro','private-payment-ref',7.45,'USD','card','successful','2026-11-25T12:00:00+00:00','2026-11-25T12:00:00+00:00')"""
        )
    response = client.get("/api/billing/payments")
    assert response.status_code == 200
    payload = response.get_json()
    assert len(payload["payments"]) == 1
    assert payload["payments"][0]["plan_id"] == "pro"
    assert payload["payments"][0]["status"] == "successful"
    assert "tx_ref" not in payload["payments"][0]


def test_admin_monetization_status_is_private(client):
    response = client.get("/api/admin/management/monetization")
    assert response.status_code == 401


def test_verified_new_subscription_supersedes_previous_active_period(client):
    token = _csrf(client)
    registered = client.post(
        "/api/auth/register",
        json={"email": "renewal@example.com", "password": "correct horse battery"},
        headers={"X-CSRF-Token": token},
    )
    assert registered.status_code == 201

    from backend.services.plan_service import activate_subscription, get_account_plan
    from datetime import datetime, timezone
    start = datetime.now(timezone.utc)
    activate_subscription(1, "pro", "test", "provider-period-one", period_start=start)
    activate_subscription(1, "business", "test", "provider-period-two", period_start=start)

    from backend.database.auth_service import auth_service
    with auth_service.connection() as db:
        rows = db.execute(
            "SELECT plan_id,status FROM subscriptions WHERE user_id=1 ORDER BY id"
        ).fetchall()
    assert [(row["plan_id"], row["status"]) for row in rows] == [
        ("free", "superseded"),
        ("pro", "superseded"),
        ("business", "active"),
    ]
    assert get_account_plan(1)["plan_id"] == "business"


def test_public_plan_catalog_never_advertises_legacy_checkout(client, monkeypatch):
    monkeypatch.setenv("FLW_SECRET_KEY", "legacy-secret")
    monkeypatch.setenv("FLW_SECRET_HASH", "legacy-hash")
    monkeypatch.setenv("FLW_REDIRECT_URL", "https://example.test/callback")
    monkeypatch.setenv("FLW_PRO_PRICE_RWF", "2500")
    monkeypatch.setenv("FLW_BUSINESS_PRICE_RWF", "9000")
    monkeypatch.setenv("PK_API_TOKEN", "legacy-token")
    monkeypatch.setenv("PK_MERCHANT_KEY", "legacy-merchant")
    response = client.get("/api/billing/plans")
    assert response.status_code == 200
    checkout = response.get_json()["checkout"]
    assert checkout["enabled"] is False
    assert checkout["provider"] is None
    assert checkout["manual_requests"] is True
    assert checkout["card"] is False
    assert checkout["mobile_money"] is False



def test_paid_plan_request_is_linked_to_signed_in_account_and_does_not_activate(client, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_OWNER_EMAIL", "owner@example.com")
    token = _csrf(client)
    registered = client.post(
        "/api/auth/register",
        json={"email": "requester@example.com", "password": "correct horse battery"},
        headers={"X-CSRF-Token": token},
    )
    assert registered.status_code == 201
    token = _csrf(client)
    response = client.post(
        "/api/billing/requests",
        json={"plan_id": "pro", "customer_name": "Test Customer",
              "phone_number": "+250788123456", "payment_method": "mtn_momo",
              "message": "Please contact me.", "country_code": "US", "currency_code": "USD"},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 201
    assert response.get_json()["request_id"] > 0
    assert client.get("/api/billing/me").get_json()["plan"]["plan_id"] == "free"


def test_subscription_request_requires_csrf_and_prevents_duplicate_pending_request(client):
    token = _csrf(client)
    registered = client.post(
        "/api/auth/register",
        json={"email": "requester@example.com", "password": "correct horse battery"},
        headers={"X-CSRF-Token": token},
    )
    assert registered.status_code == 201
    payload = {"plan_id": "business", "customer_name": "Test Customer",
               "phone_number": "+250788123456", "payment_method": "airtel_money",
               "country_code": "US", "currency_code": "USD"}
    assert client.post("/api/billing/requests", json=payload).status_code == 403
    token = _csrf(client)
    first = client.post("/api/billing/requests", json=payload, headers={"X-CSRF-Token": token})
    assert first.status_code == 201
    second = client.post("/api/billing/requests", json=payload, headers={"X-CSRF-Token": token})
    assert second.status_code == 409


def test_only_owner_can_approve_after_confirming_verified_payment(client, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_OWNER_EMAIL", "owner@example.com")
    token = _csrf(client)
    owner = client.post(
        "/api/auth/register",
        json={"email": "owner@example.com", "password": "correct horse battery"},
        headers={"X-CSRF-Token": token},
    )
    assert owner.status_code == 201
    from backend.database.auth_service import auth_service
    with auth_service.connection() as db:
        db.execute("UPDATE users SET email_verified=1 WHERE id=1")
    token = _csrf(client)
    customer = client.post(
        "/api/auth/register",
        json={"email": "customer@example.com", "password": "correct horse battery"},
        headers={"X-CSRF-Token": token},
    )
    assert customer.status_code == 201
    from backend.database.auth_service import auth_service
    with auth_service.connection() as db:
        db.execute("UPDATE users SET email_verified=1 WHERE id=1")
    token = _csrf(client)
    request_response = client.post(
        "/api/billing/requests",
        json={"plan_id": "business", "customer_name": "Customer",
              "phone_number": "+250788123456", "payment_method": "bank_transfer",
              "country_code": "US", "currency_code": "USD"},
        headers={"X-CSRF-Token": token},
    )
    assert request_response.status_code == 201
    request_id = request_response.get_json()["request_id"]
    assert client.get("/api/billing/me").get_json()["plan"]["plan_id"] == "free"
    with client.session_transaction() as sess:
        sess.pop("account_id", None)
        sess.pop("account_email", None)
        sess.pop("session_version", None)
        sess["phishguard_admin_user_id"] = 1
        sess["phishguard_admin_email"] = "owner@example.com"
        sess["phishguard_admin_session_version"] = 0
    denied = client.post(
        f"/api/admin/management/subscription-requests/{request_id}/approve",
        json={"payment_confirmed": False, "payment_reference": "pending"},
        headers={"X-CSRF-Token": token},
    )
    assert denied.status_code == 400
    approved = client.post(
        f"/api/admin/management/subscription-requests/{request_id}/approve",
        json={"payment_confirmed": True, "payment_reference": "BANK-REF-123"},
        headers={"X-CSRF-Token": token},
    )
    assert approved.status_code == 200
    with auth_service.connection() as db:
        active = db.execute("SELECT plan_id,status FROM subscriptions WHERE user_id=2 ORDER BY id DESC LIMIT 1").fetchone()
    assert active["plan_id"] == "business"
    assert active["status"] == "active"
    with auth_service.connection() as db:
        payment = db.execute(
            "SELECT amount,currency,status,provider FROM payment_transactions WHERE user_id=2 ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert payment["amount"] == 24.45
    assert payment["currency"] == "USD"
    assert payment["status"] == "successful"
    assert payment["provider"] == "admin_manual"

    from backend.services import email_service
    monkeypatch.setattr(email_service, "send_owner_customer_email", lambda *args: False)
    reply = client.post(
        f"/api/admin/management/subscription-requests/{request_id}/reply",
        json={"subject": "PhishGuard Business request update",
              "message": "Thank you for contacting PhishGuard. Please review the payment instructions."},
        headers={"X-CSRF-Token": token},
    )
    assert reply.status_code == 200
    assert reply.get_json()["email_sent"] is False
    assert reply.get_json()["mailto_url"].startswith("mailto:customer@example.com")
    with auth_service.connection() as db:
        notice = db.execute(
            "SELECT title,message,category FROM user_notifications WHERE user_id=2 ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert notice["title"] == "PhishGuard Business request update"
    assert "payment instructions" in notice["message"]
    assert notice["category"] == "subscription"


def test_legacy_payment_callbacks_are_retired(client):
    assert client.get("/api/billing/callback?status=successful&tx_ref=x&transaction_id=1").status_code == 410
    assert client.post("/api/billing/webhook", json={"data": {"id": 1, "tx_ref": "x"}}).status_code == 410
    assert client.post("/api/billing/palmkash/callback", json={"client_reference": "x", "reference": "y"}).status_code == 410


def test_paid_plan_request_page_only_accepts_pro_or_business(client):
    assert client.get("/subscription/request?plan=pro").status_code == 200
    assert client.get("/subscription/request?plan=business").status_code == 200
    assert client.get("/subscription/request?plan=free").status_code == 302

def test_country_currency_quote_is_converted_and_locked_on_request(client, monkeypatch):
    from backend.services import currency_service

    monkeypatch.setattr(currency_service, "get_countries", lambda: [
        {"code": "RW", "name": "Rwanda", "currency": "RWF"}
    ])
    monkeypatch.setattr(currency_service, "get_usd_rates", lambda: {
        "rates": {"USD": 1.0, "RWF": 1450.0},
        "updated_at": "2026-12-24T12:00:00Z",
        "source": "test-provider",
    })

    quote_response = client.get(
        "/api/billing/quote?plan=pro&country_code=RW&currency_code=RWF"
    )
    assert quote_response.status_code == 200
    quote = quote_response.get_json()["quote"]
    assert quote["base_amount_usd"] == 7.45
    assert quote["currency_code"] == "RWF"
    assert quote["amount"] == 10802.5
    assert quote["local_amount"] == 10802.5
    assert quote["local_exchange_rate"] == 1450.0

    token = _csrf(client)
    registered = client.post(
        "/api/auth/register",
        json={"email": "currency-request@example.com", "password": "correct horse battery"},
        headers={"X-CSRF-Token": token},
    )
    assert registered.status_code == 201
    token = _csrf(client)
    submitted = client.post(
        "/api/billing/requests",
        json={
            "plan_id": "pro",
            "customer_name": "Currency Customer",
            "phone_number": "+250788123456",
            "payment_method": "mtn_momo",
            "country_code": "RW",
            "currency_code": "RWF",
        },
        headers={"X-CSRF-Token": token},
    )
    assert submitted.status_code == 201
    stored = submitted.get_json()["quote"]
    assert stored["amount"] == 10802.5
    from backend.database.auth_service import auth_service
    with auth_service.connection() as db:
        row = db.execute(
            "SELECT country_code,currency_code,base_amount_usd,quoted_amount,local_amount,local_exchange_rate "
            "FROM subscription_requests WHERE user_id=1 ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert row["country_code"] == "RW"
    assert row["currency_code"] == "RWF"
    assert row["base_amount_usd"] == 7.45
    assert row["quoted_amount"] == 10802.5
    assert row["local_amount"] == 10802.5
    assert row["local_exchange_rate"] == 1450.0


def test_currency_quote_rejects_unrelated_payment_currency(client, monkeypatch):
    from backend.services import currency_service

    monkeypatch.setattr(currency_service, "get_countries", lambda: [
        {"code": "RW", "name": "Rwanda", "currency": "RWF"}
    ])
    monkeypatch.setattr(currency_service, "get_usd_rates", lambda: {
        "rates": {"USD": 1.0, "RWF": 1450.0},
        "updated_at": "2026-12-24T12:00:00Z",
        "source": "test-provider",
    })
    response = client.get(
        "/api/billing/quote?plan=pro&country_code=RW&currency_code=KES"
    )
    assert response.status_code == 400



def test_currency_quote_uses_usd_when_local_exchange_rate_is_unavailable(client, monkeypatch):
    from backend.services import currency_service

    monkeypatch.setattr(currency_service, "get_countries", lambda: [
        {"code": "RW", "name": "Rwanda", "currency": "RWF"}
    ])
    monkeypatch.setattr(currency_service, "get_usd_rates", lambda: {
        "rates": {"USD": 1.0},
        "updated_at": None,
        "source": "USD fallback",
    })

    usd_response = client.get(
        "/api/billing/quote?plan=pro&country_code=RW&currency_code=USD"
    )
    assert usd_response.status_code == 200
    quote = usd_response.get_json()["quote"]
    assert quote["amount"] == 7.45
    assert quote["currency_code"] == "USD"
    assert quote["local_quote_available"] is False
    assert quote["local_amount"] is None
    assert quote["local_exchange_rate"] is None

    local_response = client.get(
        "/api/billing/quote?plan=pro&country_code=RW&currency_code=RWF"
    )
    assert local_response.status_code == 400
    assert "select USD instead" in local_response.get_json()["error"]


def test_manual_payment_methods_include_card_and_international(client):
    token = _csrf(client)
    registered = client.post(
        "/api/auth/register",
        json={"email": "methods@example.com", "password": "correct horse battery"},
        headers={"X-CSRF-Token": token},
    )
    assert registered.status_code == 201
    for method in ("card", "international"):
        token = _csrf(client)
        response = client.post(
            "/api/billing/requests",
            json={"plan_id": "pro", "customer_name": "Payment Customer",
                  "phone_number": "+250788123456", "payment_method": method,
                  "country_code": "US", "currency_code": "USD"},
            headers={"X-CSRF-Token": token},
        )
        assert response.status_code == 201
        # The first request remains pending, so cancel it before testing the next method.
        from backend.database.auth_service import auth_service
        with auth_service.connection() as db:
            db.execute("UPDATE subscription_requests SET status='cancelled' WHERE user_id=1 AND status='pending'")


def test_manual_payment_instructions_and_proof_do_not_activate_plan(client, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_OWNER_EMAIL", "owner@example.com")
    token = _csrf(client)
    owner = client.post(
        "/api/auth/register",
        json={"email": "owner@example.com", "password": "correct horse battery"},
        headers={"X-CSRF-Token": token},
    )
    assert owner.status_code == 201
    from backend.database.auth_service import auth_service
    with auth_service.connection() as db:
        db.execute("UPDATE users SET email_verified=1 WHERE id=1")
    token = _csrf(client)
    customer = client.post(
        "/api/auth/register",
        json={"email": "proof-customer@example.com", "password": "correct horse battery"},
        headers={"X-CSRF-Token": token},
    )
    assert customer.status_code == 201
    token = _csrf(client)
    requested = client.post(
        "/api/billing/requests",
        json={"plan_id": "pro", "customer_name": "Proof Customer",
              "phone_number": "+250788123456", "payment_method": "mtn_momo",
              "country_code": "US", "currency_code": "USD"},
        headers={"X-CSRF-Token": token},
    )
    assert requested.status_code == 201
    request_id = requested.get_json()["request_id"]

    # Only the owner can send instructions.
    with client.session_transaction() as sess:
        sess.pop("account_id", None)
        sess.pop("account_email", None)
        sess.pop("session_version", None)
        sess["phishguard_admin_user_id"] = 1
        sess["phishguard_admin_email"] = "owner@example.com"
        sess["phishguard_admin_session_version"] = 0
    instructions = client.post(
        f"/api/admin/management/subscription-requests/{request_id}/instructions",
        json={"instructions": "MTN MoMo number: [owner enters verified number]. Account name: [verified recipient]."},
        headers={"X-CSRF-Token": token},
    )
    assert instructions.status_code == 200
    assert instructions.get_json()["payment_url"] == f"/subscription/request/{request_id}/payment"

    # Switch back to the customer account and confirm the private action link.
    with client.session_transaction() as sess:
        sess.pop("phishguard_admin_user_id", None)
        sess.pop("phishguard_admin_email", None)
        sess.pop("phishguard_admin_session_version", None)
        sess["account_id"] = 2
        sess["account_email"] = "proof-customer@example.com"
        sess["session_version"] = 0
    notification_data = client.get("/api/account/notifications").get_json()
    payment_notice = next(item for item in notification_data["notifications"]
                          if item["title"] == "Payment instructions are ready")
    assert payment_notice["action_url"] == f"/subscription/request/{request_id}/payment"
    assert client.get(payment_notice["action_url"]).status_code == 200

    token = _csrf(client)
    proof = client.post(
        f"/api/billing/requests/{request_id}/proof",
        json={"payment_reference": "MTN-TXN-908172", "payment_note": "Transfer sent from my registered number."},
        headers={"X-CSRF-Token": token},
    )
    assert proof.status_code == 200
    assert client.get("/api/billing/me").get_json()["plan"]["plan_id"] == "free"

    from backend.database.auth_service import auth_service
    with auth_service.connection() as db:
        row = db.execute(
            "SELECT payment_proof_reference,payment_proof_note,proof_submitted_at FROM subscription_requests WHERE id=?",
            (request_id,),
        ).fetchone()
        inbox = db.execute(
            "SELECT event_type FROM admin_inbox_notifications WHERE event_type='payment_proof_submitted' AND user_id=2"
        ).fetchone()
    assert row["payment_proof_reference"] == "MTN-TXN-908172"
    assert row["payment_proof_note"] == "Transfer sent from my registered number."
    assert row["proof_submitted_at"]
    assert inbox["event_type"] == "payment_proof_submitted"


def test_payment_proof_cannot_be_submitted_before_instructions_or_for_another_user(client):
    token = _csrf(client)
    registered = client.post(
        "/api/auth/register",
        json={"email": "proof-owner@example.com", "password": "correct horse battery"},
        headers={"X-CSRF-Token": token},
    )
    assert registered.status_code == 201
    token = _csrf(client)
    requested = client.post(
        "/api/billing/requests",
        json={"plan_id": "business", "customer_name": "Proof Owner",
              "phone_number": "+250788123456", "payment_method": "bank_transfer",
              "country_code": "US", "currency_code": "USD"},
        headers={"X-CSRF-Token": token},
    )
    assert requested.status_code == 201
    request_id = requested.get_json()["request_id"]
    token = _csrf(client)
    response = client.post(
        f"/api/billing/requests/{request_id}/proof",
        json={"payment_reference": "BANK-REF-123"},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 409
    assert client.get(f"/subscription/request/{request_id}/payment").status_code == 200
    assert client.get(f"/subscription/request/{request_id + 1}/payment").status_code == 404
