import pytest

from backend.app import create_app


@pytest.fixture
def client(monkeypatch):
    app = create_app()
    app.config.update(TESTING=True, SECRET_KEY="developer-api-test")
    return app.test_client()


def test_developer_key_management_requires_verified_account(client, monkeypatch):
    import backend.routes.developer_api as route
    monkeypatch.setattr(route, "_account_id", lambda: None)
    assert client.get("/api/developer/keys").status_code == 401


def test_create_key_requires_csrf(client, monkeypatch):
    import backend.routes.developer_api as route
    monkeypatch.setattr(route, "_account_id", lambda: 42)
    response = client.post("/api/developer/keys", json={"name": "CI integration"})
    assert response.status_code == 403


def test_create_key_returns_secret_once_and_list_hides_it(client, monkeypatch):
    import backend.routes.developer_api as route
    monkeypatch.setattr(route, "_account_id", lambda: 42)
    monkeypatch.setattr(route, "create_api_key", lambda *args: {
        "id": 7, "name": "CI integration", "key_prefix": "pg_live_12345678",
        "scopes": ["scan:create"], "expires_at": "2030-01-01T00:00:00+00:00",
        "api_key": "pg_live_secret-once"
    })
    monkeypatch.setattr(route, "list_api_keys", lambda user_id: [{
        "id": 7, "name": "CI integration", "key_prefix": "pg_live_12345678",
        "scopes": ["scan:create"]
    }])
    with client.session_transaction() as state:
        state["csrf_token"] = "csrf-test"
    response = client.post("/api/developer/keys", json={"name": "CI integration"},
                           headers={"X-CSRF-Token": "csrf-test"})
    assert response.status_code == 201
    assert response.get_json()["data"]["api_key"] == "pg_live_secret-once"
    listed = client.get("/api/developer/keys")
    assert listed.status_code == 200
    assert "api_key" not in listed.get_json()["data"][0]


def test_revoke_key_requires_csrf(client, monkeypatch):
    import backend.routes.developer_api as route
    monkeypatch.setattr(route, "_account_id", lambda: 42)
    response = client.delete("/api/developer/keys/7")
    assert response.status_code == 403


def test_versioned_scan_rejects_missing_or_invalid_api_key(client, monkeypatch):
    import backend.routes.developer_api as route
    monkeypatch.setattr(route, "authenticate_api_key", lambda token: None)
    response = client.post("/api/v1/scan", json={"url": "https://example.com"},
                           headers={"Authorization": "Bearer pg_live_invalid"})
    assert response.status_code == 401
    assert response.get_json()["code"] == "INVALID_API_KEY"


def test_versioned_scan_rejects_key_without_scan_scope(client, monkeypatch):
    import backend.routes.developer_api as route
    monkeypatch.setattr(route, "authenticate_api_key", lambda token: {
        "id": 1, "user_id": 42, "scopes": ["reports:read"]
    })
    monkeypatch.setattr(route, "record_api_event", lambda *args: None)
    response = client.post("/api/v1/scan", json={"url": "https://example.com"},
                           headers={"Authorization": "Bearer pg_live_valid"})
    assert response.status_code == 403
    assert response.get_json()["code"] == "INSUFFICIENT_SCOPE"


def test_versioned_scan_uses_account_scope_and_existing_detection_pipeline(client, monkeypatch):
    import backend.routes.developer_api as route
    monkeypatch.setattr(route, "authenticate_api_key", lambda token: {
        "id": 1, "user_id": 42, "scopes": ["scan:create"]
    })
    monkeypatch.setattr(route, "_scan_rate_limit_exceeded", lambda *args: False)
    monkeypatch.setattr(route, "get_account_plan", lambda user_id: {"plan_id": "free"})
    monkeypatch.setattr(route, "can_scan", lambda owner_id, plan_id: (True, {"scans_used": 0}))
    saved = {}
    class FakeHybrid:
        def analyze(self, url, online=False):
            assert url == "https://example.com"
            return {"final_prediction": "SUSPICIOUS", "final_risk_score": 35,
                    "decision_sources": ["test"], "indicators": ["test"],
                    "url": url}
    class FakeHistory:
        def save_scan(self, analysis, owner_id):
            saved["owner_id"] = owner_id
            return 91
    monkeypatch.setattr(route, "get_hybrid_service", lambda: FakeHybrid())
    monkeypatch.setattr(route, "get_history_service", lambda: FakeHistory())
    monkeypatch.setattr(route, "record_api_event", lambda *args: None)
    response = client.post("/api/v1/scan", json={"url": "https://example.com"},
                           headers={"Authorization": "Bearer pg_live_valid"})
    assert response.status_code == 200
    assert response.get_json()["data"]["scan_id"] == 91
    assert saved["owner_id"] == "account:42"


def test_account_key_management_requires_email_verification(client, monkeypatch):
    import backend.routes.developer_api as route
    with client.session_transaction() as state:
        state["account_id"] = 42
    monkeypatch.setattr(route.auth_service, "get_user", lambda user_id: {
        "id": user_id, "email_verified": False
    })
    assert route._account_id() is None
    monkeypatch.setattr(route.auth_service, "get_user", lambda user_id: {
        "id": user_id, "email_verified": True
    })
    assert route._account_id() == 42


def test_key_revocation_is_scoped_to_the_signed_in_account(client, monkeypatch):
    import backend.routes.developer_api as route
    monkeypatch.setattr(route, "_account_id", lambda: 42)
    monkeypatch.setattr(route, "revoke_api_key", lambda user_id, key_id: user_id == 42 and key_id == 7)
    with client.session_transaction() as state:
        state["csrf_token"] = "csrf-test"
    response = client.delete("/api/developer/keys/7", headers={"X-CSRF-Token": "csrf-test"})
    assert response.status_code == 200
