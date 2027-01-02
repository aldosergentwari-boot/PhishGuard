import io

import pytest

from backend.app import create_app


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr("backend.routes.advanced_security._scan_rate_limit_exceeded", lambda *args: False)
    app = create_app()
    app.config.update(TESTING=True, SECRET_KEY="advanced-security-test")
    return app.test_client()


def test_email_analysis_api_returns_explainable_signals(client):
    response = client.post(
        "/api/security/email/analyze",
        json={"message": (
            "From: Security <alerts@trusted.example>\n"
            "Reply-To: attacker@other.example\n"
            "Subject: Verify your account immediately\n\n"
            "Please verify your account."
        )},
    )
    assert response.status_code == 200
    data = response.get_json()["data"]
    assert data["analysis_type"] == "email_phishing_triage"
    assert data["verdict"] == "SUSPICIOUS"
    assert any(item["code"] == "SENDER_REPLY_TO_MISMATCH" for item in data["signals"])


def test_email_analysis_api_rejects_non_json_and_missing_message(client):
    assert client.post("/api/security/email/analyze", data="no").status_code == 400
    assert client.post("/api/security/email/analyze", json={}).status_code == 400


def test_qr_analysis_api_requires_image(client):
    response = client.post("/api/security/qr/analyze", data={})
    assert response.status_code == 400


def test_qr_analysis_rejects_invalid_image(client):
    response = client.post(
        "/api/security/qr/analyze",
        data={"image": (io.BytesIO(b"not an image"), "sample.png")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 400


def test_qr_analysis_does_not_open_decoded_destination(client, monkeypatch):
    import backend.routes.advanced_security as route

    class FakeDetector:
        def detectAndDecode(self, image):
            return "https://example.com/login", None, None

    monkeypatch.setattr(route.cv2, "QRCodeDetector", FakeDetector)
    monkeypatch.setattr(route.cv2, "imdecode", lambda *args: __import__("numpy").zeros((20, 20, 3), dtype="uint8"))

    class FakeHybrid:
        def analyze(self, url, online=True):
            assert url == "https://example.com/login"
            return {"final_prediction": "SUSPICIOUS", "final_risk_score": 45}

    monkeypatch.setattr(route, "get_hybrid_service", lambda: FakeHybrid())
    response = client.post(
        "/api/security/qr/analyze",
        data={"image": (io.BytesIO(b"fake encoded bytes"), "qr.png")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    data = response.get_json()["data"]
    assert data["destination_opened"] is False
    assert data["verdict"] == "SUSPICIOUS"


def test_qr_analysis_rejects_oversized_image(client):
    response = client.post(
        "/api/security/qr/analyze",
        data={"image": (io.BytesIO(b"x" * (2 * 1024 * 1024 + 1)), "large.png")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 413
