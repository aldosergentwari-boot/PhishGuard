from backend.app import app


def test_public_legal_pages_are_available():
    client = app.test_client()

    expected = {
        "/advertising-preferences": ("Advertising Preferences", "Guest and Free accounts", "Advertising availability"),
        "/privacy": ("Privacy Policy", "account-verification", "Brevo"),
        "/terms": ("Terms of Service", "manual request workflow", "acceptable use"),
        "/security-disclaimer": ("Security Disclaimer", "not a guarantee", "low risk score"),
    }

    for path, phrases in expected.items():
        response = client.get(path)
        assert response.status_code == 200
        page = response.get_data(as_text=True).lower()
        for phrase in phrases:
            assert phrase.lower() in page

    privacy_page = client.get("/privacy").get_data(as_text=True).lower()
    assert "offline mode" not in privacy_page


def test_legal_pages_do_not_publish_a_personal_email_when_support_is_unset(monkeypatch):
    monkeypatch.delenv("PUBLIC_SUPPORT_EMAIL", raising=False)
    client = app.test_client()

    response = client.get("/privacy")
    page = response.get_data(as_text=True)

    assert response.status_code == 200
    assert "Official support email not configured yet." in page
    assert "aldosergentwari@gmail.com" not in page
    assert "mailto:" not in page


def test_legal_pages_reject_an_invalid_configured_support_email(monkeypatch):
    monkeypatch.setenv("PUBLIC_SUPPORT_EMAIL", "not-an-email")
    client = app.test_client()

    response = client.get("/privacy")
    page = response.get_data(as_text=True)

    assert response.status_code == 200
    assert "Official support email not configured yet." in page
    assert "mailto:not-an-email" not in page


def test_legal_pages_display_configured_support_email(monkeypatch):
    monkeypatch.setenv("PUBLIC_SUPPORT_EMAIL", "help@phishguard.example")
    client = app.test_client()

    response = client.get("/terms")
    page = response.get_data(as_text=True)

    assert response.status_code == 200
    assert "help@phishguard.example" in page
    assert "Official support email not configured yet." not in page



def test_ads_txt_is_generated_from_the_configured_publisher_id(monkeypatch):
    from backend.app import app

    monkeypatch.setenv("ADSENSE_CLIENT_ID", "ca-pub-1234567890123456")
    response = app.test_client().get("/ads.txt")

    assert response.status_code == 200
    assert response.mimetype == "text/plain"
    assert response.get_data(as_text=True) == (
        "google.com, pub-1234567890123456, DIRECT, f08c47fec0942fa0\n"
    )


def test_ads_txt_is_not_published_without_a_valid_publisher_id(monkeypatch):
    from backend.app import app

    monkeypatch.delenv("ADSENSE_CLIENT_ID", raising=False)
    response = app.test_client().get("/ads.txt")

    assert response.status_code == 404
