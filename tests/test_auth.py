"""Tests for ApiRift operator authentication, models, CSRF, and route protection."""

import re

import pytest

import app as app_module
import config
from core.db import db
from core.models import Endpoint, Finding, Scan, User


def _extract_csrf_token(html: bytes) -> str:
    """Extract the hidden CSRF token value from rendered HTML."""
    match = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None, "Expected csrf_token hidden field in response HTML"
    return match.group(1).decode("utf-8")


@pytest.fixture()
def flask_app(tmp_path):
    """Create an isolated Flask app backed by a temporary SQLite database."""
    db_file = tmp_path / "test_apirift.db"
    test_app = app_module.create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret-key-not-for-production-use-0123456789abcdef",
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}",
            "WTF_CSRF_ENABLED": True,
        }
    )
    yield test_app
    with test_app.app_context():
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(flask_app):
    """Return a Flask test client."""
    return flask_app.test_client()


def test_user_password_hashing_and_helpers(flask_app):
    with flask_app.app_context():
        user = User(
            username="alice_sec",
            full_name="Alice Rivera",
            email="alice@example.com",
        )
        user.set_password("Sup3rS3cure!Pass")
        db.session.add(user)
        db.session.commit()

        assert user.password_hash != "Sup3rS3cure!Pass"
        assert user.check_password("Sup3rS3cure!Pass") is True
        assert user.check_password("wrong-passphrase") is False
        assert user.display_name == "Alice Rivera"
        assert user.initials == "AR"

        scan = Scan(
            user_id=user.id,
            target_name="VAmPI Lab",
            target_url="http://127.0.0.1:5001",
            scan_type="bola",
            status="completed",
            progress_pct=100,
        )
        db.session.add(scan)
        db.session.flush()

        endpoint = Endpoint(
            scan_id=scan.id,
            method="GET",
            path="/users/v1/{username}",
            full_url="http://127.0.0.1:5001/users/v1/user1",
            has_object_id=True,
        )
        db.session.add(endpoint)
        db.session.flush()

        finding = Finding(
            scan_id=scan.id,
            endpoint_id=endpoint.id,
            vuln_type="BOLA",
            severity="CRITICAL",
            confidence="Confirmed",
            title="Unauthorized profile access",
            user_a_status=200,
            user_b_status=200,
        )
        db.session.add(finding)
        db.session.commit()

        assert user.scans.count() == 1
        assert scan.endpoints.count() == 1
        assert scan.findings.count() == 1


def test_secret_key_resolution_rejects_placeholder_in_production(monkeypatch, tmp_path):
    monkeypatch.setenv("APIRIFT_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", "change-me")
    monkeypatch.delenv("APIRIFT_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError):
        config.resolve_secret_key(str(tmp_path))

    monkeypatch.setenv("APIRIFT_ENV", "development")
    monkeypatch.delenv("SECRET_KEY", raising=False)
    dev_secret = config.resolve_secret_key(str(tmp_path))
    assert len(dev_secret) >= 32
    assert dev_secret != "change-me"
    assert config.resolve_secret_key(str(tmp_path)) == dev_secret


@pytest.mark.parametrize(
    "protected_path",
    [
        "/",
        "/targets",
        "/discovery",
        "/history",
        "/auth",
        "/scan/bola",
        "/fuzzer",
        "/findings",
        "/reports",
        "/scans",
        "/settings",
    ],
)
def test_protected_routes_require_login(client, protected_path):
    resp = client.get(protected_path, follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_unauthorized_json_returns_401(client):
    resp = client.get("/", headers={"Accept": "application/json"})
    assert resp.status_code == 401
    assert resp.get_json()["error"] == "Authentication required."


def test_first_run_login_page_defaults_to_create_then_signin(client, flask_app):
    resp = client.get("/login")
    assert resp.status_code == 200
    assert b'data-initial-view="create"' in resp.data

    with flask_app.app_context():
        u = User(username="op1", full_name="Operator One", email="op1@example.com")
        u.set_password("StrongPass!1234")
        db.session.add(u)
        db.session.commit()

    resp_after = client.get("/login")
    assert resp_after.status_code == 200
    assert b'data-initial-view="signin"' in resp_after.data


def test_signup_validation_and_success_flow(client, flask_app):
    page = client.get("/signup")
    assert page.status_code == 200
    csrf_token = _extract_csrf_token(page.data)

    # Weak passphrase and invalid email should fail with 400 and not create a user
    bad_resp = client.post(
        "/signup",
        data={
            "csrf_token": csrf_token,
            "full_name": "A",
            "email": "not-an-email",
            "password": "short",
            "confirm_password": "mismatch",
        },
    )
    assert bad_resp.status_code == 400
    assert b"Full name must be between 2 and 120 characters." in bad_resp.data
    assert b"Enter a valid email address" in bad_resp.data
    assert b"Passphrase must be at least 12 characters." in bad_resp.data
    assert b"Passphrases do not match." in bad_resp.data

    # Missing complexity (12+ chars but no uppercase/digit/symbol)
    weak_resp = client.post(
        "/signup",
        data={
            "csrf_token": csrf_token,
            "full_name": "Alice Operator",
            "email": "alice@example.com",
            "password": "alllowercasepassphrase",
            "confirm_password": "alllowercasepassphrase",
        },
    )
    assert weak_resp.status_code == 400
    assert b"uppercase letter" in weak_resp.data

    # Valid signup succeeds, logs in, and redirects to dashboard
    ok_resp = client.post(
        "/signup",
        data={
            "csrf_token": csrf_token,
            "full_name": "Alice Operator",
            "email": "Alice@Example.com",
            "password": "Valid!Passphrase99",
            "confirm_password": "Valid!Passphrase99",
        },
        follow_redirects=False,
    )
    assert ok_resp.status_code == 302
    assert ok_resp.headers["Location"].endswith("/")

    dash = client.get("/")
    assert dash.status_code == 200
    assert b'data-authenticated="true"' in dash.data
    assert b"Alice Operator" in dash.data
    assert b"alice@example.com" in dash.data
    assert b">AO<" in dash.data

    # Duplicate email fails cleanly after signing out
    dash_csrf = _extract_csrf_token(dash.data)
    logout_resp = client.post("/logout", data={"csrf_token": dash_csrf}, follow_redirects=False)
    assert logout_resp.status_code == 302

    signup_page = client.get("/signup")
    dup_csrf = _extract_csrf_token(signup_page.data)
    dup_resp = client.post(
        "/signup",
        data={
            "csrf_token": dup_csrf,
            "full_name": "Another Alice",
            "email": "alice@example.com",
            "password": "Valid!Passphrase99",
            "confirm_password": "Valid!Passphrase99",
        },
    )
    assert dup_resp.status_code == 400
    assert b"An account with this email already exists." in dup_resp.data


def test_login_open_redirect_protection_and_invalid_credentials(client, flask_app):
    with flask_app.app_context():
        user = User(username="bob_sec", full_name="Bob Sec", email="bob@example.com")
        user.set_password("BobStrong!Pass12")
        db.session.add(user)
        db.session.commit()

    page = client.get("/login?view=signin")
    csrf_token = _extract_csrf_token(page.data)

    # Wrong password returns 401 with generic error
    bad_login = client.post(
        "/login",
        data={
            "csrf_token": csrf_token,
            "email": "bob@example.com",
            "password": "WrongPassword!123",
        },
    )
    assert bad_login.status_code == 401
    assert b"Invalid email or passphrase." in bad_login.data

    # External next URL must be ignored
    evil_next = client.post(
        "/login",
        data={
            "csrf_token": csrf_token,
            "email": "bob@example.com",
            "password": "BobStrong!Pass12",
            "next": "https://evil.example/steal",
        },
        follow_redirects=False,
    )
    assert evil_next.status_code == 302
    assert evil_next.headers["Location"].endswith("/")

    # Logout and test valid local next redirect
    dash = client.get("/")
    dash_csrf = _extract_csrf_token(dash.data)
    client.post("/logout", data={"csrf_token": dash_csrf})

    page2 = client.get("/login?view=signin&next=/findings")
    csrf2 = _extract_csrf_token(page2.data)
    safe_next = client.post(
        "/login",
        data={
            "csrf_token": csrf2,
            "email": "bob@example.com",
            "password": "BobStrong!Pass12",
            "next": "/findings",
        },
        follow_redirects=False,
    )
    assert safe_next.status_code == 302
    assert safe_next.headers["Location"].endswith("/findings")


def test_csrf_and_post_only_logout_enforced(client, flask_app):
    with flask_app.app_context():
        user = User(username="carol", full_name="Carol Ops", email="carol@example.com")
        user.set_password("CarolPass!12345")
        db.session.add(user)
        db.session.commit()

    # Missing CSRF on signup/login is rejected with 400
    assert client.post("/signup", data={"full_name": "X", "email": "x@example.com"}).status_code == 400
    assert client.post("/login", data={"email": "carol@example.com", "password": "CarolPass!12345"}).status_code == 400

    # Sign in properly
    page = client.get("/login?view=signin")
    csrf_token = _extract_csrf_token(page.data)
    client.post(
        "/login",
        data={"csrf_token": csrf_token, "email": "carol@example.com", "password": "CarolPass!12345"},
    )

    # GET /logout is not allowed
    assert client.get("/logout").status_code == 405

    # POST /logout without CSRF fails with 400 and session remains active
    assert client.post("/logout", data={}).status_code == 400
    assert client.get("/").status_code == 200

    # POST /logout with CSRF succeeds
    dash = client.get("/")
    dash_csrf = _extract_csrf_token(dash.data)
    out = client.post("/logout", data={"csrf_token": dash_csrf}, follow_redirects=False)
    assert out.status_code == 302
    assert client.get("/", follow_redirects=False).status_code == 302


def test_frontend_preview_imports_cleanly():
    import frontend.preview as preview

    assert hasattr(preview.app, "login_manager")
