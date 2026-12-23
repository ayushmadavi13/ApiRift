"""Main Flask application factory and entrypoint for ApiRift."""

import os
from pathlib import Path
from typing import Any, Optional

from flask import Flask, flash, jsonify, redirect, render_template, request, url_for
from flask_login import LoginManager
from flask_wtf.csrf import CSRFError, CSRFProtect

import config
from core.db import db, init_db
from core.models import User
from frontend.routes import register_blueprints

BASE_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = BASE_DIR / "frontend"

csrf = CSRFProtect()
login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.login_message = "Please sign in to access the ApiRift console."
login_manager.login_message_category = "warning"
login_manager.session_protection = "strong"


@login_manager.user_loader
def load_user(user_id: str) -> Optional[User]:
    """Reload the active operator User from the database session."""
    try:
        parsed_id = int(user_id)
    except (TypeError, ValueError):
        return None
    return db.session.get(User, parsed_id)


@login_manager.unauthorized_handler
def handle_unauthorized():
    """Return 401 JSON for API clients or redirect browser requests to login."""
    wants_json = (
        request.is_json
        or request.accept_mimetypes.best_match(["application/json", "text/html"])
        == "application/json"
    )
    if wants_json:
        return jsonify({"error": "Authentication required."}), 401

    flash(login_manager.login_message, login_manager.login_message_category)
    next_target = request.full_path.rstrip("?") if request.query_string else request.path
    return redirect(url_for("auth.login", view="signin", next=next_target))


def create_app(test_config: Optional[dict[str, Any]] = None) -> Flask:
    """Create and configure the ApiRift Flask application."""
    app = Flask(
        __name__,
        template_folder=str(FRONTEND_DIR / "templates"),
        static_folder=str(FRONTEND_DIR / "static"),
        instance_path=config.INSTANCE_DIR,
    )

    secret_key = (
        test_config.get("SECRET_KEY")
        if test_config and "SECRET_KEY" in test_config
        else config.resolve_secret_key(app.instance_path)
    )

    app.config.from_mapping(
        SECRET_KEY=secret_key,
        SQLALCHEMY_DATABASE_URI=config.SQLALCHEMY_DATABASE_URI,
        SQLALCHEMY_TRACK_MODIFICATIONS=config.SQLALCHEMY_TRACK_MODIFICATIONS,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=config.SESSION_COOKIE_SECURE,
        REMEMBER_COOKIE_HTTPONLY=True,
        REMEMBER_COOKIE_SAMESITE="Lax",
        REMEMBER_COOKIE_SECURE=config.SESSION_COOKIE_SECURE,
        WTF_CSRF_ENABLED=True,
        WTF_CSRF_TIME_LIMIT=3600,
    )

    if test_config:
        app.config.update(test_config)

    init_db(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    register_blueprints(app)

    @app.errorhandler(CSRFError)
    def handle_csrf_error(exc: CSRFError):
        wants_json = (
            request.is_json
            or request.accept_mimetypes.best_match(["application/json", "text/html"])
            == "application/json"
        )
        if wants_json:
            return jsonify({"error": f"CSRF validation failed: {exc.description}"}), 400
        initial_view = "create" if request.path.startswith("/signup") else "signin"
        has_users = db.session.query(User.id).first() is not None
        return (
            render_template(
                "login.html",
                initial_view=initial_view,
                has_users=has_users,
                next_url="",
                form_values={},
                field_errors={},
                form_error="Your form session expired or was invalid. Please try again.",
            ),
            400,
        )

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        return response

    return app


app = create_app()


if __name__ == "__main__":
    host = os.environ.get("APIRIFT_HOST", "127.0.0.1")
    port = int(os.environ.get("APIRIFT_PORT", "5000"))
    debug = os.environ.get("APIRIFT_DEBUG", "0") == "1"
    app.run(host=host, port=port, debug=debug)
