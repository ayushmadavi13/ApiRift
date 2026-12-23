"""Page routes for Target Authentication Manager and Operator Login/Signup."""

import re
from typing import Optional, Tuple
from urllib.parse import urlparse

from email_validator import EmailNotValidError, validate_email
from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy.exc import IntegrityError

from core.db import db
from core.models import User
from frontend.routes import load_mock_data

auth_bp = Blueprint("auth", __name__)

_USERNAME_SAFE_RE = re.compile(r"[^a-z0-9_.-]+")
_PASSPHRASE_COMPLEXITY_RE = re.compile(r"^(?=.*\d)(?=.*[a-z])(?=.*[A-Z])(?=.*[^A-Za-z0-9\s]).{12,128}$")


def is_safe_next_url(target: str) -> bool:
    """Return True only if target is a relative local path (prevents open redirects)."""
    if not target or "\\" in target:
        return False
    parsed = urlparse(target)
    return parsed.scheme == "" and parsed.netloc == "" and target.startswith("/") and not target.startswith("//")


def validate_email_address(raw_email: str) -> Tuple[Optional[str], Optional[str]]:
    """Validate and normalize an email address; return (normalized_email, error_message)."""
    cleaned = (raw_email or "").strip()
    if not cleaned:
        return None, "Email is required."
    try:
        info = validate_email(cleaned, check_deliverability=False)
    except EmailNotValidError:
        return None, "Enter a valid email address (for example, you@example.com)."
    return info.normalized.lower(), None


def validate_passphrase(password: str) -> Optional[str]:
    """Validate operator passphrase length and complexity; return error message or None."""
    if not password:
        return "Passphrase is required."
    if len(password) < 12:
        return "Passphrase must be at least 12 characters."
    if len(password) > 128:
        return "Passphrase must be 128 characters or fewer."
    if not _PASSPHRASE_COMPLEXITY_RE.match(password):
        return (
            "Passphrase must include an uppercase letter, lowercase letter, number, "
            "and special character."
        )
    return None


def _generate_unique_username(full_name: str, email: str) -> str:
    """Derive a unique username handle from email local-part or full name."""
    seed = (email.split("@", 1)[0] if "@" in email else "") or full_name
    base = _USERNAME_SAFE_RE.sub("", seed.lower())[:40] or "operator"
    candidate = base
    suffix = 1
    while db.session.query(User.id).filter_by(username=candidate).first() is not None:
        candidate = f"{base[:34]}_{suffix}"
        suffix += 1
    return candidate


def _has_any_users() -> bool:
    """Return True if at least one operator account exists in SQLite."""
    return db.session.query(User.id).first() is not None


def _render_auth_page(
    initial_view: str,
    next_url: str = "",
    form_values: Optional[dict] = None,
    field_errors: Optional[dict] = None,
    form_error: str = "",
):
    return render_template(
        "login.html",
        initial_view=initial_view,
        has_users=_has_any_users(),
        next_url=next_url if is_safe_next_url(next_url) else "",
        form_values=form_values or {},
        field_errors=field_errors or {},
        form_error=form_error,
    )


@auth_bp.route("/auth")
@login_required
def auth_manager():
    data = load_mock_data("auth.json")
    return render_template("auth.html", data=data)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.overview"))

    next_url = request.args.get("next") or request.form.get("next") or ""

    if request.method == "GET":
        requested_view = request.args.get("view", "").strip().lower()
        if requested_view in ("signin", "create"):
            initial_view = requested_view
        else:
            initial_view = "signin" if _has_any_users() else "create"
        return _render_auth_page(initial_view=initial_view, next_url=next_url)

    identifier = (request.form.get("email") or request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    remember = request.form.get("remember") in ("1", "true", "on", "yes")

    field_errors = {}
    if not identifier:
        field_errors["login_email"] = "Email or username is required."
    if not password:
        field_errors["login_password"] = "Passphrase is required."

    if field_errors:
        return (
            _render_auth_page(
                initial_view="signin",
                next_url=next_url,
                form_values={"login_email": identifier},
                field_errors=field_errors,
            ),
            400,
        )

    normalized = identifier.lower()
    user = User.query.filter(
        (User.email == normalized) | (User.username == identifier)
    ).first()

    if user is None or not user.check_password(password):
        return (
            _render_auth_page(
                initial_view="signin",
                next_url=next_url,
                form_values={"login_email": identifier},
                form_error="Invalid email or passphrase.",
            ),
            401,
        )

    login_user(user, remember=remember)
    flash(f"Signed in as {user.display_name}.", "success")
    target = next_url if is_safe_next_url(next_url) else url_for("dashboard.overview")
    return redirect(target)


@auth_bp.route("/signup", methods=["GET", "POST"])
def signup():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.overview"))

    next_url = request.args.get("next") or request.form.get("next") or ""

    if request.method == "GET":
        return _render_auth_page(initial_view="create", next_url=next_url)

    full_name = (request.form.get("full_name") or request.form.get("name") or "").strip()
    raw_username = (request.form.get("username") or "").strip()
    raw_email = request.form.get("email") or ""
    password = request.form.get("password") or ""
    confirm_password = request.form.get("confirm_password") or ""

    field_errors = {}
    if not full_name and not raw_username:
        field_errors["full_name"] = "Full name is required."
    elif full_name and (len(full_name) < 2 or len(full_name) > 120):
        field_errors["full_name"] = "Full name must be between 2 and 120 characters."

    normalized_email, email_err = validate_email_address(raw_email)
    if email_err:
        field_errors["create_email"] = email_err

    pass_err = validate_passphrase(password)
    if pass_err:
        field_errors["create_password"] = pass_err

    if not confirm_password:
        field_errors["confirm_password"] = "Please confirm your passphrase."
    elif password and confirm_password != password:
        field_errors["confirm_password"] = "Passphrases do not match."

    if normalized_email and db.session.query(User.id).filter_by(email=normalized_email).first() is not None:
        field_errors["create_email"] = "An account with this email already exists."

    if raw_username:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,80}", raw_username):
            field_errors["username"] = "Username must be 3-80 characters (letters, numbers, _, ., -)."
        elif db.session.query(User.id).filter_by(username=raw_username).first() is not None:
            field_errors["username"] = "That username is already taken."

    if field_errors:
        return (
            _render_auth_page(
                initial_view="create",
                next_url=next_url,
                form_values={"full_name": full_name, "email": raw_email.strip()},
                field_errors=field_errors,
            ),
            400,
        )

    username = raw_username or _generate_unique_username(full_name, normalized_email)
    user = User(
        username=username,
        full_name=full_name or username,
        email=normalized_email,
    )
    user.set_password(password)

    try:
        db.session.add(user)
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return (
            _render_auth_page(
                initial_view="create",
                next_url=next_url,
                form_values={"full_name": full_name, "email": raw_email.strip()},
                form_error="An account with these details already exists.",
            ),
            409,
        )

    login_user(user)
    flash("Operator account created. Welcome to ApiRift.", "success")
    target = next_url if is_safe_next_url(next_url) else url_for("dashboard.overview")
    return redirect(target)


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login", view="signin"))
