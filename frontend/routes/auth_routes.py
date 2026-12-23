"""Page routes for Authentication Manager and Operator Login."""

from flask import Blueprint, render_template

from frontend.routes import load_mock_data

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/auth")
def auth_manager():
    data = load_mock_data("auth.json")
    return render_template("auth.html", data=data)


@auth_bp.route("/login")
def login():
    return render_template("login.html")
