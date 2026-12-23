"""Page routes for Overview, Targets, Discovery, History, Reports, Scans, and Settings."""

from flask import Blueprint, render_template
from flask_login import login_required

from frontend.routes import load_mock_data

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/")
@login_required
def overview():
    data = load_mock_data("overview.json")
    return render_template("dashboard.html", data=data)


@dashboard_bp.route("/targets")
@login_required
def targets():
    data = load_mock_data("targets.json")
    return render_template("targets.html", data=data)


@dashboard_bp.route("/discovery")
@login_required
def discovery():
    data = load_mock_data("discovery.json")
    return render_template("discovery.html", data=data)


@dashboard_bp.route("/history")
@login_required
def history():
    data = load_mock_data("history.json")
    return render_template("history.html", data=data)


@dashboard_bp.route("/reports")
@login_required
def reports():
    data = load_mock_data("reports.json")
    return render_template("reports.html", data=data)


@dashboard_bp.route("/scans")
@login_required
def scan_history():
    data = load_mock_data("scans.json")
    return render_template("scans.html", data=data)


@dashboard_bp.route("/settings")
@login_required
def settings():
    data = load_mock_data("settings.json")
    return render_template("settings.html", data=data)
