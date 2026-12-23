"""Page routes for Overview, Targets, Discovery, History, Reports, Scans, and Settings."""

from flask import Blueprint, render_template

from frontend.routes import load_mock_data

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/")
def overview():
    data = load_mock_data("overview.json")
    return render_template("dashboard.html", data=data)


@dashboard_bp.route("/targets")
def targets():
    data = load_mock_data("targets.json")
    return render_template("targets.html", data=data)


@dashboard_bp.route("/discovery")
def discovery():
    data = load_mock_data("discovery.json")
    return render_template("discovery.html", data=data)


@dashboard_bp.route("/history")
def history():
    data = load_mock_data("history.json")
    return render_template("history.html", data=data)


@dashboard_bp.route("/reports")
def reports():
    data = load_mock_data("reports.json")
    return render_template("reports.html", data=data)


@dashboard_bp.route("/scans")
def scan_history():
    data = load_mock_data("scans.json")
    return render_template("scans.html", data=data)


@dashboard_bp.route("/settings")
def settings():
    data = load_mock_data("settings.json")
    return render_template("settings.html", data=data)
