"""Page routes for BOLA / IDOR Scanner and API Fuzzer."""

from flask import Blueprint, render_template
from flask_login import login_required

from frontend.routes import load_mock_data

scan_bp = Blueprint("scan", __name__)


@scan_bp.route("/scan/bola")
@login_required
def bola_scanner():
    data = load_mock_data("bola_scan.json")
    return render_template("scan.html", data=data)


@scan_bp.route("/fuzzer")
@login_required
def api_fuzzer():
    data = load_mock_data("fuzzer.json")
    return render_template("fuzzer.html", data=data)
