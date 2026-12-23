"""Page routes for Vulnerability Findings."""

from flask import Blueprint, render_template
from flask_login import login_required

from frontend.routes import load_mock_data

findings_bp = Blueprint("findings", __name__)


@findings_bp.route("/findings")
@login_required
def vulnerability_findings():
    data = load_mock_data("findings.json")
    return render_template("findings.html", data=data)
