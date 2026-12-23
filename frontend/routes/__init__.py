"""Blueprint registration and mock telemetry loader for the ApiRift frontend."""

import json
from pathlib import Path
from typing import Any

DATA_DIR = Path(__file__).resolve().parent.parent / "static" / "data"


def load_mock_data(filename: str) -> dict[str, Any]:
    """Load a static mock JSON dataset from frontend/static/data/."""
    path = DATA_DIR / filename
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def get_findings_count() -> int:
    """Return total confirmed findings count for sidebar badge."""
    try:
        data = load_mock_data("findings.json")
        return int(data.get("summary", {}).get("total", len(data.get("findings", []))))
    except (OSError, ValueError, TypeError):
        return 15


def register_blueprints(app) -> None:
    """Register all frontend page blueprints on a Flask application."""
    from frontend.routes.auth_routes import auth_bp
    from frontend.routes.dashboard_routes import dashboard_bp
    from frontend.routes.findings_routes import findings_bp
    from frontend.routes.scan_routes import scan_bp

    app.register_blueprint(dashboard_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(scan_bp)
    app.register_blueprint(findings_bp)

    @app.context_processor
    def inject_shell_telemetry():
        return {"findings_count": get_findings_count()}
