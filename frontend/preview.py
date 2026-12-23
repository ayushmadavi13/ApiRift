"""Standalone Flask preview runner for the ApiRift frontend."""

import os
import sys
from pathlib import Path

from flask import Flask

FRONTEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = FRONTEND_DIR.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from frontend.routes import register_blueprints


def create_app() -> Flask:
    """Create and configure the standalone frontend Flask app."""
    app = Flask(
        __name__,
        template_folder=str(FRONTEND_DIR / "templates"),
        static_folder=str(FRONTEND_DIR / "static"),
    )
    app.config["TEMPLATES_AUTO_RELOAD"] = True
    register_blueprints(app)
    return app


app = create_app()


if __name__ == "__main__":
    host = os.environ.get("APIRIFT_HOST", "127.0.0.1")
    port = int(os.environ.get("APIRIFT_PORT", "5050"))
    debug = os.environ.get("APIRIFT_DEBUG", "0") == "1"
    app.run(host=host, port=port, debug=debug)
