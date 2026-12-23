"""Database initialization for ApiRift."""

import os

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def init_db(app) -> None:
    """Bind SQLAlchemy to the Flask app and create database tables if missing."""
    os.makedirs(app.instance_path, exist_ok=True)
    db.init_app(app)
    import core.models  # noqa: F401  Ensure all ORM models are registered on metadata.

    with app.app_context():
        db.create_all()
