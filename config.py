import os
import secrets


def _load_dotenv(dotenv_path: str) -> None:
    """Load KEY=VALUE pairs from a local .env file without overriding os.environ."""
    if not os.path.isfile(dotenv_path):
        return
    with open(dotenv_path, "r", encoding="utf-8") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key:
                os.environ.setdefault(key, value)


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
_load_dotenv(os.path.join(BASE_DIR, ".env"))

_INSECURE_SECRET_VALUES = {"", "change-me", "changeme", "secret", "dev", "default"}


def is_production_env() -> bool:
    """Return True when running in production mode."""
    env = os.getenv("APIRIFT_ENV") or os.getenv("FLASK_ENV") or "development"
    return env.strip().lower() == "production"


def resolve_secret_key(instance_dir: str = INSTANCE_DIR) -> str:
    """Return a strong Flask SECRET_KEY from environment or a local dev key file."""
    env_secret = (os.getenv("APIRIFT_SECRET_KEY") or os.getenv("SECRET_KEY") or "").strip()
    if env_secret and env_secret.lower() not in _INSECURE_SECRET_VALUES:
        return env_secret

    if is_production_env():
        raise RuntimeError(
            "A strong SECRET_KEY (or APIRIFT_SECRET_KEY) environment variable must be set in production."
        )

    os.makedirs(instance_dir, exist_ok=True)
    secret_file = os.path.join(instance_dir, ".secret_key")
    if os.path.isfile(secret_file):
        with open(secret_file, "r", encoding="utf-8") as handle:
            stored = handle.read().strip()
        if stored and stored.lower() not in _INSECURE_SECRET_VALUES:
            return stored

    generated = secrets.token_hex(32)
    with open(secret_file, "w", encoding="utf-8") as handle:
        handle.write(generated)
    try:
        os.chmod(secret_file, 0o600)
    except OSError:
        pass
    return generated


# Flask & SQLite configuration
SECRET_KEY = resolve_secret_key()
SQLALCHEMY_DATABASE_URI = os.getenv("DATABASE_URL") or (
    f"sqlite:///{os.path.join(INSTANCE_DIR, 'apirift.db')}"
)
SQLALCHEMY_TRACK_MODIFICATIONS = False
SESSION_COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "false").lower() in ("1", "true", "yes")

# All Config are here
target_url = None

# OWASP ZAP Proxy configuration
zap_host = os.getenv("ZAP_HOST", "127.0.0.1")
zap_port = int(os.getenv("ZAP_PORT", "8080"))
zap_api_key = os.getenv("ZAP_API_KEY", "")
zap_binary = os.getenv("ZAP_BINARY", "")
zap_home_dir = os.getenv("ZAP_HOME_DIR", "")
zap_disable_api_key = os.getenv("ZAP_DISABLE_API_KEY", "false").lower() in ("1", "true", "yes")
