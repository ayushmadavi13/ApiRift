import os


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


_load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

# All Config are here
target_url = None

# OWASP ZAP Proxy configuration
zap_host = os.getenv("ZAP_HOST", "127.0.0.1")
zap_port = int(os.getenv("ZAP_PORT", "8080"))
zap_api_key = os.getenv("ZAP_API_KEY", "")
zap_binary = os.getenv("ZAP_BINARY", "")
zap_home_dir = os.getenv("ZAP_HOME_DIR", "")
zap_disable_api_key = os.getenv("ZAP_DISABLE_API_KEY", "false").lower() in ("1", "true", "yes")
