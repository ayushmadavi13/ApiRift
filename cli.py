import argparse
import sys
from typing import Optional
from urllib.parse import urlparse

import config
from banner import banner
from options import MENU_OPTIONS, options
from utility.zap_manager import ZapManager, ZapManagerError

# This is for CLI

MODE_TO_OPTION = {
    "discover": 1,
    "attack": 2,
    "auth": 3,
    "zap-status": 4,
}


def _is_valid_http_url(url: str) -> bool:
    """Return True if url has an http/https scheme and a network location."""
    parsed = urlparse(url)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def prompt_target_url() -> str:
    """Prompt until a valid HTTP/HTTPS target URL is entered."""
    print("URL: http://example.com  https://example.com")
    while True:
        try:
            url = input("Target Url: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting...")
            sys.exit(0)

        if _is_valid_http_url(url):
            return url

        print("Please enter a valid URL starting with http:// or https://")


def _print_alerts(alerts: list, limit: int = 10) -> None:
    """Print a concise summary of ZAP alerts."""
    if not alerts:
        print("No alerts raised.")
        return
    print(f"Alerts ({len(alerts)} total):")
    for item in alerts[:limit]:
        risk = item.get("risk", "Unknown")
        name = item.get("alert", item.get("name", "Unnamed Alert"))
        url = item.get("url", "")
        print(f"  - [{risk}] {name} ({url})")
    if len(alerts) > limit:
        print(f"  ... and {len(alerts) - limit} more")


def run_workflow(
    option: int,
    target_url: Optional[str],
    zap_manager: ZapManager,
    start_zap: bool = True,
    openapi_source: Optional[str] = None,
) -> int:
    """Execute the selected ApiRift workflow using OWASP ZAP."""
    if option == 4:
        running = zap_manager.is_running()
        if running:
            print(
                f"OWASP ZAP is running at {zap_manager.proxy_url} "
                f"(version {zap_manager.get_version()})"
            )
            return 0
        if not start_zap:
            print(f"OWASP ZAP is not running at {zap_manager.proxy_url}")
            return 1
        print(f"Starting OWASP ZAP daemon at {zap_manager.proxy_url}...")
        zap_manager.start_daemon()
        print(
            f"OWASP ZAP started at {zap_manager.proxy_url} "
            f"(version {zap_manager.get_version()})"
        )
        return 0

    if not target_url or not _is_valid_http_url(target_url):
        raise ValueError("A valid http:// or https:// target URL is required")

    zap_manager.ensure_running(start_if_needed=start_zap)
    print(f"Connected to OWASP ZAP ({zap_manager.get_version()}) at {zap_manager.proxy_url}")

    if openapi_source:
        print(f"Importing OpenAPI spec: {openapi_source}")
        zap_manager.import_openapi(openapi_source, target_url=target_url)

    if option == 1:
        print(f"[API Discover] Spidering {target_url}...")
        urls = zap_manager.run_spider(
            target_url,
            progress_callback=lambda pct: print(f"  Spider progress: {pct}%"),
        )
        zap_manager.wait_for_passive_scan()
        print(f"Discovered {len(urls)} URL(s):")
        for url in urls:
            print(f"  - {url}")
        print(f"Passive alert summary: {zap_manager.get_alerts_summary(base_url=target_url)}")
        return 0

    if option == 2:
        print(f"[API Attack Mapping] Seeding and active-scanning {target_url}...")
        zap_manager.access_url(target_url)
        scan_id = zap_manager.run_active_scan(
            target_url,
            progress_callback=lambda pct: print(f"  Active scan progress: {pct}%"),
        )
        zap_manager.wait_for_passive_scan()
        print(f"Active scan {scan_id} complete.")
        print(f"Alert summary: {zap_manager.get_alerts_summary(base_url=target_url)}")
        _print_alerts(zap_manager.get_alerts(base_url=target_url))
        return 0

    if option == 3:
        print(f"[API Authentication Testing] Routing {target_url} through ZAP proxy...")
        zap_manager.access_url(target_url)
        zap_manager.wait_for_passive_scan()
        known_urls = zap_manager.get_urls(base_url=target_url)
        print(f"Configure clients to proxy via: {zap_manager.proxy_url}")
        print(f"Known URLs for target ({len(known_urls)}):")
        for url in known_urls:
            print(f"  - {url}")
        _print_alerts(zap_manager.get_alerts(base_url=target_url))
        return 0

    raise ValueError(f"Unsupported option: {option}")


def build_arg_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(description="ApiRift CLI with OWASP ZAP Proxy integration")
    parser.add_argument("--mode", choices=sorted(MODE_TO_OPTION.keys()), help="Workflow mode")
    parser.add_argument("--target", help="Target HTTP/HTTPS base URL")
    parser.add_argument("--openapi", help="Optional OpenAPI URL or file path to import into ZAP")
    parser.add_argument("--zap-host", default=config.zap_host, help="OWASP ZAP host")
    parser.add_argument("--zap-port", type=int, default=config.zap_port, help="OWASP ZAP port")
    parser.add_argument("--zap-api-key", default=config.zap_api_key, help="OWASP ZAP API key")
    parser.add_argument(
        "--no-start-zap",
        action="store_true",
        help="Fail instead of starting ZAP daemon if not already running",
    )
    return parser


def main(argv: Optional[list] = None) -> int:
    """Run the ApiRift CLI entrypoint."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    config.zap_host = args.zap_host
    config.zap_port = args.zap_port
    config.zap_api_key = args.zap_api_key

    zap_manager = ZapManager(
        host=args.zap_host,
        port=args.zap_port,
        api_key=args.zap_api_key,
    )

    if args.mode is None:
        banner()
        selected_option = options()
    else:
        selected_option = MODE_TO_OPTION[args.mode]
        print(MENU_OPTIONS[selected_option])

    if selected_option != 4:
        if args.target:
            if not _is_valid_http_url(args.target):
                print("Error: --target must be a valid http:// or https:// URL", file=sys.stderr)
                return 2
            config.target_url = args.target.strip()
        else:
            config.target_url = prompt_target_url()
    else:
        config.target_url = args.target

    try:
        return run_workflow(
            option=selected_option,
            target_url=config.target_url,
            zap_manager=zap_manager,
            start_zap=not args.no_start_zap,
            openapi_source=args.openapi,
        )
    except ZapManagerError as exc:
        print(f"ZAP Error: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

