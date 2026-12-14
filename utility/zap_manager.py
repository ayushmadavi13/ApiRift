import os
import shutil
import subprocess
import time
from typing import Callable, Dict, List, Optional

import requests
from zapv2 import ZAPv2

import config


class ZapManagerError(RuntimeError):
    """Raised when OWASP ZAP daemon management or API calls fail."""


class ZapManager:
    """Manages OWASP ZAP daemon lifecycle, proxy routing, and scan workflows."""

    DEFAULT_BINARIES = ("zaproxy", "owasp-zap", "zap.sh")

    def __init__(
        self,
        host: Optional[str] = None,
        port: Optional[int] = None,
        api_key: Optional[str] = None,
        binary: Optional[str] = None,
        home_dir: Optional[str] = None,
        disable_api_key: Optional[bool] = None,
        client: Optional[ZAPv2] = None,
    ) -> None:
        self.host = host or config.zap_host
        self.port = int(port if port is not None else config.zap_port)
        self.api_key = config.zap_api_key if api_key is None else api_key
        self.binary = config.zap_binary if binary is None else binary
        self.home_dir = config.zap_home_dir if home_dir is None else home_dir
        self.disable_api_key = (
            config.zap_disable_api_key if disable_api_key is None else disable_api_key
        )
        self._client = client
        self._process: Optional[subprocess.Popen] = None
        self._owns_process = False

    @property
    def proxy_url(self) -> str:
        """Return the HTTP proxy base URL for OWASP ZAP."""
        return f"http://{self.host}:{self.port}"

    def get_proxy_dict(self) -> Dict[str, str]:
        """Return a requests-compatible proxies dictionary pointing to ZAP."""
        return {"http": self.proxy_url, "https": self.proxy_url}

    @property
    def client(self) -> ZAPv2:
        """Return a lazily initialized ZAPv2 API client."""
        if self._client is None:
            self._client = ZAPv2(
                proxies=self.get_proxy_dict(),
                apikey=self.api_key or None,
                validate_status_code=True,
            )
        return self._client

    def resolve_binary(self) -> str:
        """Locate the OWASP ZAP executable on disk or in PATH."""
        if self.binary:
            resolved = shutil.which(self.binary) or (
                self.binary if os.path.isfile(self.binary) else None
            )
            if resolved:
                return resolved
            raise ZapManagerError(f"Configured ZAP binary not found: {self.binary}")

        for candidate in self.DEFAULT_BINARIES:
            resolved = shutil.which(candidate)
            if resolved:
                return resolved

        raise ZapManagerError(
            "OWASP ZAP executable not found in PATH (tried: "
            + ", ".join(self.DEFAULT_BINARIES)
            + ")"
        )

    def build_daemon_command(self, extra_args: Optional[List[str]] = None) -> List[str]:
        """Build the command-line invocation to launch ZAP in headless daemon mode."""
        cmd = [
            self.resolve_binary(),
            "-daemon",
            "-host",
            self.host,
            "-port",
            str(self.port),
        ]
        if self.home_dir:
            cmd.extend(["-dir", self.home_dir])
        if self.disable_api_key:
            cmd.extend(["-config", "api.disablekey=true"])
        elif self.api_key:
            cmd.extend(["-config", f"api.key={self.api_key}"])
        if extra_args:
            cmd.extend(extra_args)
        return cmd

    def is_running(self) -> bool:
        """Return True if OWASP ZAP API is reachable at the configured proxy."""
        try:
            _ = self.client.core.version
            return True
        except requests.RequestException:
            return False

    def get_version(self) -> str:
        """Fetch the running OWASP ZAP version string."""
        try:
            return str(self.client.core.version)
        except Exception as exc:
            raise ZapManagerError(
                f"Failed to query ZAP version at {self.proxy_url}: {exc}"
            ) from exc

    def start_daemon(
        self,
        timeout: float = 60.0,
        poll_interval: float = 1.0,
        extra_args: Optional[List[str]] = None,
    ) -> bool:
        """Start OWASP ZAP in daemon mode unless already running."""
        if self.is_running():
            return True

        cmd = self.build_daemon_command(extra_args=extra_args)
        try:
            self._process = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
            self._owns_process = True
        except OSError as exc:
            raise ZapManagerError(f"Failed to launch OWASP ZAP daemon: {exc}") from exc

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._process.poll() is not None:
                stderr_output = ""
                if self._process.stderr is not None:
                    stderr_output = self._process.stderr.read().strip()
                returncode = self._process.returncode
                self._process = None
                self._owns_process = False
                raise ZapManagerError(
                    f"OWASP ZAP exited early (code {returncode}): {stderr_output or 'no stderr'}"
                )

            if self.is_running():
                return True
            time.sleep(poll_interval)

        self._terminate_process()
        raise ZapManagerError(
            f"Timed out after {timeout:.0f}s waiting for OWASP ZAP at {self.proxy_url}"
        )

    def ensure_running(self, start_if_needed: bool = True, timeout: float = 60.0) -> bool:
        """Ensure OWASP ZAP is reachable, starting the daemon if allowed."""
        if self.is_running():
            return True
        if not start_if_needed:
            raise ZapManagerError(f"OWASP ZAP is not running at {self.proxy_url}")
        return self.start_daemon(timeout=timeout)

    def _terminate_process(self, wait_timeout: float = 5.0) -> None:
        """Terminate the managed ZAP subprocess if it is still alive."""
        if self._process is None:
            return
        if self._process.poll() is None:
            self._process.terminate()
            try:
                self._process.wait(timeout=wait_timeout)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait(timeout=wait_timeout)
        self._process = None
        self._owns_process = False

    def stop_daemon(self, wait_timeout: float = 10.0) -> None:
        """Gracefully shut down ZAP via its API and clean up any owned subprocess."""
        try:
            if self.is_running():
                self.client.core.shutdown(apikey=self.api_key)
        except Exception:
            # Connection drop during shutdown is expected when ZAP exits.
            pass

        if self._process is not None and self._owns_process:
            if self._process.poll() is None:
                try:
                    self._process.wait(timeout=wait_timeout)
                except subprocess.TimeoutExpired:
                    self._terminate_process(wait_timeout=wait_timeout)
            self._process = None
            self._owns_process = False

    def __enter__(self) -> "ZapManager":
        self.ensure_running(start_if_needed=True)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        if self._owns_process:
            self.stop_daemon()

    def _poll_until_complete(
        self,
        status_fn: Callable[[], str],
        timeout: float,
        poll_interval: float,
        label: str,
        progress_callback: Optional[Callable[[int], None]] = None,
    ) -> None:
        """Poll a ZAP percentage-status endpoint until it reaches 100% or times out."""
        deadline = time.monotonic() + timeout
        while True:
            try:
                progress = int(status_fn())
            except Exception as exc:
                raise ZapManagerError(f"Failed while polling ZAP {label}: {exc}") from exc

            if progress_callback is not None:
                progress_callback(progress)

            if progress >= 100:
                return
            if time.monotonic() >= deadline:
                raise ZapManagerError(
                    f"ZAP {label} timed out after {timeout:.0f}s at {progress}%"
                )
            time.sleep(poll_interval)

    def access_url(self, target_url: str, follow_redirects: bool = True):
        """Seed a target URL through ZAP so it appears in the Sites tree."""
        try:
            return self.client.core.access_url(
                url=target_url,
                followredirects=follow_redirects,
                apikey=self.api_key,
            )
        except Exception as exc:
            raise ZapManagerError(f"Failed to access URL via ZAP ({target_url}): {exc}") from exc

    def import_openapi(
        self,
        openapi_source: str,
        target_url: Optional[str] = None,
        context_id: Optional[str] = None,
    ):
        """Import an OpenAPI definition from a URL or local file path into ZAP."""
        try:
            if os.path.isfile(openapi_source):
                return self.client.openapi.import_file(
                    file=openapi_source,
                    target=target_url,
                    contextid=context_id,
                    apikey=self.api_key,
                )
            return self.client.openapi.import_url(
                url=openapi_source,
                hostoverride=target_url,
                contextid=context_id,
                apikey=self.api_key,
            )
        except Exception as exc:
            raise ZapManagerError(
                f"Failed to import OpenAPI spec ({openapi_source}): {exc}"
            ) from exc

    def run_spider(
        self,
        target_url: str,
        max_children: Optional[int] = None,
        recurse: bool = True,
        context_name: Optional[str] = None,
        subtree_only: Optional[bool] = None,
        timeout: float = 120.0,
        poll_interval: float = 1.0,
        progress_callback: Optional[Callable[[int], None]] = None,
    ) -> List[str]:
        """Run ZAP's traditional spider against target_url and return discovered URLs."""
        self.access_url(target_url)
        try:
            scan_id = str(
                self.client.spider.scan(
                    url=target_url,
                    maxchildren=max_children,
                    recurse=recurse,
                    contextname=context_name,
                    subtreeonly=subtree_only,
                    apikey=self.api_key,
                )
            )
        except Exception as exc:
            raise ZapManagerError(f"Failed to start ZAP spider for {target_url}: {exc}") from exc

        self._poll_until_complete(
            status_fn=lambda: self.client.spider.status(scan_id),
            timeout=timeout,
            poll_interval=poll_interval,
            label="spider",
            progress_callback=progress_callback,
        )
        try:
            return list(self.client.spider.results(scan_id))
        except Exception as exc:
            raise ZapManagerError(f"Failed to fetch ZAP spider results: {exc}") from exc

    def wait_for_passive_scan(
        self,
        timeout: float = 60.0,
        poll_interval: float = 1.0,
    ) -> int:
        """Wait for ZAP's passive scan queue to drain and return remaining record count."""
        deadline = time.monotonic() + timeout
        while True:
            try:
                remaining = int(self.client.pscan.records_to_scan)
            except Exception as exc:
                raise ZapManagerError(f"Failed to query ZAP passive scan queue: {exc}") from exc

            if remaining <= 0 or time.monotonic() >= deadline:
                return max(0, remaining)
            time.sleep(poll_interval)

    def run_active_scan(
        self,
        target_url: str,
        recurse: bool = True,
        in_scope_only: bool = False,
        scan_policy_name: Optional[str] = None,
        method: Optional[str] = None,
        post_data: Optional[str] = None,
        context_id: Optional[str] = None,
        timeout: float = 300.0,
        poll_interval: float = 2.0,
        progress_callback: Optional[Callable[[int], None]] = None,
    ) -> str:
        """Run ZAP's active scanner against target_url and return the scan ID."""
        try:
            scan_id = str(
                self.client.ascan.scan(
                    url=target_url,
                    recurse=recurse,
                    inscopeonly=in_scope_only,
                    scanpolicyname=scan_policy_name,
                    method=method,
                    postdata=post_data,
                    contextid=context_id,
                    apikey=self.api_key,
                )
            )
        except Exception as exc:
            raise ZapManagerError(
                f"Failed to start ZAP active scan for {target_url}: {exc}"
            ) from exc

        self._poll_until_complete(
            status_fn=lambda: self.client.ascan.status(scan_id),
            timeout=timeout,
            poll_interval=poll_interval,
            label="active scan",
            progress_callback=progress_callback,
        )
        return scan_id

    def get_urls(self, base_url: Optional[str] = None) -> List[str]:
        """Return URLs known to ZAP, optionally filtered by base_url."""
        try:
            return list(self.client.core.urls(baseurl=base_url))
        except Exception as exc:
            raise ZapManagerError(f"Failed to retrieve URLs from ZAP: {exc}") from exc

    def get_alerts(
        self,
        base_url: Optional[str] = None,
        risk_id: Optional[str] = None,
        start: Optional[int] = None,
        count: Optional[int] = None,
    ) -> List[dict]:
        """Return security alerts raised by ZAP."""
        try:
            return list(
                self.client.core.alerts(
                    baseurl=base_url,
                    start=start,
                    count=count,
                    riskid=risk_id,
                )
            )
        except Exception as exc:
            raise ZapManagerError(f"Failed to retrieve alerts from ZAP: {exc}") from exc

    def get_alerts_summary(self, base_url: Optional[str] = None) -> dict:
        """Return a risk-level summary of ZAP alerts."""
        try:
            return dict(self.client.core.alerts_summary(baseurl=base_url))
        except Exception as exc:
            raise ZapManagerError(
                f"Failed to retrieve alert summary from ZAP: {exc}"
            ) from exc
