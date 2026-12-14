import io
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import requests

import cli
import config
from utility.zap_manager import ZapManager, ZapManagerError


def make_mock_zap_client():
    """Return a MagicMock structured like a ZAPv2 client."""
    client = MagicMock()
    client.core.version = "2.15.0"
    client.core.urls.return_value = ["https://example.com/api/v1/users"]
    client.core.alerts.return_value = [
        {"risk": "Medium", "alert": "Missing Anti-clickjacking Header", "url": "https://example.com"}
    ]
    client.core.alerts_summary.return_value = {"High": 0, "Medium": 1, "Low": 0, "Informational": 0}
    client.spider.scan.return_value = "1"
    client.spider.status.side_effect = ["50", "100"]
    client.spider.results.return_value = ["https://example.com", "https://example.com/api"]
    client.ascan.scan.return_value = "2"
    client.ascan.status.side_effect = ["25", "100"]
    client.pscan.records_to_scan = "0"
    return client


class TestZapManager(unittest.TestCase):
    def test_proxy_url_and_dict(self):
        manager = ZapManager(host="127.0.0.1", port=8090, api_key="secret", client=MagicMock())
        self.assertEqual(manager.proxy_url, "http://127.0.0.1:8090")
        self.assertEqual(
            manager.get_proxy_dict(),
            {"http": "http://127.0.0.1:8090", "https": "http://127.0.0.1:8090"},
        )

    def test_build_daemon_command_with_key_and_home_dir(self):
        manager = ZapManager(
            host="127.0.0.1",
            port=8081,
            api_key="my-key",
            binary="zaproxy",
            home_dir="/tmp/zap-home",
            disable_api_key=False,
            client=MagicMock(),
        )
        with patch("utility.zap_manager.shutil.which", return_value="/usr/bin/zaproxy"):
            cmd = manager.build_daemon_command(extra_args=["-silent"])

        self.assertEqual(
            cmd,
            [
                "/usr/bin/zaproxy",
                "-daemon",
                "-host",
                "127.0.0.1",
                "-port",
                "8081",
                "-dir",
                "/tmp/zap-home",
                "-config",
                "api.key=my-key",
                "-silent",
            ],
        )

    def test_build_daemon_command_disable_api_key(self):
        manager = ZapManager(
            host="127.0.0.1",
            port=8080,
            api_key="",
            binary="zaproxy",
            disable_api_key=True,
            client=MagicMock(),
        )
        with patch("utility.zap_manager.shutil.which", return_value="/usr/bin/zaproxy"):
            cmd = manager.build_daemon_command()

        self.assertIn("api.disablekey=true", cmd)

    def test_resolve_binary_missing_raises(self):
        manager = ZapManager(binary="", client=MagicMock())
        with patch("utility.zap_manager.shutil.which", return_value=None):
            with self.assertRaises(ZapManagerError):
                manager.resolve_binary()

    def test_is_running_handles_connection_error(self):
        client = MagicMock()
        type(client.core).version = property(
            lambda _self: (_ for _ in ()).throw(requests.ConnectionError("refused"))
        )
        manager = ZapManager(client=client)
        self.assertFalse(manager.is_running())

    def test_ensure_running_without_start_raises(self):
        client = MagicMock()
        type(client.core).version = property(
            lambda _self: (_ for _ in ()).throw(requests.ConnectionError("refused"))
        )
        manager = ZapManager(client=client)
        with self.assertRaises(ZapManagerError):
            manager.ensure_running(start_if_needed=False)

    def test_start_daemon_polls_until_ready_and_stops(self):
        client = make_mock_zap_client()
        manager = ZapManager(binary="zaproxy", api_key="k", client=client)

        mock_proc = MagicMock()
        mock_proc.poll.side_effect = [None, None, None]
        mock_proc.wait.return_value = 0

        with (
            patch.object(manager, "resolve_binary", return_value="/usr/bin/zaproxy"),
            patch.object(manager, "is_running", side_effect=[False, False, True, True]),
            patch("utility.zap_manager.subprocess.Popen", return_value=mock_proc) as popen_mock,
            patch("utility.zap_manager.time.sleep"),
        ):
            started = manager.start_daemon(timeout=5.0, poll_interval=0.1)
            self.assertTrue(started)
            popen_mock.assert_called_once()
            manager.stop_daemon(wait_timeout=1.0)
            client.core.shutdown.assert_called_once_with(apikey="k")

    def test_start_daemon_early_exit_raises(self):
        client = make_mock_zap_client()
        manager = ZapManager(binary="zaproxy", client=client)

        mock_proc = MagicMock()
        mock_proc.poll.return_value = 1
        mock_proc.returncode = 1
        mock_proc.stderr = io.StringIO("port already in use")

        with (
            patch.object(manager, "resolve_binary", return_value="/usr/bin/zaproxy"),
            patch.object(manager, "is_running", return_value=False),
            patch("utility.zap_manager.subprocess.Popen", return_value=mock_proc),
        ):
            with self.assertRaises(ZapManagerError) as ctx:
                manager.start_daemon(timeout=5.0)
            self.assertIn("port already in use", str(ctx.exception))

    def test_spider_passive_and_active_scan_workflows(self):
        client = make_mock_zap_client()
        manager = ZapManager(api_key="test-key", client=client)

        progress_updates = []
        with patch("utility.zap_manager.time.sleep"):
            urls = manager.run_spider(
                "https://example.com",
                poll_interval=0.01,
                progress_callback=progress_updates.append,
            )
            remaining = manager.wait_for_passive_scan(poll_interval=0.01)
            ascan_id = manager.run_active_scan("https://example.com", poll_interval=0.01)

        self.assertEqual(urls, ["https://example.com", "https://example.com/api"])
        self.assertEqual(progress_updates, [50, 100])
        self.assertEqual(remaining, 0)
        self.assertEqual(ascan_id, "2")
        client.core.access_url.assert_called_once_with(
            url="https://example.com", followredirects=True, apikey="test-key"
        )

    def test_import_openapi_file_and_url(self):
        client = make_mock_zap_client()
        manager = ZapManager(api_key="k", client=client)

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tmp:
            tmp.write("{}")
            tmp_path = tmp.name
        try:
            manager.import_openapi(tmp_path, target_url="https://example.com")
            client.openapi.import_file.assert_called_once_with(
                file=tmp_path, target="https://example.com", contextid=None, apikey="k"
            )
        finally:
            os.unlink(tmp_path)

        manager.import_openapi("https://example.com/openapi.json", target_url="example.com")
        client.openapi.import_url.assert_called_once_with(
            url="https://example.com/openapi.json",
            hostoverride="example.com",
            contextid=None,
            apikey="k",
        )


class TestCliZapIntegration(unittest.TestCase):
    def test_run_workflow_discover_attack_auth_and_status(self):
        client = make_mock_zap_client()
        manager = ZapManager(client=client)

        with patch("utility.zap_manager.time.sleep"):
            self.assertEqual(
                cli.run_workflow(1, "https://example.com", manager, start_zap=False), 0
            )
            self.assertEqual(
                cli.run_workflow(2, "https://example.com", manager, start_zap=False), 0
            )
            self.assertEqual(
                cli.run_workflow(3, "https://example.com", manager, start_zap=False), 0
            )
            self.assertEqual(cli.run_workflow(4, None, manager, start_zap=False), 0)

    def test_cli_main_zap_status_when_unreachable_no_start(self):
        with patch("cli.ZapManager") as manager_cls:
            instance = manager_cls.return_value
            instance.proxy_url = "http://127.0.0.1:8080"
            instance.is_running.return_value = False
            exit_code = cli.main(["--mode", "zap-status", "--no-start-zap"])
        self.assertEqual(exit_code, 1)

    def test_cli_main_invalid_target_rejected(self):
        exit_code = cli.main(["--mode", "discover", "--target", "ftp://example.com"])
        self.assertEqual(exit_code, 2)

    def test_config_load_dotenv_sets_missing_env_only(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as tmp:
            tmp.write("# comment\nTEST_ZAP_KEY=from_file\nTEST_OVERRIDE=ignored\n")
            tmp_path = tmp.name
        try:
            with patch.dict(os.environ, {"TEST_OVERRIDE": "from_env"}, clear=False):
                os.environ.pop("TEST_ZAP_KEY", None)
                config._load_dotenv(tmp_path)
                self.assertEqual(os.environ.get("TEST_ZAP_KEY"), "from_file")
                self.assertEqual(os.environ.get("TEST_OVERRIDE"), "from_env")
        finally:
            os.environ.pop("TEST_ZAP_KEY", None)
            os.unlink(tmp_path)


if __name__ == "__main__":
    unittest.main()
