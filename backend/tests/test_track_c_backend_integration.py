import asyncio
import json
import re
import unittest
from unittest.mock import AsyncMock, patch

from app.services.explanation import ExplanationEngine
from app.services.scoring import ScoringService
from app.services.track_c_sandbox import (
    LocalDockerProvider,
    STATUS_BLOCKED,
    STATUS_COMPLETED,
    STATUS_ERROR,
    STATUS_SKIPPED,
    STATUS_TIMEOUT,
    STATUS_UNAVAILABLE,
    TrackCSandbox,
    validate_url_structure,
)


class _FakeStream:
    def __init__(self, chunks):
        self._chunks = list(chunks)

    async def read(self, n=-1):
        if not self._chunks:
            return b""
        return self._chunks.pop(0)


class _FakeProcess:
    def __init__(self, stdout_bytes=b"", stderr_bytes=b"", returncode=0, hang=False, chunks=None):
        self.stdout = _FakeStream(chunks if chunks is not None else ([stdout_bytes] if stdout_bytes else []))
        self.stderr = _FakeStream([stderr_bytes] if stderr_bytes else [])
        self.returncode = None
        self._final_rc = returncode
        self._hang = hang
        self.killed = False

    async def wait(self):
        if self._hang:
            await asyncio.sleep(30)
        self.returncode = self._final_rc
        return self.returncode

    def kill(self):
        self.killed = True
        self._hang = False


class TestTrackCBackendIntegration(unittest.IsolatedAsyncioTestCase):
    def test_01_valid_url_never_performs_host_dns(self):
        """Structure-only validation must accept valid URLs without calling socket.getaddrinfo."""
        with patch("socket.getaddrinfo", side_effect=AssertionError("Host DNS leak detected!")):
            res = validate_url_structure("https://EXAMPLE.com/login?next=/home")
        self.assertTrue(res["allowed"])
        self.assertEqual(res["normalized_url"], "https://example.com/login?next=/home")
        self.assertEqual(res["hostname"], "example.com")

    def test_02_invalid_url_rejected_before_docker(self):
        """Malformed, oversized, whitespace, or non-HTTP(S) URLs must fail structure validation."""
        for bad_url in [
            "",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://example.com/bad path",
            "https://example.com/" + ("a" * 2100),
        ]:
            res = validate_url_structure(bad_url)
            self.assertFalse(res["allowed"], f"Expected rejection for {bad_url!r}")

    def test_03_unsafe_ip_and_internal_hosts_rejected_before_docker(self):
        """Metadata, private IPs, IPv6 loopback, and localhost must be blocked without DNS."""
        for unsafe_url in [
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.1/admin",
            "http://[::1]:8080/",
            "http://localhost:8000/",
            "http://metadata.google.internal/",
        ]:
            res = validate_url_structure(unsafe_url)
            self.assertFalse(res["allowed"], f"Expected SSRF rejection for {unsafe_url!r}")

    async def test_04_successful_sandbox_execution_and_cross_domain_redirect(self):
        """Completed container scan returns dom_signals and flags cross-domain redirects."""
        browser_json = json.dumps({
            "success": True,
            "status_code": 200,
            "final_url": "https://evil-phish.example.org/signin",
            "title": "Sign In",
            "dom_signals": {
                "has_auth_inputs": True,
                "has_payment_forms": False,
                "form_actions_external": 1,
            },
            "screenshot_base64": None,
        }).encode("utf-8")

        captured_cmds = []

        async def fake_exec(*cmd, **kwargs):
            captured_cmds.append(list(cmd))
            return _FakeProcess(stdout_bytes=browser_json, returncode=0)

        with patch("shutil.which", return_value="docker"), \
             patch("app.services.track_c_sandbox.asyncio.create_subprocess_exec", side_effect=fake_exec):
            res = await TrackCSandbox.analyze(["https://trusted-redirect.example.com/go"])

        self.assertEqual(res["sandbox_status"], STATUS_COMPLETED)
        self.assertTrue(res["dom_signals"]["redirected_cross_domain"])
        self.assertEqual(res["dom_signals"]["form_actions_external"], 1)
        # Verify container name is backend-generated UUID format and security flags are intact
        cmd = captured_cmds[0]
        name_idx = cmd.index("--name") + 1
        self.assertRegex(cmd[name_idx], r"^scamshield-browser-[0-9a-f]{12}$")
        self.assertIn("--cap-drop", cmd)
        self.assertIn("scamshield_browser_internal", cmd)

    async def test_05_timeout_triggers_cleanup_and_timeout_status(self):
        """Timeout must return STATUS_TIMEOUT and force docker rm -f cleanup."""
        cmds = []

        async def fake_exec(*cmd, **kwargs):
            cmds.append(list(cmd))
            if cmd[:3] == ("docker", "run", "--rm"):
                return _FakeProcess(hang=True)
            return _FakeProcess(returncode=0)

        mock_settings = type("S", (), {
            "SANDBOX_TIMEOUT_SECONDS": 1,
            "TRACK_C_MAX_CONCURRENT_SCANS": 3,
            "TRACK_C_MAX_URLS_PER_SCAN": 3,
            "TRACK_C_DOCKER_NETWORK": "scamshield_browser_internal",
            "TRACK_C_CONTAINER_CPUS": "2.0",
            "TRACK_C_CONTAINER_MEMORY": "2g",
            "TRACK_C_CONTAINER_PIDS_LIMIT": 256,
            "TRACK_C_PROXY_SERVER": "http://proxy:8080",
            "TRACK_C_DOCKER_IMAGE": "scamshield-browser-test:latest",
            "TRACK_C_SCREENSHOT_ENABLED": False,
        })()

        with patch("shutil.which", return_value="docker"), \
             patch("app.services.track_c_sandbox.get_settings", return_value=mock_settings), \
             patch("app.services.track_c_sandbox.asyncio.wait_for", side_effect=[asyncio.TimeoutError(), 0]), \
             patch("app.services.track_c_sandbox.asyncio.create_subprocess_exec", side_effect=fake_exec):
            res = await LocalDockerProvider.scan_url("https://slow.example.com")

        self.assertEqual(res["sandbox_status"], STATUS_TIMEOUT)
        rm_cmds = [c for c in cmds if c[:3] == ["docker", "rm", "-f"]]
        self.assertEqual(len(rm_cmds), 1, "Expected forced docker rm -f cleanup after timeout")

    async def test_06_proxy_unavailable_returns_unavailable(self):
        """Chromium ERR_PROXY_CONNECTION_FAILED must map to STATUS_UNAVAILABLE."""
        browser_json = json.dumps({
            "success": False,
            "error": "Page.goto: net::ERR_PROXY_CONNECTION_FAILED at https://example.com/",
        }).encode("utf-8")

        async def fake_exec(*cmd, **kwargs):
            return _FakeProcess(stdout_bytes=browser_json, returncode=1)

        with patch("shutil.which", return_value="docker"), \
             patch("app.services.track_c_sandbox.asyncio.create_subprocess_exec", side_effect=fake_exec):
            res = await LocalDockerProvider.scan_url("https://example.com")

        self.assertEqual(res["sandbox_status"], STATUS_UNAVAILABLE)

    async def test_07_docker_unavailable_returns_unavailable(self):
        """Missing Docker CLI must return STATUS_UNAVAILABLE without crashing."""
        with patch("shutil.which", return_value=None):
            res = await LocalDockerProvider.scan_url("https://example.com")
        self.assertEqual(res["sandbox_status"], STATUS_UNAVAILABLE)

    async def test_08_stdout_overflow_and_invalid_json_return_error_with_cleanup(self):
        """Stdout > 1MB must abort with STATUS_ERROR and clean up container."""
        cmds = []

        async def fake_exec(*cmd, **kwargs):
            cmds.append(list(cmd))
            if cmd[:3] == ("docker", "run", "--rm"):
                return _FakeProcess(chunks=[b"A" * 700_000, b"A" * 700_000], returncode=0)
            return _FakeProcess(returncode=0)

        with patch("shutil.which", return_value="docker"), \
             patch("app.services.track_c_sandbox.asyncio.create_subprocess_exec", side_effect=fake_exec):
            res = await LocalDockerProvider.scan_url("https://flood.example.com")

        self.assertEqual(res["sandbox_status"], STATUS_ERROR)
        rm_cmds = [c for c in cmds if c[:3] == ["docker", "rm", "-f"]]
        self.assertEqual(len(rm_cmds), 1)

    async def test_09_proxy_502_block_returns_blocked(self):
        """Proxy 502 / tunnel block during execution must map to STATUS_BLOCKED."""
        browser_json = json.dumps({
            "success": True,
            "status_code": 502,
            "title": "502 Bad Gateway",
            "error": "Upstream resolves to unsafe IP address: 10.0.0.1",
        }).encode("utf-8")

        async def fake_exec(*cmd, **kwargs):
            return _FakeProcess(stdout_bytes=browser_json, returncode=0)

        with patch("shutil.which", return_value="docker"), \
             patch("app.services.track_c_sandbox.asyncio.create_subprocess_exec", side_effect=fake_exec):
            res = await LocalDockerProvider.scan_url("https://rebind.example.com")

        self.assertEqual(res["sandbox_status"], STATUS_BLOCKED)

    async def test_10_backend_cancellation_runs_forced_cleanup(self):
        """Cancelling a scan task must still run docker rm -f via asyncio.shield."""
        cmds = []
        started = asyncio.Event()

        async def fake_exec(*cmd, **kwargs):
            cmds.append(list(cmd))
            if cmd[:3] == ("docker", "run", "--rm"):
                started.set()
                return _FakeProcess(hang=True)
            return _FakeProcess(returncode=0)

        with patch("shutil.which", return_value="docker"), \
             patch("app.services.track_c_sandbox.asyncio.create_subprocess_exec", side_effect=fake_exec):
            task = asyncio.create_task(LocalDockerProvider.scan_url("https://cancel.example.com"))
            await started.wait()
            await asyncio.sleep(0.05)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

        rm_cmds = [c for c in cmds if c[:3] == ["docker", "rm", "-f"]]
        self.assertEqual(len(rm_cmds), 1)

    async def test_11_multi_url_aggregation_never_dilutes_blocked_url(self):
        """A clean URL first must not hide a blocked SSRF URL second."""
        browser_json = json.dumps({
            "success": True,
            "status_code": 200,
            "final_url": "https://example.com/",
            "title": "Example Domain",
            "dom_signals": {"has_auth_inputs": False, "has_payment_forms": False},
        }).encode("utf-8")

        async def fake_exec(*cmd, **kwargs):
            return _FakeProcess(stdout_bytes=browser_json, returncode=0)

        with patch("shutil.which", return_value="docker"), \
             patch("app.services.track_c_sandbox.asyncio.create_subprocess_exec", side_effect=fake_exec):
            res = await TrackCSandbox.analyze([
                "https://example.com/",
                "http://169.254.169.254/latest/meta-data",
            ])

        self.assertEqual(len(res["urls_inspected"]), 2)
        self.assertEqual(res["sandbox_status"], STATUS_BLOCKED)

    async def test_12_concurrency_semaphore_caps_parallel_containers(self):
        """Simultaneous scans must not exceed TRACK_C_MAX_CONCURRENT_SCANS active containers."""
        active = 0
        max_active = 0
        browser_json = json.dumps({"success": True, "status_code": 200, "dom_signals": {}}).encode("utf-8")

        class _SlowFakeProc(_FakeProcess):
            async def wait(self):
                nonlocal active, max_active
                active += 1
                max_active = max(max_active, active)
                await asyncio.sleep(0.05)
                active -= 1
                return await super().wait()

        async def fake_exec(*cmd, **kwargs):
            return _SlowFakeProc(stdout_bytes=browser_json, returncode=0)

        with patch("shutil.which", return_value="docker"), \
             patch("app.services.track_c_sandbox.asyncio.create_subprocess_exec", side_effect=fake_exec):
            await asyncio.gather(*(
                LocalDockerProvider.scan_url(f"https://site{i}.example.com") for i in range(6)
            ))

        self.assertLessEqual(max_active, 3)

    async def test_13_legit_login_stays_safe_while_phishing_login_flags_high(self):
        """Contextual DOM scoring avoids 100-score false positive on normal login pages."""
        with patch("app.services.scoring.TrackAURLIntel.analyze", new=AsyncMock(return_value={"max_risk_score": 0, "urls_analyzed": []})), \
             patch("app.services.scoring.TrackBDomainIntel.analyze", new=AsyncMock(return_value={"max_risk_score": 0, "domains_analyzed": []})), \
             patch("app.services.scoring.ml_engine.analyze", new=AsyncMock(return_value={"risk_score": 5, "social_engineering": {}, "scam_intent": {"detected_intent": "legitimate"}})), \
             patch("app.services.scoring.TrackCSandbox.analyze", new=AsyncMock(return_value={
                 "sandbox_status": STATUS_COMPLETED,
                 "dom_signals": {"has_auth_inputs": True, "form_actions_external": 0},
             })):
            legit = await ScoringService.run_pipeline("Sign in", ["https://github.com/login"])

        self.assertEqual(legit["scores_summary"]["sandbox_score"], 15)
        self.assertEqual(legit["risk_category"], "Safe")
        legit_text = ExplanationEngine.generate_narrative(legit)["en"]
        self.assertNotIn("suspicious input fields", legit_text)

        with patch("app.services.scoring.TrackAURLIntel.analyze", new=AsyncMock(return_value={"max_risk_score": 60, "urls_analyzed": []})), \
             patch("app.services.scoring.TrackBDomainIntel.analyze", new=AsyncMock(return_value={"max_risk_score": 50, "domains_analyzed": []})), \
             patch("app.services.scoring.ml_engine.analyze", new=AsyncMock(return_value={"risk_score": 65, "social_engineering": {}, "scam_intent": {"detected_intent": "legitimate"}})), \
             patch("app.services.scoring.TrackCSandbox.analyze", new=AsyncMock(return_value={
                 "sandbox_status": STATUS_COMPLETED,
                 "dom_signals": {"has_auth_inputs": True, "form_actions_external": 1, "has_autocomplete_off": True},
             })):
            phish = await ScoringService.run_pipeline("Urgent KYC", ["https://evil.example.xyz/login"])

        self.assertEqual(phish["scores_summary"]["sandbox_score"], 100)
        self.assertEqual(phish["risk_category"], "High Risk")
        phish_text = ExplanationEngine.generate_narrative(phish)["en"]
        self.assertIn("suspicious input fields", phish_text)
        self.assertIn("external domain", phish_text)

    async def test_14_sandbox_failure_never_produces_safe_for_urls(self):
        """Unavailable/error/timeout/blocked URL scans must never classify as 'Safe'."""
        for status in (STATUS_UNAVAILABLE, STATUS_ERROR, STATUS_TIMEOUT, STATUS_BLOCKED, STATUS_SKIPPED):
            with patch("app.services.scoring.TrackAURLIntel.analyze", new=AsyncMock(return_value={"max_risk_score": 0, "urls_analyzed": []})), \
                 patch("app.services.scoring.TrackBDomainIntel.analyze", new=AsyncMock(return_value={"max_risk_score": 0, "domains_analyzed": []})), \
                 patch("app.services.scoring.ml_engine.analyze", new=AsyncMock(return_value={"risk_score": 0, "social_engineering": {}, "scam_intent": {"detected_intent": "legitimate"}})), \
                 patch("app.services.scoring.TrackCSandbox.analyze", new=AsyncMock(return_value={"sandbox_status": status})):
                res = await ScoringService.run_pipeline("Check https://unknown.example.com", ["https://unknown.example.com"])

            self.assertNotEqual(res["risk_category"], "Safe", f"Status {status} wrongly classified URL as Safe!")
            self.assertTrue(res["scores_summary"]["incomplete_evidence"])

    async def test_15_plain_text_without_urls_still_produces_safe(self):
        """Benign messages without URLs bypass Track C cleanly and still classify as Safe."""
        with patch("app.services.scoring.ml_engine.analyze", new=AsyncMock(return_value={"risk_score": 5, "social_engineering": {}, "scam_intent": {"detected_intent": "legitimate"}})):
            res = await ScoringService.run_pipeline("Let's meet for dinner at 8 PM.", [])
        self.assertEqual(res["risk_category"], "Safe")
        self.assertFalse(res["scores_summary"]["incomplete_evidence"])


if __name__ == "__main__":
    unittest.main()