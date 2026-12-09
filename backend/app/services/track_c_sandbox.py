import asyncio
import ipaddress
import json
import logging
import shutil
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
from weakref import WeakKeyDictionary

from app.core.config import get_settings
from app.services.track_c_preflight import URLPreflightValidator

MAX_STDOUT_BYTES = 1_048_576  # 1 MB hard cap
MAX_STDERR_BYTES = 65_536     # 64 KB cap
CLEANUP_TIMEOUT_SECONDS = 5.0

logger = logging.getLogger("scamshield.track_c")

ALLOWED_SCHEMES = {"http", "https"}
MAX_URL_LENGTH = 2048
INTERNAL_HOST_SUFFIXES = (".localhost", ".local", ".internal")

# Canonical Track C outcome statuses
STATUS_COMPLETED = "completed"
STATUS_BLOCKED = "blocked"
STATUS_TIMEOUT = "timeout"
STATUS_UNAVAILABLE = "unavailable"
STATUS_ERROR = "error"
STATUS_SKIPPED = "skipped"


def validate_url_structure(url: str) -> Dict[str, Any]:
    """
    Host-side URL validation WITHOUT DNS resolution.
    Prevents host DNS leakage; proxy container handles all DNS + IP pinning.
    """
    if not url or not isinstance(url, str):
        return {"allowed": False, "reason": "Empty or invalid URL", "normalized_url": None, "hostname": None}

    cleaned = url.strip()
    if len(cleaned) > MAX_URL_LENGTH or any(ch.isspace() for ch in cleaned):
        return {"allowed": False, "reason": "URL exceeds max length or contains whitespace", "normalized_url": None, "hostname": None}

    try:
        parsed = urlparse(cleaned)
    except Exception as exc:
        return {"allowed": False, "reason": f"Malformed URL: {exc}", "normalized_url": None, "hostname": None}

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        return {"allowed": False, "reason": f"Disallowed URL scheme: {scheme or 'none'}", "normalized_url": None, "hostname": None}

    hostname = parsed.hostname
    if not hostname:
        return {"allowed": False, "reason": "Missing hostname in URL", "normalized_url": None, "hostname": None}

    hostname = hostname.lower().rstrip(".")
    if not hostname:
        return {"allowed": False, "reason": "Empty hostname after normalization", "normalized_url": None, "hostname": None}

    # Block obvious internal hostnames without issuing DNS queries
    if hostname == "localhost" or hostname.endswith(INTERNAL_HOST_SUFFIXES):
        return {"allowed": False, "reason": f"Internal hostname blocked: {hostname}", "normalized_url": None, "hostname": hostname}

    # Catch raw IP literals (e.g. 169.254.169.254, 10.0.0.1, [::1]) without DNS
    try:
        ipaddress.ip_address(hostname)
        if not URLPreflightValidator._is_ip_safe(hostname):
            return {"allowed": False, "reason": f"Unsafe IP literal blocked: {hostname}", "normalized_url": None, "hostname": hostname}
    except ValueError:
        pass  # Regular domain name — DNS check stays inside Docker proxy only

    try:
        port_str = f":{parsed.port}" if parsed.port else ""
    except ValueError:
        return {"allowed": False, "reason": "Malformed port in URL", "normalized_url": None, "hostname": hostname}

    # Reconstruct normalized URL without embedded credentials (user:pass@)
    normalized_url = f"{scheme}://{hostname}{port_str}{parsed.path}"
    if parsed.query:
        normalized_url += f"?{parsed.query}"

    return {"allowed": True, "reason": "URL structure valid", "normalized_url": normalized_url, "hostname": hostname}


def _classify_browser_error(
    error_text: Optional[str],
    status_code: Optional[int] = None,
    title: Optional[str] = None,
) -> str:
    """Map browser/proxy failures cleanly to blocked, unavailable, timeout, or error."""
    err = (error_text or "").lower()
    page_title = (title or "").lower()

    if "err_proxy_connection_failed" in err:
        return STATUS_UNAVAILABLE
    if "timeout" in err or "err_timed_out" in err:
        return STATUS_TIMEOUT
    if (
        "502 bad gateway" in page_title
        or "unsafe ip" in err
        or "err_tunnel_connection_failed" in err
        or "err_address_unreachable" in err
        or "err_blocked_by_orb" in err
        or "err_blocked_by_client" in err
        or (status_code == 502 and "bad gateway" in page_title)
    ):
        return STATUS_BLOCKED
    return STATUS_ERROR


def _build_sandbox_result(
    sandbox_status: str,
    dom_signals: Optional[Dict[str, Any]] = None,
    screenshot_base64: Optional[str] = None,
    final_redirect_url: Optional[str] = None,
    error: Optional[str] = None,
    urls_inspected: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Return a consistent Track C payload contract."""
    return {
        "sandbox_status": sandbox_status,
        "risk_weight": 0,
        "dom_signals": dom_signals or {},
        "screenshot_base64": screenshot_base64,
        "final_redirect_url": final_redirect_url,
        "error": error,
        "urls_inspected": urls_inspected or [],
        "api_queried": False,
    }

async def _read_bounded(stream: Optional[asyncio.StreamReader], max_bytes: int) -> bytes:
    """Read subprocess stream incrementally up to max_bytes to prevent memory DoS."""
    if stream is None:
        return b""
    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = await stream.read(65_536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"Sandbox output exceeded {max_bytes} byte limit")
        chunks.append(chunk)
    return b"".join(chunks)


class LocalDockerProvider:
    """Zero-AWS local Docker runner for ephemeral Track C browser containers."""

    _semaphores: WeakKeyDictionary = WeakKeyDictionary()

    @classmethod
    def _get_semaphore(cls) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        sem = cls._semaphores.get(loop)
        if sem is None:
            settings = get_settings()
            limit = max(1, int(settings.TRACK_C_MAX_CONCURRENT_SCANS))
            sem = asyncio.Semaphore(limit)
            cls._semaphores[loop] = sem
        return sem

    @staticmethod
    def _generate_container_name() -> str:
        return f"scamshield-browser-{uuid.uuid4().hex[:12]}"

    @staticmethod
    async def _force_cleanup(container_name: str) -> None:
        """Forcibly remove a container on timeout/cancellation; bounded to 5s."""
        if not shutil.which("docker"):
            return
        try:
            proc = await asyncio.create_subprocess_exec(
                "docker", "rm", "-f", container_name,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.wait(), timeout=CLEANUP_TIMEOUT_SECONDS)
        except Exception as exc:
            logger.debug("Cleanup for %s ignored error: %s", container_name, exc)

    @classmethod
    def _build_docker_cmd(cls, container_name: str, normalized_url: str, browser_timeout_sec: int) -> List[str]:
        settings = get_settings()
        cmd = [
            "docker", "run", "--rm",
            "--name", container_name,
            "--network", settings.TRACK_C_DOCKER_NETWORK,
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true",
            "--cpus", str(settings.TRACK_C_CONTAINER_CPUS),
            "--memory", str(settings.TRACK_C_CONTAINER_MEMORY),
            "--pids-limit", str(settings.TRACK_C_CONTAINER_PIDS_LIMIT),
            "-e", f"PROXY_SERVER={settings.TRACK_C_PROXY_SERVER}",
            settings.TRACK_C_DOCKER_IMAGE,
            "--url", normalized_url,
            "--timeout", str(browser_timeout_sec),
            "--format", "json",
        ]
        if settings.TRACK_C_SCREENSHOT_ENABLED:
            cmd.append("--include-screenshot")
        return cmd

    @classmethod
    async def scan_url(cls, raw_url: str) -> Dict[str, Any]:
        """Validate structure, enforce concurrency cap, run ephemeral container, and normalize result."""
        validation = validate_url_structure(raw_url)
        if not validation["allowed"]:
            return {
                "url": raw_url,
                "sandbox_status": STATUS_BLOCKED,
                "dom_signals": {},
                "screenshot_base64": None,
                "final_redirect_url": None,
                "error": validation["reason"],
            }

        normalized_url = validation["normalized_url"]
        if not shutil.which("docker"):
            return {
                "url": normalized_url,
                "sandbox_status": STATUS_UNAVAILABLE,
                "dom_signals": {},
                "screenshot_base64": None,
                "final_redirect_url": None,
                "error": "Docker CLI not found in PATH",
            }

        settings = get_settings()
        total_timeout = max(15, int(settings.SANDBOX_TIMEOUT_SECONDS))
        browser_timeout = max(5, total_timeout - 12)
        container_name = cls._generate_container_name()
        cmd = cls._build_docker_cmd(container_name, normalized_url, browser_timeout)

        proc: Optional[asyncio.subprocess.Process] = None
        needs_force_cleanup = False

        async with cls._get_semaphore():
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )

                async def _collect():
                    stdout_task = asyncio.create_task(_read_bounded(proc.stdout, MAX_STDOUT_BYTES))
                    stderr_task = asyncio.create_task(_read_bounded(proc.stderr, MAX_STDERR_BYTES))
                    out_bytes, err_bytes = await asyncio.gather(stdout_task, stderr_task)
                    rc = await proc.wait()
                    return rc, out_bytes, err_bytes

                rc, out_bytes, err_bytes = await asyncio.wait_for(_collect(), timeout=total_timeout)
                stdout_text = out_bytes.decode("utf-8", errors="replace").strip()
                stderr_text = err_bytes.decode("utf-8", errors="replace").strip()

                payload: Optional[Dict[str, Any]] = None
                if stdout_text:
                    try:
                        payload = json.loads(stdout_text)
                    except json.JSONDecodeError:
                        payload = None

                if isinstance(payload, dict):
                    dom_signals = payload.get("dom_signals") or {}
                    final_url = payload.get("final_url")
                    status_code = payload.get("status_code")
                    title = payload.get("title")
                    scan_err = payload.get("error")

                    if payload.get("success") and not (status_code == 502 and "bad gateway" in (title or "").lower()):
                        # Flag cross-domain redirects in dom_signals for downstream scoring
                        if final_url:
                            final_host = (urlparse(final_url).hostname or "").lower().rstrip(".")
                            orig_host = (validation["hostname"] or "").lower()
                            if final_host and orig_host and final_host != orig_host:
                                dom_signals["redirected_cross_domain"] = True
                        return {
                            "url": normalized_url,
                            "sandbox_status": STATUS_COMPLETED,
                            "dom_signals": dom_signals,
                            "screenshot_base64": payload.get("screenshot_base64"),
                            "final_redirect_url": final_url,
                            "error": None,
                        }

                    mapped = _classify_browser_error(scan_err, status_code=status_code, title=title)
                    return {
                        "url": normalized_url,
                        "sandbox_status": mapped,
                        "dom_signals": {},
                        "screenshot_base64": None,
                        "final_redirect_url": final_url,
                        "error": scan_err or f"Browser exited with code {rc} (status={status_code})",
                    }

                # No valid JSON from browser — check for Docker/infrastructure unavailability
                err_lower = stderr_text.lower()
                if any(tok in err_lower for tok in (
                    "cannot connect to the docker daemon",
                    "error during connect",
                    "no such image",
                    "unable to find image",
                    "network",
                    "permission denied",
                )):
                    return {
                        "url": normalized_url,
                        "sandbox_status": STATUS_UNAVAILABLE,
                        "dom_signals": {},
                        "screenshot_base64": None,
                        "final_redirect_url": None,
                        "error": stderr_text[:300] or "Docker sandbox infrastructure unavailable",
                    }

                return {
                    "url": normalized_url,
                    "sandbox_status": STATUS_ERROR,
                    "dom_signals": {},
                    "screenshot_base64": None,
                    "final_redirect_url": None,
                    "error": stderr_text[:300] or f"Invalid sandbox output (exit={rc})",
                }

            except asyncio.TimeoutError:
                needs_force_cleanup = True
                logger.warning("Docker sandbox timed out (> %ss) for container %s", total_timeout, container_name)
                return {
                    "url": normalized_url,
                    "sandbox_status": STATUS_TIMEOUT,
                    "dom_signals": {},
                    "screenshot_base64": None,
                    "final_redirect_url": None,
                    "error": f"Sandbox execution timed out after {total_timeout}s",
                }
            except asyncio.CancelledError:
                needs_force_cleanup = True
                logger.warning("Docker sandbox cancelled for container %s; cleaning up.", container_name)
                raise
            except ValueError as ve:
                needs_force_cleanup = True
                return {
                    "url": normalized_url,
                    "sandbox_status": STATUS_ERROR,
                    "dom_signals": {},
                    "screenshot_base64": None,
                    "final_redirect_url": None,
                    "error": str(ve),
                }
            except FileNotFoundError:
                return {
                    "url": normalized_url,
                    "sandbox_status": STATUS_UNAVAILABLE,
                    "dom_signals": {},
                    "screenshot_base64": None,
                    "final_redirect_url": None,
                    "error": "Docker executable not available",
                }
            except Exception as exc:
                needs_force_cleanup = True
                logger.error("Unexpected LocalDockerProvider error: %s", exc)
                return {
                    "url": normalized_url,
                    "sandbox_status": STATUS_ERROR,
                    "dom_signals": {},
                    "screenshot_base64": None,
                    "final_redirect_url": None,
                    "error": f"Unexpected sandbox error: {exc}",
                }
            finally:
                if proc is not None and proc.returncode is None:
                    needs_force_cleanup = True
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                if needs_force_cleanup:
                    await asyncio.shield(cls._force_cleanup(container_name))


class TrackCSandbox:
    @classmethod
    async def analyze(cls, urls: List[str]) -> Dict[str, Any]:
        """Inspect up to TRACK_C_MAX_URLS_PER_SCAN unique URLs using LocalDockerProvider."""
        if not urls:
            return _build_sandbox_result(STATUS_SKIPPED)

        settings = get_settings()
        max_urls = max(1, int(settings.TRACK_C_MAX_URLS_PER_SCAN))
        unique_urls = list(dict.fromkeys(urls))[:max_urls]

        per_url_results = await asyncio.gather(
            *(LocalDockerProvider.scan_url(u) for u in unique_urls)
        )

        # Merge DOM signals across all completed scans
        completed = [r for r in per_url_results if r["sandbox_status"] == STATUS_COMPLETED]
        merged_dom: Dict[str, Any] = {}
        if completed:
            bool_keys = ("has_auth_inputs", "has_payment_forms", "has_autocomplete_off", "meta_refresh_detected", "redirected_cross_domain")
            sum_keys = (
                "password_input_count", "text_input_count", "form_count",
                "form_actions_external", "iframe_count", "iframe_cross_origin",
                "script_tag_count", "external_script_count",
            )
            for k in bool_keys:
                merged_dom[k] = any(bool(r["dom_signals"].get(k)) for r in completed)
            for k in sum_keys:
                merged_dom[k] = sum(int(r["dom_signals"].get(k, 0)) for r in completed)
            merged_dom["visible_text_length"] = max(int(r["dom_signals"].get("visible_text_length", 0)) for r in completed)

        # Priority-based aggregate status (never let a clean URL hide a blocked/suspicious one)
        statuses = {r["sandbox_status"] for r in per_url_results}
        has_suspicious_dom = bool(
            merged_dom.get("has_payment_forms")
            or (
                merged_dom.get("has_auth_inputs")
                and (
                    merged_dom.get("form_actions_external", 0) > 0
                    or merged_dom.get("iframe_cross_origin", 0) > 0
                    or merged_dom.get("has_autocomplete_off")
                    or merged_dom.get("redirected_cross_domain")
                )
            )
        )

        if completed and has_suspicious_dom:
            overall_status = STATUS_COMPLETED
        elif STATUS_BLOCKED in statuses:
            overall_status = STATUS_BLOCKED
        elif completed:
            overall_status = STATUS_COMPLETED
        elif STATUS_TIMEOUT in statuses:
            overall_status = STATUS_TIMEOUT
        elif STATUS_ERROR in statuses:
            overall_status = STATUS_ERROR
        elif STATUS_UNAVAILABLE in statuses:
            overall_status = STATUS_UNAVAILABLE
        else:
            overall_status = STATUS_SKIPPED

        first_screenshot = next((r["screenshot_base64"] for r in completed if r.get("screenshot_base64")), None)
        first_final_url = next((r["final_redirect_url"] for r in per_url_results if r.get("final_redirect_url")), None)
        errors = [f"{r['url']}: {r['error']}" for r in per_url_results if r.get("error")]

        return _build_sandbox_result(
            sandbox_status=overall_status,
            dom_signals=merged_dom,
            screenshot_base64=first_screenshot,
            final_redirect_url=first_final_url,
            error="; ".join(errors) if errors else None,
            urls_inspected=per_url_results,
        )

