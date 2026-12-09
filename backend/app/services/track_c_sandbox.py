import ipaddress
import logging
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from app.core.config import get_settings
from app.services.track_c_preflight import URLPreflightValidator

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


class TrackCSandbox:
    @classmethod
    async def analyze(cls, urls: List[str]) -> Dict[str, Any]:
        """Temporary stub until LocalDockerProvider is added in Step 3B."""
        if not urls:
            return _build_sandbox_result(STATUS_SKIPPED)
        return _build_sandbox_result(STATUS_UNAVAILABLE, error="LocalDockerProvider pending Step 3B")