"""Scanner engine orchestrating all WebSentry modules safely."""

from __future__ import annotations

import logging
from typing import Callable, Optional
from urllib.parse import urlparse

from config.settings import LOCAL_HOSTNAMES, ScanConfig
from scanner.api_security import scan_api_security
from scanner.cookies import scan_cookies
from scanner.headers import scan_headers
from scanner.http_client import SafeHTTPClient
from scanner.models import ScanResult
from scanner.sensitive_paths import scan_sensitive_paths
from scanner.xss_redirect import scan_xss_and_redirects

logger = logging.getLogger("websentry.engine")


def validate_target_url(raw_url: str) -> str:
    """Validate and normalize an HTTP/HTTPS target URL."""
    url = raw_url.strip()
    parsed = urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Target URL must start with http:// or https://")
    if not parsed.hostname:
        raise ValueError("Target URL must include a valid hostname.")
    return url


def is_local_target(url: str) -> bool:
    """Return True if the target hostname is localhost or loopback."""
    hostname = (urlparse(url).hostname or "").lower()
    return hostname in LOCAL_HOSTNAMES


def run_scan(
    config: ScanConfig,
    progress_callback: Optional[Callable[[str], None]] = None,
) -> ScanResult:
    """Execute all configured WebSentry modules against an authorized target."""
    if not config.authorized:
        raise PermissionError(
            "Explicit authorization confirmation is required before running WebSentry."
        )

    validated_url = validate_target_url(config.target_url)
    config.target_url = validated_url
    result = ScanResult(target_url=validated_url, safe_mode=config.safe_mode)

    def notify(msg: str) -> None:
        logger.info(msg)
        if progress_callback:
            progress_callback(msg)

    with SafeHTTPClient(config) as client:
        notify(f"Connecting to {validated_url} (safe_mode={config.safe_mode})...")
        try:
            root_resp = client.get(validated_url)
        except Exception as exc:
            err = f"Failed to reach target URL: {exc}"
            logger.error(err)
            result.errors.append(err)
            result.requests_sent = client.requests_sent
            result.finalize()
            return result

        # Module 1: HTTP Security Headers
        notify("[1/5] Checking HTTP security headers...")
        result.modules_executed.append("HTTP Security Headers")
        result.findings.extend(scan_headers(root_resp, validated_url))

        # Module 2: Cookie Security Analysis
        notify("[2/5] Analyzing cookie security attributes...")
        result.modules_executed.append("Cookie Security")
        result.findings.extend(scan_cookies(root_resp, validated_url))

        # Module 3: Sensitive File and Path Exposure
        notify("[3/5] Running safe sensitive path exposure checks...")
        result.modules_executed.append("Sensitive Paths")
        result.findings.extend(scan_sensitive_paths(client, config))

        # Module 4: Reflected Input & Open Redirect Indicators
        notify("[4/5] Running non-destructive reflection & redirect checks...")
        result.modules_executed.append("XSS & Open Redirect")
        result.findings.extend(scan_xss_and_redirects(client, config))

        # Module 5: REST API Security & CORS
        notify("[5/5] Auditing REST API endpoints and CORS posture...")
        result.modules_executed.append("API Security & CORS")
        result.findings.extend(scan_api_security(client, config))

        result.requests_sent = client.requests_sent

    result.finalize()
    notify(
        f"Scan complete: {len(result.findings)} finding(s) across {result.requests_sent} request(s)."
    )
    return result
