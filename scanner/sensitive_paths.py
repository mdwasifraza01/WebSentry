"""Module 3: Safe Sensitive File and Path Exposure checks.

Never downloads or stores sensitive file contents. Uses HEAD/header-only streaming,
status codes, Content-Type headers, and a randomized non-existent baseline path to
reduce false positives from custom 404 pages and SPA catch-all routes.
"""

from __future__ import annotations

import uuid
from typing import List
from urllib.parse import urljoin

from config.settings import ScanConfig
from scanner.http_client import SafeHTTPClient
from scanner.models import Finding, FindingStatus, MappingType, Severity
from scanner.remediation import SENSITIVE_PATH_REMEDIATION

PATH_METADATA = {
    "/.env": {
        "severity": Severity.HIGH.value,
        "rationale": "Environment files frequently contain secrets, database credentials, and API keys.",
        "expected_types": ("text/plain", "application/octet-stream", "env"),
        "owasp": "A01:2021 - Broken Access Control",
    },
    "/.git/config": {
        "severity": Severity.HIGH.value,
        "rationale": "Exposed Git metadata can reveal repository structure, internal remotes, or enable source recovery.",
        "expected_types": ("text/plain", "application/octet-stream"),
        "owasp": "A01:2021 - Broken Access Control",
    },
    "/backup": {
        "severity": Severity.MEDIUM.value,
        "rationale": "Accessible backup endpoints may expose archives or legacy code; content type and auth must be verified manually.",
        "expected_types": ("application/zip", "application/gzip", "application/x-tar", "application/octet-stream", "text/html"),
        "owasp": "A05:2021 - Security Misconfiguration",
    },
    "/swagger.json": {
        "severity": Severity.LOW.value,
        "rationale": "Public API schemas aid reconnaissance by listing endpoints and parameters, though exposure alone may be intentional.",
        "expected_types": ("application/json",),
        "owasp": "A05:2021 - Security Misconfiguration",
    },
    "/openapi.json": {
        "severity": Severity.LOW.value,
        "rationale": "Public OpenAPI definitions disclose internal route structure and schemas; assess whether docs are meant to be public.",
        "expected_types": ("application/json",),
        "owasp": "A05:2021 - Security Misconfiguration",
    },
    "/robots.txt": {
        "severity": Severity.INFO.value,
        "rationale": "robots.txt is normally public, but entries can inadvertently highlight hidden admin or internal paths.",
        "expected_types": ("text/plain",),
        "owasp": "A05:2021 - Security Misconfiguration",
    },
}


def scan_sensitive_paths(client: SafeHTTPClient, config: ScanConfig) -> List[Finding]:
    """Safely probe common sensitive paths while filtering out custom 404 false positives."""
    findings: List[Finding] = []
    base_url = config.target_url.rstrip("/") + "/"

    # Probe a random non-existent path to detect soft-404 / SPA catch-all responses
    nonce_path = f"websentry-nonexistent-{uuid.uuid4().hex[:12]}"
    baseline_status = None
    baseline_type = ""
    baseline_length = ""
    try:
        baseline_resp = client.get(
            urljoin(base_url, nonce_path),
            follow_same_origin=False,
            stream_headers_only=True,
        )
        baseline_status = baseline_resp.status_code
        baseline_type = baseline_resp.headers.get("content-type", "").split(";")[0].lower()
        baseline_length = baseline_resp.headers.get("content-length", "")
    except Exception:
        pass

    for path in config.sensitive_paths:
        url = urljoin(base_url, path.lstrip("/"))
        meta = PATH_METADATA.get(
            path,
            {
                "severity": Severity.MEDIUM.value,
                "rationale": "Unexpectedly accessible sensitive path indicator.",
                "expected_types": ("text/plain", "application/json", "application/octet-stream"),
                "owasp": "A05:2021 - Security Misconfiguration",
            },
        )

        try:
            resp = client.head(url, follow_same_origin=False)
            # Fall back to header-only GET if server rejects HEAD
            if resp.status_code in {405, 501}:
                resp = client.get(url, follow_same_origin=False, stream_headers_only=True)
        except Exception:
            continue

        content_type = resp.headers.get("content-type", "").split(";")[0].lower()
        content_length = resp.headers.get("content-length", "")

        # Ignore missing, denied, or redirected responses
        if resp.status_code in {401, 403, 404, 405, 410, 500, 502, 503}:
            continue
        if resp.status_code in {301, 302, 303, 307, 308}:
            continue

        if resp.status_code == 200:
            # Soft-404 / SPA catch-all filter: compare against random baseline path
            if (
                baseline_status == 200
                and content_type == baseline_type
                and (not baseline_length or content_length == baseline_length)
            ):
                continue

            # For high-risk dotfiles, HTML responses are often custom error pages or login shells
            is_expected_type = any(t in content_type for t in meta["expected_types"])
            if path in {"/.env", "/.git/config"} and "text/html" in content_type:
                status = FindingStatus.INCONCLUSIVE.value
                severity = Severity.INFO.value
                evidence = (
                    f"HTTP 200 with Content-Type '{content_type or 'unknown'}' (likely custom 404/HTML page, "
                    "not a raw config file). Content was intentionally NOT downloaded."
                )
            elif is_expected_type or path == "/robots.txt":
                status = FindingStatus.POTENTIAL.value if path != "/robots.txt" else FindingStatus.INFO.value
                severity = meta["severity"]
                evidence = (
                    f"HTTP {resp.status_code}, Content-Type: '{content_type or 'unknown'}', "
                    f"Content-Length: {content_length or 'unspecified'}. Content was NOT downloaded."
                )
            else:
                status = FindingStatus.INCONCLUSIVE.value
                severity = Severity.INFO.value
                evidence = (
                    f"HTTP 200 with unexpected Content-Type '{content_type or 'unknown'}'. "
                    "Verify manually; content was NOT downloaded."
                )

            findings.append(
                Finding(
                    vulnerability=f"Potential Sensitive Path Exposure ({path})",
                    affected_url=url,
                    module="Sensitive Paths",
                    owasp_category=meta["owasp"],
                    owasp_mapping_type=MappingType.DIRECT.value if path in {"/.env", "/.git/config"} else MappingType.RELATED.value,
                    severity=severity,
                    severity_rationale=meta["rationale"],
                    status=status,
                    evidence=evidence,
                    technical_explanation=(
                        f"Safe indicator check detected HTTP 200 for '{path}' after baseline soft-404 comparison. "
                        "WebSentry intentionally avoids downloading file contents to prevent accidental secret exposure."
                    ),
                    business_impact=(
                        "If genuinely exposed, this file may leak credentials, source metadata, or internal API architecture."
                    ),
                    remediation=(
                        f"Restrict public access to '{path}' at the web server/reverse proxy layer and verify "
                        "secrets are stored outside the web root."
                    ),
                    remediation_snippets=SENSITIVE_PATH_REMEDIATION,
                    references=[
                        "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
                        "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
                    ],
                )
            )

    return findings
