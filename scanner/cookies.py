"""Module 2: Cookie Security Analysis (HttpOnly, Secure, SameSite)."""

from __future__ import annotations

from typing import List
from urllib.parse import urlparse

import httpx

from scanner.models import Finding, FindingStatus, MappingType, Severity
from scanner.remediation import COOKIE_REMEDIATION

SESSION_NAME_HINTS = ("session", "sess", "sid", "auth", "token", "jwt", "csrf", "id")


def _parse_set_cookie_attrs(raw_header: str) -> tuple[str, dict[str, str | bool]]:
    """Parse cookie name and lowercase attributes without exposing secret values."""
    parts = [p.strip() for p in raw_header.split(";") if p.strip()]
    name_val = parts[0] if parts else "unknown"
    cookie_name = name_val.split("=", 1)[0].strip() if "=" in name_val else name_val
    attrs: dict[str, str | bool] = {}
    for attr in parts[1:]:
        if "=" in attr:
            k, v = attr.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
        else:
            attrs[attr.strip().lower()] = True
    return cookie_name, attrs


def scan_cookies(response: httpx.Response, target_url: str) -> List[Finding]:
    """Inspect Set-Cookie headers for missing HttpOnly, Secure, and SameSite flags."""
    findings: List[Finding] = []
    raw_cookies = response.headers.get_list("set-cookie")
    if not raw_cookies:
        return findings

    is_https = urlparse(target_url).scheme.lower() == "https"

    for raw in raw_cookies:
        name, attrs = _parse_set_cookie_attrs(raw)
        is_session_like = any(hint in name.lower() for hint in SESSION_NAME_HINTS)

        missing: List[str] = []
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        if "secure" not in attrs:
            missing.append("Secure")
        samesite = attrs.get("samesite")
        if not samesite:
            missing.append("SameSite")
        elif isinstance(samesite, str) and samesite.lower() == "none" and "secure" not in attrs:
            missing.append("Secure (required when SameSite=None)")

        if not missing:
            continue

        # Explain severity carefully based on cookie sensitivity and transport scheme
        if is_session_like and ("HttpOnly" in missing or "Secure" in missing):
            severity = Severity.MEDIUM.value
            rationale = (
                f"Cookie '{name}' appears session- or auth-related and lacks {', '.join(missing)}. "
                "Exposure risk rises materially if combined with XSS or non-TLS transport."
            )
        elif not is_https and missing == ["Secure"]:
            severity = Severity.LOW.value
            rationale = "Target uses plain HTTP; Secure flag is required once HTTPS is enforced."
        else:
            severity = Severity.LOW.value
            rationale = f"Cookie '{name}' lacks recommended hardening attribute(s): {', '.join(missing)}."

        # Redact cookie value in evidence so we never store secrets in reports
        redacted_evidence = f"Set-Cookie: {name}=<redacted>; missing [{', '.join(missing)}]"

        impacts = []
        if "HttpOnly" in missing:
            impacts.append("without HttpOnly, client-side scripts (if XSS occurs) can read the cookie via document.cookie")
        if any(m.startswith("Secure") for m in missing):
            impacts.append("without Secure, the browser may transmit the cookie over unencrypted HTTP")
        if "SameSite" in missing:
            impacts.append("without SameSite, the cookie is sent on cross-site requests, increasing CSRF exposure")

        findings.append(
            Finding(
                vulnerability=f"Insecure Cookie Configuration ({name})",
                affected_url=target_url,
                module="Cookie Security",
                owasp_category="A07:2021 - Identification and Authentication Failures",
                owasp_mapping_type=MappingType.RELATED.value,
                severity=severity,
                severity_rationale=rationale,
                status=FindingStatus.CONFIRMED.value,
                evidence=redacted_evidence,
                technical_explanation="; ".join(impacts).capitalize() + ".",
                business_impact=(
                    "Could lead to session hijacking, unauthorized account actions (CSRF), "
                    "or accidental exposure of session identifiers over untrusted networks."
                ),
                remediation=(
                    f"Set {', '.join(missing)} attributes on cookie '{name}' and enforce HTTPS."
                ),
                remediation_snippets=COOKIE_REMEDIATION,
                references=[
                    "https://owasp.org/www-community/controls/SecureCookieAttribute",
                    "https://owasp.org/www-community/HttpOnly",
                    "https://owasp.org/www-community/SameSite",
                ],
            )
        )

    return findings
