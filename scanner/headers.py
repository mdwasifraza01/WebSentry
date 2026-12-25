"""Module 1: HTTP Security Headers analysis."""

from __future__ import annotations

from typing import List
from urllib.parse import urlparse

import httpx

from scanner.models import Finding, FindingStatus, MappingType, Severity
from scanner.remediation import HEADER_REMEDIATIONS

SECURITY_HEADER_RULES = [
    {
        "name": "Content-Security-Policy",
        "severity": Severity.MEDIUM.value,
        "rationale": "Missing CSP removes a key defense-in-depth layer against XSS and content injection; exploitability still depends on whether an injection sink exists.",
        "impact": "Increases the blast radius of any XSS or unauthorized third-party script injection vulnerability.",
        "explanation": "Content-Security-Policy restricts which scripts, styles, objects, and frames a browser is allowed to load or execute.",
        "ref": "https://owasp.org/www-project-secure-headers/#content-security-policy",
    },
    {
        "name": "Strict-Transport-Security",
        "severity": Severity.MEDIUM.value,
        "rationale": "Rated Medium on HTTPS origins because missing HSTS enables SSL-stripping downgrade attacks on initial HTTP navigation; Informational on local HTTP labs.",
        "impact": "First-time visitors typing the domain without https:// may be downgraded to unencrypted HTTP on untrusted networks.",
        "explanation": "HSTS instructs browsers to always communicate over HTTPS for a specified max-age duration.",
        "ref": "https://owasp.org/www-project-secure-headers/#http-strict-transport-security",
    },
    {
        "name": "X-Frame-Options",
        "severity": Severity.LOW.value,
        "rationale": "Rated Low unless CSP frame-ancestors is also absent, as clickjacking requires user interaction against sensitive state-changing actions.",
        "impact": "Attack pages could embed this application in a hidden iframe to trick authenticated users into unintended clicks.",
        "explanation": "X-Frame-Options controls whether a browser may render the page inside <frame>, <iframe>, or <object> elements.",
        "ref": "https://owasp.org/www-project-secure-headers/#x-frame-options",
    },
    {
        "name": "X-Content-Type-Options",
        "severity": Severity.LOW.value,
        "rationale": "Rated Low because MIME-sniffing issues typically require uploaded or user-controlled files served with ambiguous types.",
        "impact": "Older or permissive browser behaviors could interpret non-executable files (e.g., text/plain) as executable scripts.",
        "explanation": "Setting X-Content-Type-Options: nosniff disables browser MIME-type sniffing.",
        "ref": "https://owasp.org/www-project-secure-headers/#x-content-type-options",
    },
    {
        "name": "Referrer-Policy",
        "severity": Severity.LOW.value,
        "rationale": "Rated Low since leakage depends on whether sensitive tokens, IDs, or paths appear in URLs.",
        "impact": "Full URLs (potentially containing session hints or search queries) could leak to external sites via the Referer header.",
        "explanation": "Referrer-Policy limits how much referrer URL information is shared when navigating to other origins.",
        "ref": "https://owasp.org/www-project-secure-headers/#referrer-policy",
    },
    {
        "name": "Permissions-Policy",
        "severity": Severity.INFO.value,
        "rationale": "Rated Informational/hardening because absence alone is not directly exploitable without an embedded script or iframe abuse scenario.",
        "impact": "Embedded third-party contexts are not explicitly blocked from requesting camera, microphone, or geolocation permissions.",
        "explanation": "Permissions-Policy allows applications to disable unneeded browser APIs and sensors.",
        "ref": "https://owasp.org/www-project-secure-headers/#permissions-policy",
    },
]


def _check_weak_value(header_name: str, value: str) -> str | None:
    """Return a warning message if a present header is weakly configured."""
    lower = value.lower()
    if header_name == "Content-Security-Policy":
        if "unsafe-inline" in lower or "unsafe-eval" in lower:
            return f"Header allows unsafe directive ({value})."
    elif header_name == "X-Content-Type-Options":
        if lower.strip() != "nosniff":
            return f"Expected 'nosniff', got '{value}'."
    elif header_name == "X-Frame-Options":
        if lower.strip() not in {"deny", "sameorigin"}:
            return f"Unexpected X-Frame-Options value '{value}'."
    elif header_name == "Strict-Transport-Security":
        if "max-age=" not in lower:
            return f"Missing max-age directive in '{value}'."
        try:
            part = lower.split("max-age=", 1)[1].split(";", 1)[0].strip()
            if int(part) < 15552000:  # < 180 days
                return f"HSTS max-age ({part}s) is shorter than 6 months (15552000s)."
        except ValueError:
            return f"Unparseable max-age value in '{value}'."
    return None


def scan_headers(response: httpx.Response, target_url: str) -> List[Finding]:
    """Analyze HTTP response headers for missing or weak security configurations."""
    findings: List[Finding] = []
    headers_lower = {k.lower(): v for k, v in response.headers.items()}
    is_https = urlparse(target_url).scheme.lower() == "https"
    csp_value = headers_lower.get("content-security-policy", "")
    has_frame_ancestors = "frame-ancestors" in csp_value.lower()

    for rule in SECURITY_HEADER_RULES:
        name = rule["name"]
        value = headers_lower.get(name.lower())
        rem = HEADER_REMEDIATIONS[name]

        if value is None:
            # Skip penalizing X-Frame-Options heavily if CSP frame-ancestors is already set
            if name == "X-Frame-Options" and has_frame_ancestors:
                continue

            severity = rule["severity"]
            rationale = rule["rationale"]
            if name == "Strict-Transport-Security" and not is_https:
                severity = Severity.INFO.value
                rationale = (
                    "Target uses HTTP rather than HTTPS; HSTS is ignored by browsers over plain HTTP "
                    "and should be enabled once TLS is deployed."
                )

            findings.append(
                Finding(
                    vulnerability=f"Missing {name} Header",
                    affected_url=target_url,
                    module="HTTP Security Headers",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    owasp_mapping_type=MappingType.DIRECT.value,
                    severity=severity,
                    severity_rationale=rationale,
                    status=FindingStatus.CONFIRMED.value,
                    evidence=f"Response status {response.status_code} did not include header '{name}'.",
                    technical_explanation=rule["explanation"],
                    business_impact=rule["impact"],
                    remediation=rem["summary"],
                    remediation_snippets={"nginx": rem["nginx"], "flask": rem["flask"]},
                    references=[rule["ref"]],
                )
            )
            continue

        weakness = _check_weak_value(name, value)
        if weakness:
            findings.append(
                Finding(
                    vulnerability=f"Weak {name} Configuration",
                    affected_url=target_url,
                    module="HTTP Security Headers",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    owasp_mapping_type=MappingType.DIRECT.value,
                    severity=Severity.LOW.value,
                    severity_rationale="Header is present but weakened, reducing its defensive effectiveness.",
                    status=FindingStatus.CONFIRMED.value,
                    evidence=f"{name}: {value} — {weakness}",
                    technical_explanation=rule["explanation"],
                    business_impact=rule["impact"],
                    remediation=rem["summary"],
                    remediation_snippets={"nginx": rem["nginx"], "flask": rem["flask"]},
                    references=[rule["ref"]],
                )
            )

    return findings
