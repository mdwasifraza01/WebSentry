"""Module 4: Non-destructive Reflected Input & Open Redirect Indicator checks.

Uses only harmless alphanumeric markers (no JavaScript, no executable XSS payloads,
no cookie theft) and an RFC 2606 .invalid redirect marker. Clearly distinguishes
Confirmed Vulnerability, Potential Vulnerability, and Inconclusive results.
"""

from __future__ import annotations

import uuid
from typing import List
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from config.settings import REDIRECT_PARAMS, REFLECTION_PARAMS, SAFE_REDIRECT_MARKER, ScanConfig
from scanner.http_client import SafeHTTPClient
from scanner.models import Finding, FindingStatus, MappingType, Severity
from scanner.remediation import OPEN_REDIRECT_REMEDIATION, XSS_REMEDIATION


def _classify_html_reflection(html_body: str, marker: str, attr_probe: str | None = None) -> tuple[str, str]:
    """Classify where a harmless marker reflects inside parsed HTML."""
    soup = BeautifulSoup(html_body, "html.parser")

    # Check whether marker appears inside script/style/text/attribute contexts
    for script in soup.find_all("script"):
        if script.string and marker in script.string:
            return (
                FindingStatus.POTENTIAL.value,
                "Harmless marker reflected inside a <script> block. Verify strict JS-context encoding.",
            )

    for tag in soup.find_all(True):
        for attr_name, attr_val in tag.attrs.items():
            val_str = " ".join(attr_val) if isinstance(attr_val, list) else str(attr_val)
            if marker in val_str:
                return (
                    FindingStatus.POTENTIAL.value,
                    f"Harmless marker reflected inside HTML attribute '{attr_name}' of <{tag.name}>.",
                )

    # Check if an inert angle-bracket encoding probe is NOT HTML-escaped
    if attr_probe and attr_probe in html_body:
        return (
            FindingStatus.POTENTIAL.value,
            "Inert marker containing harmless quote/delimiter characters appeared unencoded in HTML response.",
        )

    return (
        FindingStatus.INCONCLUSIVE.value,
        "Harmless alphanumeric marker reflected in HTML body text. Auto-escaping may still be active; manual verification needed.",
    )


def scan_xss_and_redirects(client: SafeHTTPClient, config: ScanConfig) -> List[Finding]:
    """Run controlled, non-destructive reflection and open redirect indicator checks."""
    findings: List[Finding] = []
    base_url = config.target_url
    token = uuid.uuid4().hex[:10]
    benign_marker = f"wsprobe{token}"
    # Benign punctuation-only encoding indicator (zero executable markup or JS)
    encoding_probe = f"{benign_marker}\"test'mark"

    # 1. Reflected input indicator checks
    for param in REFLECTION_PARAMS:
        try:
            resp = client.get(base_url, params={param: benign_marker})
        except Exception:
            continue

        content_type = resp.headers.get("content-type", "").lower()
        if "text/html" not in content_type or benign_marker not in resp.text:
            continue

        # Follow up with a harmless quote-delimiter probe to test output encoding behavior
        raw_probe_seen = False
        try:
            probe_resp = client.get(base_url, params={param: encoding_probe})
            if encoding_probe in probe_resp.text:
                raw_probe_seen = True
        except Exception:
            pass

        status, context_note = _classify_html_reflection(
            resp.text,
            benign_marker,
            attr_probe=encoding_probe if raw_probe_seen else None,
        )

        severity = Severity.MEDIUM.value if status == FindingStatus.POTENTIAL.value else Severity.INFO.value
        rationale = (
            "Input reflected without clear context-aware encoding indicator; manual confirmation required "
            "because WebSentry intentionally does not execute JavaScript payloads."
            if status == FindingStatus.POTENTIAL.value
            else "Alphanumeric reflection alone is common in search bars and does not prove XSS."
        )

        findings.append(
            Finding(
                vulnerability=f"Reflected Input Indicator (param: {param})",
                affected_url=f"{base_url}?{param}=<marker>",
                module="XSS & Open Redirect",
                owasp_category="A03:2021 - Injection",
                owasp_mapping_type=MappingType.DIRECT.value,
                severity=severity,
                severity_rationale=rationale,
                status=status,
                evidence=f"Query parameter '{param}' reflected harmless marker '{benign_marker}'. {context_note}",
                technical_explanation=(
                    "When untrusted query parameters are rendered back into HTML without context-aware "
                    "output encoding, applications may be susceptible to Reflected Cross-Site Scripting (XSS)."
                ),
                business_impact=(
                    "Confirmed XSS can allow attackers to execute arbitrary actions in a victim's browser "
                    "session or steal non-HttpOnly data."
                ),
                remediation=(
                    "Use template auto-escaping (e.g., Jinja2 without |safe), apply context-aware output encoding, "
                    "and enforce a strict Content-Security-Policy."
                ),
                remediation_snippets=XSS_REMEDIATION,
                references=[
                    "https://owasp.org/Top10/A03_2021-Injection/",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
                ],
            )
        )
        # Report first reflected parameter per endpoint to reduce noise on safe probes
        break

    # 2. Open redirect indicator checks (never follows external redirect)
    for param in REDIRECT_PARAMS:
        try:
            resp = client.get(
                base_url,
                params={param: SAFE_REDIRECT_MARKER},
                follow_same_origin=False,
            )
        except Exception:
            continue

        if resp.status_code not in {301, 302, 303, 307, 308}:
            continue

        location = resp.headers.get("location", "")
        parsed_loc = urlparse(location)
        if parsed_loc.hostname == "example.invalid":
            findings.append(
                Finding(
                    vulnerability=f"Open Redirect Indicator (param: {param})",
                    affected_url=f"{base_url}?{param}=<external-marker>",
                    module="XSS & Open Redirect",
                    owasp_category="A01:2021 - Broken Access Control",
                    owasp_mapping_type=MappingType.RELATED.value,
                    severity=Severity.MEDIUM.value,
                    severity_rationale=(
                        "Server redirected directly to an external non-routable test origin (example.invalid) "
                        "without allowlist validation."
                    ),
                    status=FindingStatus.CONFIRMED.value,
                    evidence=(
                        f"HTTP {resp.status_code} Location header pointed to '{location}' "
                        f"when '{param}' was set to safe marker."
                    ),
                    technical_explanation=(
                        "The application accepted a full external URL in a redirect parameter and returned "
                        "it directly in the HTTP Location response header."
                    ),
                    business_impact=(
                        "Attackers can abuse trusted brand URLs to redirect users to phishing pages or "
                        "weaken OAuth redirect flows."
                    ),
                    remediation=(
                        "Restrict redirect targets to relative paths matched against a strict server-side allowlist."
                    ),
                    remediation_snippets=OPEN_REDIRECT_REMEDIATION,
                    references=[
                        "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
                    ],
                )
            )
            break

    return findings
