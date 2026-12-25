"""Module 5: REST API Security & CORS Configuration Analysis."""

from __future__ import annotations

import json
from typing import Any, List, Set
from urllib.parse import urljoin

from config.settings import SENSITIVE_JSON_KEYS, ScanConfig
from scanner.http_client import SafeHTTPClient
from scanner.models import Finding, FindingStatus, MappingType, Severity
from scanner.remediation import API_AUTH_REMEDIATION, CORS_REMEDIATION

BENIGN_TEST_ORIGIN = "https://untrusted-origin.example.invalid"


def _find_sensitive_keys(obj: Any, found: Set[str], depth: int = 0) -> None:
    """Recursively inspect JSON key names only (never record values)."""
    if depth > 4:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() in SENSITIVE_JSON_KEYS:
                found.add(k)
            _find_sensitive_keys(v, found, depth + 1)
    elif isinstance(obj, list):
        for item in obj[:5]:  # Inspect small synthetic sample only
            _find_sensitive_keys(item, found, depth + 1)


def scan_api_security(client: SafeHTTPClient, config: ScanConfig) -> List[Finding]:
    """Audit common authorized REST API endpoints for CORS misconfig, methods, and key exposure."""
    findings: List[Finding] = []
    base_url = config.target_url.rstrip("/") + "/"

    for endpoint in config.api_endpoints:
        url = urljoin(base_url, endpoint.lstrip("/"))

        # 1. Check GET response for CORS headers and unauthenticated sensitive keys
        try:
            resp = client.get(
                url,
                headers={"Origin": BENIGN_TEST_ORIGIN},
                follow_same_origin=False,
            )
        except Exception:
            continue

        if resp.status_code in {404, 410}:
            continue

        acao = resp.headers.get("access-control-allow-origin", "").strip()
        acac = resp.headers.get("access-control-allow-credentials", "").strip().lower()

        if acao == "*" and acac == "true":
            findings.append(
                Finding(
                    vulnerability=f"Unsafe CORS Wildcard with Credentials ({endpoint})",
                    affected_url=url,
                    module="API Security & CORS",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    owasp_mapping_type=MappingType.DIRECT.value,
                    severity=Severity.HIGH.value,
                    severity_rationale=(
                        "Combining wildcard Access-Control-Allow-Origin '*' with credentials indicates "
                        "a dangerously permissive CORS policy."
                    ),
                    status=FindingStatus.CONFIRMED.value,
                    evidence=f"Access-Control-Allow-Origin: {acao}; Access-Control-Allow-Credentials: {acac}",
                    technical_explanation=(
                        "Although modern browsers block literal '*' with credentials, misconfigured proxies "
                        "or frameworks may dynamically reflect arbitrary origins alongside credentials."
                    ),
                    business_impact="Potentially exposes authenticated API responses to malicious third-party websites.",
                    remediation="Replace wildcard origins with an explicit server-side allowlist of trusted origins.",
                    remediation_snippets=CORS_REMEDIATION,
                    references=[
                        "https://portswigger.net/web-security/cors",
                        "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
                    ],
                )
            )
        elif acao == BENIGN_TEST_ORIGIN and acac == "true":
            findings.append(
                Finding(
                    vulnerability=f"Arbitrary CORS Origin Reflection with Credentials ({endpoint})",
                    affected_url=url,
                    module="API Security & CORS",
                    owasp_category="A01:2021 - Broken Access Control",
                    owasp_mapping_type=MappingType.DIRECT.value,
                    severity=Severity.HIGH.value,
                    severity_rationale=(
                        "Endpoint reflected an untrusted test Origin while allowing credentials, "
                        "enabling cross-origin authenticated reads from any site."
                    ),
                    status=FindingStatus.CONFIRMED.value,
                    evidence=(
                        f"Sent Origin: {BENIGN_TEST_ORIGIN} -> Received ACAO: {acao}, ACAC: {acac}"
                    ),
                    technical_explanation=(
                        "The server echoes the request Origin header directly into Access-Control-Allow-Origin "
                        "without validating it against an allowlist."
                    ),
                    business_impact="Malicious websites visited by logged-in users could read sensitive API data cross-origin.",
                    remediation="Validate Origin against an exact allowlist and add 'Vary: Origin'.",
                    remediation_snippets=CORS_REMEDIATION,
                    references=["https://portswigger.net/web-security/cors"],
                )
            )
        elif acao == "*":
            findings.append(
                Finding(
                    vulnerability=f"Wildcard CORS Origin ({endpoint})",
                    affected_url=url,
                    module="API Security & CORS",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    owasp_mapping_type=MappingType.DIRECT.value,
                    severity=Severity.LOW.value,
                    severity_rationale=(
                        "Wildcard ACAO without credentials is safe for truly public read-only APIs, "
                        "but risky if the endpoint returns sensitive or internal data."
                    ),
                    status=FindingStatus.INFO.value if endpoint in {"/api/health", "/api/status"} else FindingStatus.POTENTIAL.value,
                    evidence=f"Access-Control-Allow-Origin: {acao} (Allow-Credentials not set to true).",
                    technical_explanation="Any external origin is allowed to read non-credentialed responses from this endpoint.",
                    business_impact="Acceptable for public APIs, unintended for private or internal services.",
                    remediation="Restrict Access-Control-Allow-Origin to trusted frontend domains if data is non-public.",
                    remediation_snippets=CORS_REMEDIATION,
                    references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"],
                )
            )

        # Check unauthenticated JSON key names only (no values recorded)
        content_type = resp.headers.get("content-type", "").lower()
        if resp.status_code == 200 and "application/json" in content_type:
            try:
                payload = json.loads(resp.text)
                matched_keys: Set[str] = set()
                _find_sensitive_keys(payload, matched_keys)
                if matched_keys:
                    findings.append(
                        Finding(
                            vulnerability=f"Unauthenticated Sensitive JSON Field Indicators ({endpoint})",
                            affected_url=url,
                            module="API Security & CORS",
                            owasp_category="A01:2021 - Broken Access Control",
                            owasp_mapping_type=MappingType.DIRECT.value,
                            severity=Severity.HIGH.value,
                            severity_rationale=(
                                "Endpoint returned HTTP 200 without authentication and contained field names "
                                "associated with credentials, tokens, or PII."
                            ),
                            status=FindingStatus.POTENTIAL.value,
                            evidence=(
                                f"Unauthenticated HTTP 200 JSON contained sensitive key names: "
                                f"{', '.join(sorted(matched_keys))} (values intentionally NOT stored)."
                            ),
                            technical_explanation=(
                                "Missing authentication or overly broad DTO serialization can expose sensitive fields "
                                "directly to unauthenticated callers."
                            ),
                            business_impact="Unauthorized disclosure of user PII, tokens, or internal secrets.",
                            remediation=(
                                "Require authentication and authorization on sensitive endpoints and return minimal "
                                "response DTOs excluding secrets."
                            ),
                            remediation_snippets=API_AUTH_REMEDIATION,
                            references=[
                                "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
                                "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/",
                            ],
                        )
                    )
            except ValueError:
                pass

        # 2. Check allowed HTTP methods via OPTIONS
        try:
            opt_resp = client.options(url, follow_same_origin=False)
            allow = opt_resp.headers.get("allow", "") or opt_resp.headers.get("access-control-allow-methods", "")
            risky_methods = [m for m in ("PUT", "DELETE", "TRACE", "TRACK") if m in allow.upper()]
            if risky_methods:
                findings.append(
                    Finding(
                        vulnerability=f"Permissive HTTP Methods Advertised ({endpoint})",
                        affected_url=url,
                        module="API Security & CORS",
                        owasp_category="A05:2021 - Security Misconfiguration",
                        owasp_mapping_type=MappingType.RELATED.value,
                        severity=Severity.LOW.value,
                        severity_rationale=(
                            "Advertising state-changing or TRACE methods requires verifying that proper "
                            "authentication/authorization guards protect them."
                        ),
                        status=FindingStatus.INFO.value,
                        evidence=f"OPTIONS advertised Allow/Methods: {allow} (flagged: {', '.join(risky_methods)}).",
                        technical_explanation=(
                            "Excessive HTTP methods widen the attack surface if not explicitly restricted "
                            "and authenticated."
                        ),
                        business_impact="TRACE can reflect headers; unprotected PUT/DELETE could allow data modification.",
                        remediation="Disable TRACE and explicitly allowlist only required HTTP methods per route.",
                        remediation_snippets=CORS_REMEDIATION,
                        references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods"],
                    )
                )
        except Exception:
            continue

    return findings
