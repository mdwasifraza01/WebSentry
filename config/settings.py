"""Central configuration and safety guardrails for WebSentry."""

from dataclasses import dataclass, field
from typing import FrozenSet, Tuple


DEFAULT_TIMEOUT_SECONDS: float = 8.0
DEFAULT_RATE_LIMIT_DELAY: float = 0.25  # seconds between requests
DEFAULT_MAX_REDIRECTS: int = 3
DEFAULT_USER_AGENT: str = "WebSentry/1.0 (+authorized-security-assessment; safe-mode)"

# Only localhost and loopback targets bypass interactive non-local warnings
LOCAL_HOSTNAMES: FrozenSet[str] = frozenset({
    "localhost",
    "127.0.0.1",
    "::1",
})

# Standard paths checked safely using status codes, headers, and baseline 404 diffing
SENSITIVE_PATHS: Tuple[str, ...] = (
    "/.env",
    "/.git/config",
    "/robots.txt",
    "/backup",
    "/swagger.json",
    "/openapi.json",
)

# Common read-only REST API endpoints inspected for configuration and CORS posture
COMMON_API_ENDPOINTS: Tuple[str, ...] = (
    "/api",
    "/api/v1",
    "/api/health",
    "/api/status",
    "/api/users",
    "/swagger.json",
    "/openapi.json",
)

# Benign parameter names checked for reflected input and open redirect indicators
REFLECTION_PARAMS: Tuple[str, ...] = ("q", "search", "query", "keyword", "name")
REDIRECT_PARAMS: Tuple[str, ...] = ("next", "redirect", "url", "return", "return_to")

# Harmless, non-routable redirect target marker (RFC 2606 .invalid TLD)
SAFE_REDIRECT_MARKER: str = "https://example.invalid/websentry-redirect-check"

# Common JSON field names that may indicate sensitive data exposure if unauthenticated
SENSITIVE_JSON_KEYS: FrozenSet[str] = frozenset({
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "token",
    "access_token",
    "refresh_token",
    "private_key",
    "ssn",
    "credit_card",
    "card_number",
    "cvv",
    "email",
    "phone",
})


@dataclass
class ScanConfig:
    """Runtime configuration for a single authorized WebSentry scan."""

    target_url: str
    safe_mode: bool = True
    timeout: float = DEFAULT_TIMEOUT_SECONDS
    rate_limit_delay: float = DEFAULT_RATE_LIMIT_DELAY
    max_redirects: int = DEFAULT_MAX_REDIRECTS
    user_agent: str = DEFAULT_USER_AGENT
    follow_same_origin_redirects: bool = True
    authorized: bool = False
    verify_tls: bool = True
    api_endpoints: Tuple[str, ...] = field(default_factory=lambda: COMMON_API_ENDPOINTS)
    sensitive_paths: Tuple[str, ...] = field(default_factory=lambda: SENSITIVE_PATHS)
