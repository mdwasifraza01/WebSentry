"""Safe, rate-limited HTTP client shared by all WebSentry scanner modules."""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, Optional
from urllib.parse import urljoin, urlparse

import httpx

from config.settings import ScanConfig

logger = logging.getLogger("websentry.http")


def is_same_origin(base_url: str, candidate_url: str) -> bool:
    """Return True if candidate_url shares scheme, hostname, and effective port."""
    base = urlparse(base_url)
    cand = urlparse(candidate_url)
    if not cand.scheme or not cand.hostname:
        return True
    base_port = base.port or (443 if base.scheme == "https" else 80)
    cand_port = cand.port or (443 if cand.scheme == "https" else 80)
    return (
        base.scheme.lower() == cand.scheme.lower()
        and (base.hostname or "").lower() == cand.hostname.lower()
        and base_port == cand_port
    )


class SafeHTTPClient:
    """Wrapper over httpx.Client enforcing timeouts, rate limits, and origin safety."""

    def __init__(self, config: ScanConfig) -> None:
        self.config = config
        self._last_request_time: float = 0.0
        self.requests_sent: int = 0
        self._client = httpx.Client(
            timeout=config.timeout,
            verify=config.verify_tls,
            follow_redirects=False,
            headers={"User-Agent": config.user_agent},
        )

    def _respect_rate_limit(self) -> None:
        elapsed = time.monotonic() - self._last_request_time
        wait = self.config.rate_limit_delay - elapsed
        if wait > 0:
            time.sleep(wait)
        self._last_request_time = time.monotonic()

    def request(
        self,
        method: str,
        url: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        follow_same_origin: Optional[bool] = None,
        stream_headers_only: bool = False,
    ) -> httpx.Response:
        """Perform a single safe HTTP request with optional same-origin redirects."""
        allow_redirects = (
            self.config.follow_same_origin_redirects
            if follow_same_origin is None
            else follow_same_origin
        )
        current_url = url
        current_params = params
        hops = 0

        while True:
            if not is_same_origin(self.config.target_url, current_url):
                raise ValueError(
                    f"Blocked request to unauthorized external origin: {current_url}"
                )

            self._respect_rate_limit()
            self.requests_sent += 1
            logger.info("%s %s", method.upper(), current_url)

            if stream_headers_only and method.upper() == "GET":
                with self._client.stream(
                    "GET", current_url, params=current_params, headers=headers
                ) as streamed:
                    # Capture status/headers without downloading sensitive file bodies
                    response = httpx.Response(
                        status_code=streamed.status_code,
                        headers=streamed.headers,
                        request=streamed.request,
                        content=b"",
                    )
            else:
                response = self._client.request(
                    method.upper(),
                    current_url,
                    params=current_params,
                    headers=headers,
                )

            if (
                allow_redirects
                and response.status_code in {301, 302, 303, 307, 308}
                and "location" in response.headers
                and hops < self.config.max_redirects
            ):
                location = response.headers["location"]
                next_url = urljoin(current_url, location)
                if not is_same_origin(self.config.target_url, next_url):
                    logger.warning(
                        "Stopped following redirect to external domain: %s", next_url
                    )
                    return response
                current_url = next_url
                current_params = None
                hops += 1
                continue

            return response

    def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return self.request("GET", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> httpx.Response:
        return self.request("HEAD", url, **kwargs)

    def options(self, url: str, **kwargs: Any) -> httpx.Response:
        return self.request("OPTIONS", url, **kwargs)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "SafeHTTPClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()
