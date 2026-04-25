# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Low-level HTTP / TCP helpers used by the audit plugins.

The engine deliberately avoids pulling in ``requests`` or ``httpx`` in order
to keep the Nuitka-compiled binary lean and to avoid any surprise on very
adversarial targets.  Everything is built on top of :mod:`http.client` and
:mod:`socket`.

Beyond the low-level request helpers, this module exposes:

* :class:`HttpResponse` — a simple response container with convenience
  methods.  Unlike a plain dict, it keeps multi-valued ``Set-Cookie``
  headers as a list so callers can inspect each cookie individually.
* :class:`SoftNotFoundBaseline` — baseline used to detect "soft 404"
  responses where the server returns HTTP 200 for a clearly invalid URL.
* :func:`is_real_page` — combines both to decide whether a probe hit a
  real endpoint.
"""

from __future__ import annotations

import hashlib
import http.client
import random
import re
import socket
import string
import time
from dataclasses import dataclass, field
from typing import Dict, List

from config import DEFAULT_HTTP_TIMEOUT, DEFAULT_TCP_TIMEOUT, USER_AGENT

# -- Low-level HTTP ---------------------------------------------------------


@dataclass
class HttpResponse:
    """Minimal HTTP response wrapper used across the audit plugins."""

    status: int
    headers: Dict[str, str]
    body: bytes
    elapsed_ms: int
    raw_headers: List[tuple[str, str]] = field(default_factory=list)

    def text(self, limit: int = 500_000) -> str:
        """Return at most ``limit`` bytes of the body decoded as UTF-8."""
        return self.body[:limit].decode("utf-8", errors="replace")

    def header(self, name: str) -> str:
        """Return the value of a single header (case-insensitive)."""
        return self.headers.get(name.lower(), "")

    def headers_named(self, name: str) -> List[str]:
        """Return every value sent for ``name`` (e.g. several ``Set-Cookie``)."""
        name_lc = name.lower()
        return [value for key, value in self.raw_headers if key.lower() == name_lc]


def _open_connection(
    host: str, use_https: bool, timeout: float
) -> http.client.HTTPConnection | http.client.HTTPSConnection:
    if use_https:
        return http.client.HTTPSConnection(host, timeout=timeout)
    return http.client.HTTPConnection(host, timeout=timeout)


def _perform_request(
    host: str,
    path: str,
    method: str,
    use_https: bool,
    timeout: float,
    read_body: bool,
    max_bytes: int,
    extra_headers: Dict[str, str] | None = None,
) -> HttpResponse | None:
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if extra_headers:
        headers.update(extra_headers)

    connection = _open_connection(host, use_https, timeout)
    started_at = time.monotonic()
    try:
        connection.request(method, path, headers=headers)
        response = connection.getresponse()
        raw_headers = [(key, value) for key, value in response.getheaders()]
        single_headers = {key.lower(): value for key, value in raw_headers}
        body = response.read(max_bytes) if read_body else b""
        elapsed_ms = int((time.monotonic() - started_at) * 1000)
        return HttpResponse(
            status=int(response.status),
            headers=single_headers,
            body=body,
            elapsed_ms=elapsed_ms,
            raw_headers=raw_headers,
        )
    except Exception:
        return None
    finally:
        try:
            connection.close()
        except Exception:
            pass


def http_head(
    host: str,
    path: str = "/",
    use_https: bool = True,
    timeout: float = 8.0,
) -> HttpResponse | None:
    """Perform a HEAD request and return the response or ``None``."""
    return _perform_request(host, path, "HEAD", use_https, timeout, False, 0)


def http_get(
    host: str,
    path: str = "/",
    use_https: bool = True,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    max_bytes: int = 300_000,
    extra_headers: Dict[str, str] | None = None,
) -> HttpResponse | None:
    """Perform a GET request and return the response or ``None``."""
    return _perform_request(
        host, path, "GET", use_https, timeout, True, max_bytes, extra_headers
    )


def is_rate_limited(response: HttpResponse | None) -> bool:
    """Return ``True`` when a response exposes rate-limiting behaviour."""
    if response is None:
        return False
    if response.status in (429, 503):
        return True
    if "retry-after" in response.headers:
        return True
    for key in ("x-ratelimit-remaining", "ratelimit-remaining"):
        value = response.headers.get(key, "").strip()
        if value.isdigit() and int(value) == 0:
            return True
    return False


# -- Soft-404 detection -----------------------------------------------------

_TITLE_PATTERN = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_NOT_FOUND_MARKERS: tuple[str, ...] = (
    "not found",
    "page not found",
    "404",
    "cannot be found",
    "does not exist",
    "introuvable",
    "page non trouv",
    "erreur 404",
    "nothing here",
)


def _extract_title(body: str) -> str:
    match = _TITLE_PATTERN.search(body)
    return match.group(1).strip().lower() if match else ""


def _body_signature(body: bytes) -> str:
    return hashlib.md5(body[:50_000]).hexdigest()


@dataclass
class SoftNotFoundBaseline:
    """Baseline used to spot soft-404 responses.

    The idea is simple: probe the target with a deliberately random path.
    Any subsequent response that looks identical to this probe (same body
    digest, same title, very similar length) is almost certainly a soft
    "not-found" page rather than a real match.
    """

    status: int | None
    length: int
    title: str
    digest: str
    use_https: bool

    @classmethod
    def capture(cls, host: str, use_https: bool = True) -> "SoftNotFoundBaseline":
        random_token = "".join(
            random.choices(string.ascii_lowercase + string.digits, k=18)
        )
        probe_path = f"/__audit_probe_{random_token}__"
        response = http_get(host, probe_path, use_https=use_https, timeout=6.0)
        if response is None:
            return cls(status=None, length=0, title="", digest="", use_https=use_https)
        return cls(
            status=response.status,
            length=len(response.body),
            title=_extract_title(response.text()),
            digest=_body_signature(response.body),
            use_https=use_https,
        )


def looks_like_soft_404(response: HttpResponse, baseline: SoftNotFoundBaseline) -> bool:
    """Decide whether ``response`` is indistinguishable from a soft 404."""
    if baseline.digest and _body_signature(response.body) == baseline.digest:
        return True

    if baseline.status is not None and response.status == baseline.status:
        if baseline.length and abs(len(response.body) - baseline.length) <= max(
            64, int(baseline.length * 0.05)
        ):
            return True
        if baseline.title and _extract_title(response.text()) == baseline.title:
            return True

    body_lower = response.text(60_000).lower()
    return any(marker in body_lower for marker in _NOT_FOUND_MARKERS)


def is_real_page(
    response: HttpResponse | None,
    baseline: SoftNotFoundBaseline | None,
) -> bool:
    """True if ``response`` looks like a real page, not a 4xx or soft 404."""
    if response is None:
        return False
    if response.status >= 400:
        return False
    if baseline is None:
        return True
    return not looks_like_soft_404(response, baseline)


# -- Low-level TCP ----------------------------------------------------------


def tcp_open(host: str, port: int, timeout: float = DEFAULT_TCP_TIMEOUT) -> bool:
    """Return ``True`` if a TCP connection to ``host:port`` can be opened."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (ConnectionRefusedError, socket.timeout, OSError):
        return False
