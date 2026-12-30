"""Core ETag/304 conditional GET probe and HTML noise-ratio analyzer (pure stdlib)."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from html.parser import HTMLParser
from urllib.parse import urlsplit

MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MB local probe cap
DEFAULT_UA = "http-diff-check/0.1 (+https://github.com/adityamulawarman/http-diff-check)"

_NOISE_TAGS = frozenset({"script", "style", "noscript", "svg", "iframe", "template"})
_RELATIVE_TS_RE = re.compile(
    r"\b(?:just\s+now|\d+\s+(?:sec(?:ond)?s?|min(?:ute)?s?|hrs?|hours?|days?|weeks?)\s+ago)\b",
    re.IGNORECASE,
)
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})\b")
_NONCE_RE = re.compile(
    r"\b(?:csrf[_-]?token|nonce|request[_-]?id|trace[_-]?id|cf-ray|build[_-]?id)\b\s*[:=]\s*['\"]?[A-Za-z0-9._+/=-]{6,}",
    re.IGNORECASE,
)
_TRACKING_PARAM_RE = re.compile(r"[?&](?:utm_[a-z_]+|fbclid|gclid|_ga|mc_cid)=", re.IGNORECASE)


class UnsafeURLError(ValueError):
    """Raised when URL fails scheme or SSRF safety validation."""


@dataclass(slots=True)
class AuditReport:
    url: str
    ok: bool
    initial_status: int | None = None
    conditional_status: int | None = None
    supports_304: bool = False
    etag: str | None = None
    last_modified: str | None = None
    cache_control: str | None = None
    content_type: str | None = None
    raw_bytes: int = 0
    clean_text_bytes: int = 0
    noise_ratio: float = 0.0
    noise_tags_count: int = 0
    comments_count: int = 0
    volatile_timestamps: int = 0
    volatile_nonces: int = 0
    tracking_params: int = 0
    false_alarm_risk: str = "UNKNOWN"
    content_sha256: str | None = None
    error: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


class _NoiseCountingParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_stack: list[str] = []
        self.text_parts: list[str] = []
        self.noise_tags_count = 0
        self.comments_count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in _NOISE_TAGS:
            self.noise_tags_count += 1
            self._skip_stack.append(t)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._skip_stack and t == self._skip_stack[-1]:
            self._skip_stack.pop()

    def handle_comment(self, data: str) -> None:
        self.comments_count += 1

    def handle_data(self, data: str) -> None:
        if not self._skip_stack:
            stripped = " ".join(data.split())
            if stripped:
                self.text_parts.append(stripped)


def _is_blocked_ip(raw_ip: str) -> bool:
    try:
        ip = ipaddress.ip_address(raw_ip)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_url(url: str, *, allow_private: bool = False) -> None:
    parts = urlsplit(url.strip())
    if parts.scheme.lower() not in ("http", "https"):
        raise UnsafeURLError(f"Unsupported scheme '{parts.scheme}'; only http/https allowed.")
    host = parts.hostname
    if not host:
        raise UnsafeURLError("URL is missing a hostname.")
    if not allow_private and host.lower().rstrip(".") in {"localhost", "metadata.google.internal"}:
        raise UnsafeURLError(f"Blocked internal hostname: {host}")

    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeURLError(f"DNS lookup failed for '{host}': {exc}") from exc

    if not allow_private:
        for info in infos:
            ip_str = str(info[4][0]).split("%", 1)[0]
            if _is_blocked_ip(ip_str):
                raise UnsafeURLError(f"Blocked non-public IP '{ip_str}' for '{host}'.")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _build_ssl_context() -> ssl.SSLContext:
    """Build a verified TLS context (uses certifi if installed on minimal Windows setups)."""
    try:
        import certifi  # type: ignore[import-not-found]

        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def _http_get(
    url: str,
    *,
    headers: dict[str, str],
    timeout: float,
) -> tuple[int, dict[str, str], bytes]:
    handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
    if urlsplit(url).scheme.lower() == "https":
        handlers.append(urllib.request.HTTPSHandler(context=_build_ssl_context()))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw_headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(MAX_BODY_BYTES + 1)[:MAX_BODY_BYTES]
            return int(resp.status), raw_headers, body
    except urllib.error.HTTPError as exc:
        raw_headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
        body = exc.read(MAX_BODY_BYTES) if exc.code != 304 else b""
        return int(exc.code), raw_headers, body


def _assess_risk(report: AuditReport) -> str:
    score = 0
    if not report.supports_304:
        score += 1
    if report.noise_ratio >= 0.70:
        score += 2
    elif report.noise_ratio >= 0.45:
        score += 1
    if report.volatile_timestamps + report.volatile_nonces > 0:
        score += 2
    if report.tracking_params >= 3:
        score += 1
    if score >= 4:
        return "HIGH"
    if score >= 2:
        return "MEDIUM"
    return "LOW"


def check_url(
    url: str,
    *,
    timeout: float = 10.0,
    allow_private: bool = False,
) -> AuditReport:
    """Probe a single URL for ETag/304 support and calculate HTML noise ratio."""
    cleaned_url = url.strip()
    try:
        validate_url(cleaned_url, allow_private=allow_private)
    except UnsafeURLError as exc:
        return AuditReport(url=cleaned_url, ok=False, error=str(exc))

    base_headers = {
        "User-Agent": DEFAULT_UA,
        "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5",
    }
    try:
        status, headers, body = _http_get(cleaned_url, headers=base_headers, timeout=timeout)
    except (OSError, urllib.error.URLError) as exc:
        return AuditReport(url=cleaned_url, ok=False, error=f"Request failed: {exc}")

    etag = headers.get("etag")
    last_modified = headers.get("last-modified")
    cache_control = headers.get("cache-control")
    content_type = headers.get("content-type")

    cond_status: int | None = None
    supports_304 = False
    if etag or last_modified:
        cond_headers = dict(base_headers)
        if etag:
            cond_headers["If-None-Match"] = etag
        if last_modified:
            cond_headers["If-Modified-Since"] = last_modified
        try:
            cond_status, _, _ = _http_get(cleaned_url, headers=cond_headers, timeout=timeout)
            supports_304 = cond_status == 304
        except (OSError, urllib.error.URLError):
            cond_status = None

    decoded = body.decode("utf-8", errors="replace")
    parser = _NoiseCountingParser()
    parser.feed(decoded)
    clean_text = "\n".join(parser.text_parts)

    raw_bytes = len(body)
    clean_bytes = len(clean_text.encode("utf-8"))
    noise_ratio = round(max(0.0, min(1.0, 1.0 - (clean_bytes / raw_bytes))), 4) if raw_bytes else 0.0

    report = AuditReport(
        url=cleaned_url,
        ok=(200 <= status < 400),
        initial_status=status,
        conditional_status=cond_status,
        supports_304=supports_304,
        etag=etag,
        last_modified=last_modified,
        cache_control=cache_control,
        content_type=content_type,
        raw_bytes=raw_bytes,
        clean_text_bytes=clean_bytes,
        noise_ratio=noise_ratio,
        noise_tags_count=parser.noise_tags_count,
        comments_count=parser.comments_count,
        volatile_timestamps=len(_RELATIVE_TS_RE.findall(decoded)) + len(_ISO_TS_RE.findall(decoded)),
        volatile_nonces=len(_NONCE_RE.findall(decoded)),
        tracking_params=len(_TRACKING_PARAM_RE.findall(decoded)),
        content_sha256=hashlib.sha256(clean_text.encode("utf-8")).hexdigest() if clean_text else None,
    )
    report.false_alarm_risk = _assess_risk(report)
    return report
