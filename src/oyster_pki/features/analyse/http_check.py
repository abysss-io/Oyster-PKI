from __future__ import annotations

import ssl
from dataclasses import dataclass, replace

from oyster_pki.domain.constants import Severity
from oyster_pki.domain.errors import InputError
from oyster_pki.domain.lint import Finding
from oyster_pki.domain.tls_constants import (
    HSTS_MIN_SECONDS,
    HTTP_PATH,
    HTTP_READ_LIMIT,
    HTTPS_PORT,
    PROBE_TIMEOUT_SECONDS,
)
from oyster_pki.features.analyse.remote import Target, open_socket

_HEADER_END = b"\r\n\r\n"
_HSTS = "strict-transport-security"
_SECONDS_PER_DAY = 86_400


@dataclass(frozen=True)
class Hsts:
    max_age: int
    subdomains: bool
    preload: bool


@dataclass(frozen=True)
class HttpResult:
    status: str
    hsts: Hsts | None
    error: str = ""


def parse_hsts(value: str) -> Hsts | None:
    directives: dict[str, str] = {}
    for part in value.split(";"):
        key, _, raw = part.strip().partition("=")
        directives[key.strip().lower()] = raw.strip().strip('"')
    age = directives.get("max-age", "")
    if not age.isdigit():
        return None
    return Hsts(int(age), "includesubdomains" in directives, "preload" in directives)


def parse_head(raw: bytes) -> HttpResult:
    head = raw.split(_HEADER_END, 1)[0].decode("iso-8859-1")
    lines = head.split("\r\n")
    status = lines[0].strip() if lines else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers.setdefault(name.strip().lower(), value.strip())
    hsts = parse_hsts(headers[_HSTS]) if _HSTS in headers else None
    return HttpResult(status, hsts)


def _request(target: Target) -> bytes:
    host = (
        target.server_name if target.port == HTTPS_PORT else f"{target.server_name}:{target.port}"
    )
    return (
        f"HEAD {HTTP_PATH} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Oyster-PKI\r\n"
        "Accept: */*\r\nConnection: close\r\n\r\n"
    ).encode("ascii")


def _read_head(tls: ssl.SSLSocket) -> bytes:
    data = b""
    while _HEADER_END not in data and len(data) < HTTP_READ_LIMIT:
        chunk = tls.recv(HTTP_READ_LIMIT)
        if not chunk:
            break
        data += chunk
    return data


def check_http(target: Target) -> HttpResult:
    """One HEAD request over TLS to the same address, to read Strict-Transport-Security."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(["http/1.1"])
    try:
        raw = open_socket(replace(target, timeout=min(target.timeout, PROBE_TIMEOUT_SECONDS)))
        with context.wrap_socket(raw, server_hostname=target.server_name) as tls:
            tls.sendall(_request(target))
            data = _read_head(tls)
    except (InputError, OSError, ssl.SSLError) as exc:
        return HttpResult("", None, str(exc))
    if not data.startswith(b"HTTP/"):
        return HttpResult("", None, "the server did not answer HTTP")
    return parse_head(data)


def http_findings(result: HttpResult) -> list[Finding]:
    if result.error or not result.status:
        message = f"No HTTP answer, HSTS not checked ({result.error or 'empty reply'})"
        return [Finding(Severity.INFO, "http-unchecked", message)]
    hsts = result.hsts
    if hsts is None:
        message = "No Strict-Transport-Security header: browsers may still try plain HTTP first"
        return [Finding(Severity.WARNING, "hsts-missing", message)]
    days = hsts.max_age // _SECONDS_PER_DAY
    extras = [
        n for n, on in (("includeSubDomains", hsts.subdomains), ("preload", hsts.preload)) if on
    ]
    suffix = f" · {', '.join(extras)}" if extras else ""
    if hsts.max_age < HSTS_MIN_SECONDS:
        message = (
            f"HSTS max-age is only {days} days; use at least {HSTS_MIN_SECONDS // _SECONDS_PER_DAY}"
        )
        return [Finding(Severity.WARNING, "hsts-short", message + suffix)]
    return [Finding(Severity.OK, "hsts", f"HSTS enabled for {days} days{suffix}")]
