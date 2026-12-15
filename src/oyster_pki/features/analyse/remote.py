from __future__ import annotations

import socket
import ssl
import time
import warnings
from dataclasses import dataclass

from oyster_pki.domain.constants import (
    ANALYSE_DEFAULT_PORT,
    ANALYSE_MAX_CHAIN,
    ANALYSE_TIMEOUT_SECONDS,
    STARTTLS_PORTS,
    StartTls,
)
from oyster_pki.domain.errors import InputError
from oyster_pki.features.analyse.starttls import negotiate

_ALPN = ["h2", "http/1.1"]
_LEGACY_CIPHERS = "ALL:@SECLEVEL=0"
_MS = 1000
_DER = 2  # ssl._ssl.ENCODING_DER, stable since Python 3.10


@dataclass(frozen=True)
class Target:
    host: str
    port: int = ANALYSE_DEFAULT_PORT
    sni: str | None = None
    starttls: StartTls = StartTls.NONE
    timeout: float = ANALYSE_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        for name in (self.host, self.sni or ""):
            if any(c.isspace() or not c.isprintable() for c in name):
                raise InputError(f"Invalid host name {name!r}")

    @property
    def server_name(self) -> str:
        return self.sni or self.host


@dataclass(frozen=True)
class Handshake:
    chain: list[bytes]
    full_chain: bool
    version: str
    cipher: str
    alpn: str
    address: str
    elapsed_ms: int
    os_verified: bool
    os_error: str
    bits: int = 0


def parse_target(text: str, port: int | None, starttls: StartTls) -> Target:
    """Accept host, host:port, [v6]:port or an https:// URL."""
    value = text.strip()
    if "://" in value:
        value = value.split("://", 1)[1]
    value = value.split("/", 1)[0].rsplit("@", 1)[-1]
    host, found = _split_port(value)
    if not host:
        raise InputError("Enter a host name or address")
    default = STARTTLS_PORTS.get(starttls, ANALYSE_DEFAULT_PORT)
    return Target(host=host, port=port or found or default, starttls=starttls)


def _split_port(value: str) -> tuple[str, int | None]:
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        return host, _port(rest.lstrip(":")) if rest else None
    if value.count(":") == 1:
        host, _, port = value.partition(":")
        return host, _port(port)
    return value, None


def _port(text: str) -> int:
    if not text.isdigit() or not 0 < int(text) < 2**16:
        raise InputError(f"Invalid port {text!r}")
    return int(text)


def _chain_der(sock: ssl.SSLSocket) -> tuple[list[bytes], bool]:
    public = getattr(sock, "get_unverified_chain", None)
    private = getattr(getattr(sock, "_sslobj", None), "get_unverified_chain", None)
    getter = public or private
    items = getter() if getter else None
    if not items:
        leaf = sock.getpeercert(binary_form=True)
        return ([leaf] if leaf else []), False
    ders = [i if isinstance(i, bytes) else i.public_bytes(_DER) for i in items]
    return ders[:ANALYSE_MAX_CHAIN], True


def open_socket(target: Target) -> socket.socket:
    try:
        sock = socket.create_connection((target.host, target.port), timeout=target.timeout)
    except OSError as exc:
        raise InputError(f"Cannot connect to {target.host}:{target.port}: {exc}") from exc
    try:
        negotiate(sock, target.starttls)
    except OSError as exc:
        sock.close()
        raise InputError(f"STARTTLS failed: {exc}") from exc
    except InputError:
        sock.close()
        raise
    return sock


def _inspect_context() -> ssl.SSLContext:
    # Verification off on purpose: a broken chain must still be fetched to be diagnosed.
    # Legacy protocols and ciphers are allowed here only, so an outdated server can be reported
    # as such instead of failing the handshake; the second, verifying connection keeps defaults.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(_ALPN)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = ssl.TLSVersion.TLSv1
        context.set_ciphers(_LEGACY_CIPHERS)
    except (ValueError, ssl.SSLError):
        pass  # this OpenSSL build cannot go lower; keep its defaults
    return context


def fetch(target: Target, extra_roots: str = "") -> Handshake:
    """Connect once to read the chain, then again with OS trust to report what clients see."""
    started = time.monotonic()
    raw = open_socket(target)
    try:
        with _inspect_context().wrap_socket(raw, server_hostname=target.server_name) as tls:
            chain, full = _chain_der(tls)
            cipher = tls.cipher()
            version, alpn = tls.version() or "", tls.selected_alpn_protocol() or ""
            address = str(tls.getpeername()[0])
    except (OSError, ssl.SSLError) as exc:
        raise InputError(f"TLS handshake with {target.host}:{target.port} failed: {exc}") from exc
    elapsed = int((time.monotonic() - started) * _MS)
    verified, error = _os_verify(target, extra_roots)
    name, bits = (cipher[0], int(cipher[2] or 0)) if cipher else ("", 0)
    return Handshake(chain, full, version, name, alpn, address, elapsed, verified, error, bits)


def _os_verify(target: Target, extra_roots: str) -> tuple[bool, str]:
    context = ssl.create_default_context()
    if extra_roots:
        context.load_verify_locations(cadata=extra_roots)
    try:
        raw = open_socket(target)
    except InputError as exc:
        return False, str(exc)
    try:
        with context.wrap_socket(raw, server_hostname=target.server_name):
            return True, ""
    except ssl.SSLCertVerificationError as exc:
        return False, exc.verify_message or str(exc)
    except (OSError, ssl.SSLError) as exc:
        return False, str(exc)
