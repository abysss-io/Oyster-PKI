from __future__ import annotations

import ssl
import warnings
from dataclasses import dataclass, replace

from oyster_pki.domain.errors import InputError
from oyster_pki.domain.tls_constants import PROBE_TIMEOUT_SECONDS, ProbeState
from oyster_pki.features.analyse.remote import Target, open_socket

_ALL_CIPHERS = "ALL:@SECLEVEL=0"
# OpenSSL reasons raised before the server answered: this client could not make the offer.
LOCAL_REASONS = frozenset(
    {
        "NO_PROTOCOLS_AVAILABLE",
        "NO_CIPHERS_AVAILABLE",
        "NO_CIPHER_MATCH",
        "NO_SUITABLE_SIGNATURE_ALGORITHM",
    }
)
# ssl.HAS_TLSv1_2 and friends are not reliable (False on Python 3.15 although TLS 1.2 works);
# whether this client can make an offer is decided by the handshake and LOCAL_REASONS.
PROTOCOLS = (
    ("TLS 1.0", "TLSv1"),
    ("TLS 1.1", "TLSv1_1"),
    ("TLS 1.2", "TLSv1_2"),
    ("TLS 1.3", "TLSv1_3"),
)
CIPHER_GROUPS = (
    ("NULL encryption", "eNULL", "accepts-null"),
    ("Anonymous (no authentication)", "aNULL", "accepts-anon"),
    ("Export-grade", "EXPORT", "accepts-export"),
    ("RC4", "RC4", "accepts-rc4"),
    ("3DES", "3DES", "accepts-3des"),
    ("Static RSA (no forward secrecy)", "kRSA", "accepts-nofs"),
    ("CBC mode", "AES:CAMELLIA:ARIA:!AESGCM:!AESCCM:!ARIAGCM", "accepts-cbc"),
)


@dataclass(frozen=True)
class ProbeResult:
    name: str
    state: ProbeState
    detail: str = ""
    code: str = ""


def _context(lowest: str, highest: str, ciphers: str) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version = getattr(ssl.TLSVersion, lowest)
        context.maximum_version = getattr(ssl.TLSVersion, highest)
    context.set_ciphers(ciphers)
    return context


def _attempt(target: Target, context: ssl.SSLContext) -> tuple[ProbeState, str]:
    try:
        raw = open_socket(replace(target, timeout=min(target.timeout, PROBE_TIMEOUT_SECONDS)))
    except InputError as exc:
        return ProbeState.UNTESTED, str(exc)
    try:
        with context.wrap_socket(raw, server_hostname=target.server_name) as tls:
            cipher = tls.cipher()
            return ProbeState.ACCEPTED, cipher[0] if cipher else ""
    except ssl.SSLError as exc:
        local = (exc.reason or "") in LOCAL_REASONS
        return (ProbeState.UNTESTED if local else ProbeState.REFUSED), exc.reason or str(exc)
    except TimeoutError:
        return ProbeState.UNTESTED, "timed out"
    except OSError as exc:
        return ProbeState.REFUSED, str(exc)


def probe_protocol(target: Target, name: str, version: str) -> ProbeResult:
    try:
        context = _context(version, version, _ALL_CIPHERS)
    except (ValueError, ssl.SSLError) as exc:
        return ProbeResult(name, ProbeState.UNTESTED, str(exc))
    state, detail = _attempt(target, context)
    return ProbeResult(name, state, detail)


def scan_protocols(target: Target) -> list[ProbeResult]:
    return [probe_protocol(target, *entry) for entry in PROTOCOLS]


def _settable(version: str) -> bool:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = getattr(ssl.TLSVersion, version)
    except (ValueError, ssl.SSLError):
        return False
    return True


def _lowest() -> str:
    return next((v for _, v in PROTOCOLS if _settable(v)), "TLSv1_2")


def probe_ciphers(target: Target, name: str, ciphers: str, code: str) -> ProbeResult:
    """TLS 1.3 suites ignore set_ciphers, so these offers stop at TLS 1.2."""
    try:
        context = _context(_lowest(), "TLSv1_2", f"{ciphers}:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return ProbeResult(
            name, ProbeState.UNTESTED, "this system's OpenSSL lacks these ciphers", code
        )
    state, detail = _attempt(target, context)
    return ProbeResult(name, state, detail, code)


def scan_ciphers(target: Target) -> list[ProbeResult]:
    return [probe_ciphers(target, *group) for group in CIPHER_GROUPS]
