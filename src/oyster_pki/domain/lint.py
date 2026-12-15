from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

from oyster_pki.domain.constants import (
    ANALYSE_EXPIRY_WARN_DAYS,
    EC_MIN_BITS,
    PUBLIC_TLS_MAX_DAYS,
    RSA_MIN_BITS,
    RSA_STRONG_BITS,
    Severity,
)
from oyster_pki.domain.inspect import CertInfo

_WEAK_HASHES = ("md5", "sha1")
_OLD_TLS = ("TLSv1", "TLSv1.1", "SSLv3")
SERVER_AUTH = "serverAuth"
CLIENT_AUTH = "clientAuth"
TLS_FEATURE_OID = "1.3.6.1.5.5.7.1.24"


@dataclass(frozen=True)
class Finding:
    severity: Severity
    code: str
    message: str
    cert: str | None = None


def _f(severity: Severity, code: str, message: str, cert: str | None = None) -> Finding:
    return Finding(severity, code, message, cert)


def lint_validity(info: CertInfo, now: datetime) -> list[Finding]:
    index = info.sha256
    if now < info.not_before:
        return [_f(Severity.ERROR, "not-yet-valid", f"{info.common_name} is not valid yet", index)]
    left = info.days_left(now)
    if left < 0:
        return [
            _f(Severity.ERROR, "expired", f"{info.common_name} expired {-left} days ago", index)
        ]
    if left <= ANALYSE_EXPIRY_WARN_DAYS:
        return [
            _f(Severity.WARNING, "expiring", f"{info.common_name} expires in {left} days", index)
        ]
    return []


def lint_crypto(info: CertInfo) -> list[Finding]:
    index = info.sha256
    found: list[Finding] = []
    kind = info.key.split(" ")[0]
    if kind in ("RSA", "DSA") and info.key_bits < RSA_MIN_BITS:
        found.append(_f(Severity.ERROR, "weak-key", f"{info.key} is too small", index))
    elif kind == "RSA" and info.key_bits < RSA_STRONG_BITS and info.is_ca:
        found.append(_f(Severity.INFO, "rsa-2048-ca", "RSA 2048 CA key; prefer 3072+", index))
    if kind == "EC" and info.key_bits < EC_MIN_BITS:
        found.append(_f(Severity.ERROR, "weak-key", f"{info.key} is too small", index))
    weak = any(h in info.signature.lower() for h in _WEAK_HASHES)
    if weak and not info.self_signed:
        found.append(_f(Severity.ERROR, "weak-signature", f"Signed with {info.signature}", index))
    return found


def lint_ca(info: CertInfo) -> list[Finding]:
    index = info.sha256
    if not info.is_ca:
        message = f"{info.common_name} signs others but is not marked as a CA"
        return [_f(Severity.ERROR, "not-a-ca", message, index)]
    if not info.key_cert_sign:
        return [_f(Severity.ERROR, "no-cert-sign", f"{info.common_name} lacks keyCertSign", index)]
    return []


def lint_leaf(info: CertInfo, host: str | None, purpose: str, public: bool) -> list[Finding]:
    ref = info.sha256
    found: list[Finding] = []
    if info.is_ca:
        found.append(_f(Severity.ERROR, "leaf-is-ca", "The end-entity certificate is a CA", ref))
    if purpose == SERVER_AUTH and not info.sans:
        found.append(_f(Severity.ERROR, "no-san", "No subjectAltName; clients ignore the CN", ref))
    if host and not matches_host(info.sans, host):
        found.append(_f(Severity.ERROR, "name-mismatch", f"Not valid for {host}", ref))
    if info.eku and purpose not in info.eku and "anyExtendedKeyUsage" not in info.eku:
        found.append(_f(Severity.ERROR, "eku", f"Not usable for {purpose}", ref))
    if public and info.lifetime_days > PUBLIC_TLS_MAX_DAYS:
        message = f"Valid {info.lifetime_days} days; public CAs cap at {PUBLIC_TLS_MAX_DAYS}"
        found.append(_f(Severity.WARNING, "long-lived", message, ref))
    if info.self_signed:
        found.append(_f(Severity.WARNING, "self-signed", "The certificate is self-signed", ref))
    return found


def lint_duplicates(served: list[CertInfo]) -> list[Finding]:
    found: list[Finding] = []
    seen: set[str] = set()
    for info in served:
        if info.sha256 in seen:
            found.append(
                _f(Severity.WARNING, "duplicate", "Certificate included twice", info.sha256)
            )
        seen.add(info.sha256)
    return found


def lint_chain(served: list[CertInfo], links: list[bool]) -> list[Finding]:
    """Rules for a chain as a server sends it, where the order is defined (RFC 8446 4.4.2)."""
    found: list[Finding] = []
    for index, linked in enumerate(links):
        if not linked:
            message = f"#{index + 2} did not sign #{index + 1}: the chain is out of order"
            found.append(_f(Severity.ERROR, "order", message, served[index + 1].sha256))
    if len(served) > 1 and served[-1].self_signed:
        message = "The server sends its root; clients ignore it (harmless, wastes bytes)"
        found.append(_f(Severity.INFO, "root-sent", message, served[-1].sha256))
    return found


def leaf_purpose(info: CertInfo) -> str | None:
    """What a stand-alone certificate is for: None for a CA, else its main EKU."""
    if info.is_ca:
        return None
    if not info.eku or SERVER_AUTH in info.eku:
        return SERVER_AUTH
    return CLIENT_AUTH if CLIENT_AUTH in info.eku else info.eku[0]


def lint_tls(version: str, cipher: str) -> list[Finding]:
    if version in _OLD_TLS:
        return [_f(Severity.ERROR, "old-tls", f"Negotiated {version}; use TLS 1.2 or 1.3")]
    return [_f(Severity.OK, "tls", f"{version} · {cipher}")]


def _label_matches(pattern: str, host: str) -> bool:
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if not pattern.startswith("*."):
        return pattern == host
    head, _, rest = host.partition(".")
    return bool(head) and rest == pattern[2:] and "." in rest


def matches_host(sans: Iterable[str], host: str) -> bool:
    try:
        wanted = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return any(_label_matches(name, host) for name in sans if "@" not in name)
    return any(_same_ip(name, wanted) for name in sans)


def _same_ip(name: str, wanted: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    try:
        return ipaddress.ip_address(name) == wanted
    except ValueError:
        return False


def lint_transparency(info: CertInfo, public: bool) -> list[Finding]:
    """Certificate Transparency (RFC 6962) and the OCSP Must-Staple flag (RFC 7633)."""
    ref = info.sha256
    found: list[Finding] = []
    if info.scts:
        message = f"{info.scts} embedded SCT(s): logged for Certificate Transparency"
        found.append(_f(Severity.OK, "sct", message, ref))
    elif public:
        message = "No embedded SCTs; browsers require Certificate Transparency for public certs"
        found.append(_f(Severity.WARNING, "no-sct", message, ref))
    if any(e.oid == TLS_FEATURE_OID for e in info.extensions):
        message = "OCSP Must-Staple is set: the server must staple a fresh OCSP response"
        found.append(_f(Severity.INFO, "must-staple", message, ref))
    return found


def worst(findings: Iterable[Finding]) -> Severity:
    order = (Severity.ERROR, Severity.WARNING, Severity.INFO)
    present = {f.severity for f in findings}
    return next((level for level in order if level in present), Severity.OK)
