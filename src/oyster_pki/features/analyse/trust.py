from __future__ import annotations

import ipaddress
import os
import ssl
import warnings
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509 import verification

from oyster_pki.domain.constants import ANALYSE_MAX_CHAIN

# Fallbacks for frozen builds whose OpenSSL paths point at the build machine.
_BUNDLES = (
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
)
_PEM_BEGIN = b"-----BEGIN CERTIFICATE-----"
# Only the ROOT store holds anchors; the "CA" store is intermediates and must not be trusted.
_WINDOWS_ROOT = "ROOT"
_X509 = "x509_asn"
_SERVER_AUTH_OID = "1.3.6.1.5.5.7.3.1"


@dataclass(frozen=True)
class Anchor:
    cert: x509.Certificate
    source: str


@dataclass(frozen=True)
class TrustResult:
    path: list[x509.Certificate]
    anchor: Anchor | None
    strict_ok: bool
    strict_error: str


def _parse_bundle(data: bytes) -> list[x509.Certificate]:
    try:
        return x509.load_pem_x509_certificates(data) if _PEM_BEGIN in data else []
    except ValueError:
        return []


def _from_der(items: list[bytes]) -> list[x509.Certificate]:
    found: list[x509.Certificate] = []
    for der in items:
        try:
            found.append(x509.load_der_x509_certificate(der))
        except ValueError:
            continue
    return found


def _from_paths() -> list[x509.Certificate]:
    paths = ssl.get_default_verify_paths()
    files = [paths.cafile, os.environ.get(paths.openssl_cafile_env), *_BUNDLES]
    for name in files:
        if name and Path(name).is_file():
            found = _parse_bundle(Path(name).read_bytes())
            if found:
                return found
    folder = Path(paths.capath or "")
    if paths.capath and folder.is_dir():
        return [c for f in sorted(folder.glob("*.pem")) for c in _parse_bundle(f.read_bytes())]
    return []


@lru_cache(maxsize=1)
def system_roots() -> tuple[x509.Certificate, ...]:
    # Some OS stores still ship legacy roots that cryptography warns about (e.g. serial 0).
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        return _load_system()


def _tls(trust: object) -> bool:
    return trust is True or (isinstance(trust, (set, frozenset)) and _SERVER_AUTH_OID in trust)


def _load_system() -> tuple[x509.Certificate, ...]:
    enum = getattr(ssl, "enum_certificates", None)
    if enum is not None:
        ders = [der for der, enc, trust in enum(_WINDOWS_ROOT) if enc == _X509 and _tls(trust)]
        return tuple(_from_der(ders))
    context = ssl.create_default_context()
    loaded = _from_der(context.get_ca_certs(binary_form=True))
    return tuple(loaded or _from_paths())


def issued_by(child: x509.Certificate, parent: x509.Certificate) -> bool:
    if child.issuer != parent.subject:
        return False
    try:
        child.verify_directly_issued_by(parent)
    except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm):
        return False
    return True


def order_bundle(certs: list[x509.Certificate]) -> list[x509.Certificate]:
    """Files carry certificates in any order: leaf first, then up the issuer links."""
    signers = {id(p) for p in certs for c in certs if p is not c and issued_by(c, p)}
    leaves = [c for c in certs if id(c) not in signers] or certs
    ordered = [next((c for c in leaves if not _is_ca(c)), leaves[0])]
    while True:
        parent = next((c for c in certs if c not in ordered and issued_by(ordered[-1], c)), None)
        if parent is None:
            break
        ordered.append(parent)
    return ordered + [c for c in certs if c not in ordered]


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        return False


def links(served: list[x509.Certificate]) -> list[bool]:
    return [issued_by(served[i], served[i + 1]) for i in range(len(served) - 1)]


def build_path(
    leaf: x509.Certificate, pool: list[x509.Certificate], anchors: list[Anchor]
) -> tuple[list[x509.Certificate], Anchor | None]:
    """Follow signatures from the leaf through the served pool to a trusted anchor."""
    path = [leaf]
    while len(path) <= ANALYSE_MAX_CHAIN:
        current = path[-1]
        anchor = next((a for a in anchors if issued_by(current, a.cert)), None)
        if anchor is not None:
            return (path if anchor.cert == current else [*path, anchor.cert]), anchor
        parent = next((c for c in pool if c not in path and issued_by(current, c)), None)
        if parent is None:
            return path, None
        path.append(parent)
    return path, None


def _subject(host: str) -> x509.DNSName | x509.IPAddress:
    try:
        return x509.IPAddress(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        return x509.DNSName(host)


def strict_check(
    leaf: x509.Certificate,
    pool: list[x509.Certificate],
    anchors: list[Anchor],
    host: str,
    now: datetime,
) -> tuple[bool, str]:
    """RFC 5280 + CA/B profile check by cryptography's verifier (stricter than browsers)."""
    if not anchors:
        return False, "No trust anchors available"
    store = verification.Store([a.cert for a in anchors])
    builder = verification.PolicyBuilder().store(store).time(now)
    try:
        verifier = builder.max_chain_depth(ANALYSE_MAX_CHAIN).build_server_verifier(_subject(host))
        verifier.verify(leaf, pool)
    except (verification.VerificationError, ValueError) as exc:
        return False, str(exc)
    return True, ""


def evaluate(
    served: list[x509.Certificate], anchors: list[Anchor], host: str | None, now: datetime
) -> TrustResult:
    leaf, pool = served[0], served[1:]
    path, anchor = build_path(leaf, pool, anchors)
    if host is None:
        return TrustResult(path, anchor, anchor is not None, "" if anchor else "No trusted root")
    ok, error = strict_check(leaf, pool, anchors, host, now)
    return TrustResult(path, anchor, ok, error)
