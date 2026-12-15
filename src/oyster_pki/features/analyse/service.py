from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from oyster_pki.domain.constants import CertRole, StartTls
from oyster_pki.domain.errors import InputError
from oyster_pki.domain.inspect import utc_now
from oyster_pki.features.analyse.local import CsrInfo, csr_info, load_material
from oyster_pki.features.analyse.local import analyse_material as _analyse_material
from oyster_pki.features.analyse.remote import Target, fetch, parse_target
from oyster_pki.features.analyse.report import (
    SYSTEM_SOURCE,
    WORKSPACE_SOURCE,
    AnalysisReport,
    analyse_certs,
)
from oyster_pki.features.analyse.tls_audit import (
    ScanOptions,
    attach,
    audit_connection,
    revocation_check,
    revocation_finding,
)
from oyster_pki.features.analyse.trust import Anchor, system_roots
from oyster_pki.features.inventory.workspace import Workspace


@contextmanager
def malformed(source: str) -> Iterator[None]:
    """Certificates are parsed lazily; a broken extension must be a one-line error, not a crash."""
    try:
        yield
    except _PARSE_ERRORS as exc:
        raise InputError(f"{source}: malformed certificate ({exc})") from exc


def workspace_roots(ws: Workspace | None) -> list[x509.Certificate]:
    if ws is None:
        return []
    return [ws.cert(r.slug) for r in ws.cas() if r.role == CertRole.ROOT]


def anchors(ws: Workspace | None, use_system: bool = True) -> list[Anchor]:
    own = [Anchor(c, WORKSPACE_SOURCE) for c in workspace_roots(ws)]
    system = [Anchor(c, SYSTEM_SOURCE) for c in system_roots()] if use_system else []
    return own + system


DEFAULT_SCAN = ScanOptions()
_PARSE_ERRORS = (ValueError, TypeError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType)


def _pem(certs: list[x509.Certificate]) -> str:
    return "".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in certs)


def analyse_remote(
    target: Target,
    ws: Workspace | None,
    use_system: bool = True,
    now: datetime | None = None,
    options: ScanOptions = DEFAULT_SCAN,
) -> AnalysisReport:
    """Outbound, user-initiated: read and verify the chain, then rate the connection."""
    handshake = fetch(target, _pem(workspace_roots(ws)))
    source = f"{target.host}:{target.port}"
    if not handshake.chain:
        raise InputError(f"{source} sent no certificate")
    trust, moment = anchors(ws, use_system), now or utc_now()
    with malformed(source):
        served = [x509.load_der_x509_certificate(der) for der in handshake.chain]
        report = analyse_certs(served, trust, target.server_name, moment, source, handshake)
    audit, extra = audit_connection(target, report, options, moment)
    return attach(report, extra, audit)


def with_revocation(report: AnalysisReport, now: datetime | None = None) -> AnalysisReport:
    """Opt-in for files: asks the OCSP responder or CRL named in the certificate."""
    result, leaf = revocation_check(report, now or utc_now())
    return attach(report, [revocation_finding(result, leaf)], None)


def analyse_bytes(
    data: bytes,
    source: str,
    ws: Workspace | None,
    host: str | None = None,
    password: str = "",
    now: datetime | None = None,
) -> tuple[AnalysisReport, CsrInfo | None]:
    material = load_material(data, password)
    with malformed(source):
        report = _analyse_material(material, anchors(ws), host, now or utc_now(), source)
        return report, csr_info(material.csr) if material.csr is not None else None


def analyse_file(
    path: Path, ws: Workspace | None, host: str | None = None, password: str = ""
) -> tuple[AnalysisReport, CsrInfo | None]:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise InputError(f"Cannot read {path}: {exc}") from exc
    return analyse_bytes(data, path.name, ws, host, password)


__all__ = [
    "AnalysisReport",
    "CsrInfo",
    "ScanOptions",
    "StartTls",
    "Target",
    "analyse_bytes",
    "analyse_file",
    "analyse_remote",
    "anchors",
    "parse_target",
    "with_revocation",
]
