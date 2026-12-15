from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING

from cryptography import x509

from oyster_pki.domain.constants import Severity
from oyster_pki.domain.grade import Grade
from oyster_pki.domain.grade import grade as compute_grade
from oyster_pki.domain.inspect import CertInfo, inspect
from oyster_pki.domain.lint import (
    SERVER_AUTH,
    Finding,
    lint_ca,
    lint_chain,
    lint_crypto,
    lint_duplicates,
    lint_leaf,
    lint_tls,
    lint_transparency,
    lint_validity,
    worst,
)
from oyster_pki.features.analyse.remote import Handshake
from oyster_pki.features.analyse.trust import Anchor, TrustResult, evaluate, links

if TYPE_CHECKING:
    from oyster_pki.features.analyse.tls_audit import TlsAudit

SYSTEM_SOURCE = "system trust store"
WORKSPACE_SOURCE = "Oyster workspace"


@dataclass(frozen=True)
class ChainNode:
    info: CertInfo
    role: str
    origin: str
    status: Severity


@dataclass(frozen=True)
class Checks:
    """purpose None: the set holds only CAs, so end-entity rules do not apply."""

    purpose: str | None = SERVER_AUTH
    order: bool = True


@dataclass(frozen=True)
class AnalysisReport:
    source: str
    host: str | None
    nodes: list[ChainNode]
    unused: list[CertInfo]
    findings: list[Finding]
    handshake: Handshake | None = None
    anchor: str = ""
    notes: list[str] = field(default_factory=list)
    audit: TlsAudit | None = None

    @property
    def verdict(self) -> Severity:
        return worst(self.findings)

    @property
    def grade(self) -> Grade | None:
        """Only a live connection gets a letter; files have no protocol or cipher to rate."""
        if self.handshake is None:
            return None
        return compute_grade(self.findings, self.audit.untested if self.audit else 0)

    @property
    def trusted(self) -> bool:
        return bool(self.anchor)


def _role(index: int, info: CertInfo, last: bool, anchored: bool) -> str:
    if not info.is_ca and index == 0:
        return "leaf"
    return "root" if last and (anchored or info.self_signed) else "intermediate"


def _origin(cert: x509.Certificate, served: list[x509.Certificate], anchor: Anchor | None) -> str:
    if cert in served:
        return "sent by server"
    return f"from {anchor.source}" if anchor else "found"


def _cert_findings(infos: list[CertInfo], now: datetime) -> list[Finding]:
    found: list[Finding] = []
    for index, info in enumerate(infos):
        found += lint_validity(info, now) + lint_crypto(info)
        if index > 0:
            found += lint_ca(info)
    return found


def _trust_findings(trust: TrustResult, served: list[CertInfo], host: str | None) -> list[Finding]:
    leaf = served[0]
    if trust.anchor is None:
        hint = f"; the issuer is published at {leaf.ca_issuers[0]}" if leaf.ca_issuers else ""
        message = f"No path to a trusted root{hint}"
        return [Finding(Severity.ERROR, "untrusted", message, leaf.sha256)]
    name = inspect(trust.anchor.cert).common_name
    found = [Finding(Severity.OK, "trusted", f"Chains to {name} ({trust.anchor.source})")]
    if host and not trust.strict_ok:
        message = f"Strict RFC 5280 check failed: {trust.strict_error}"
        found.append(Finding(Severity.WARNING, "strict", message, leaf.sha256))
    return found


def _tls_findings(handshake: Handshake | None) -> list[Finding]:
    if handshake is None:
        return []
    found = lint_tls(handshake.version, handshake.cipher)
    if handshake.os_verified:
        found.append(Finding(Severity.OK, "os-trust", "This system's TLS stack accepts it"))
    else:
        message = f"This system's TLS stack rejects it: {handshake.os_error}"
        found.append(Finding(Severity.ERROR, "os-trust", message))
    if not handshake.full_chain:
        note = "Only the leaf could be read (Python without chain access)"
        found.append(Finding(Severity.INFO, "leaf-only", note))
    return found


def analyse_certs(
    served: list[x509.Certificate],
    anchors: list[Anchor],
    host: str | None,
    now: datetime,
    source: str,
    handshake: Handshake | None = None,
    checks: Checks = Checks(),
) -> AnalysisReport:
    trust = evaluate(served, anchors, host, now)
    infos = [inspect(c) for c in served]
    path_infos = [inspect(c) for c in trust.path]
    public = trust.anchor is not None and trust.anchor.source == SYSTEM_SOURCE
    findings = _cert_findings(path_infos, now)
    if checks.purpose is not None:
        findings += lint_leaf(infos[0], host, checks.purpose, public)
        findings += lint_transparency(infos[0], public)
    findings += lint_duplicates(infos)
    if checks.order:
        findings += lint_chain(infos, links(served))
    findings += _trust_findings(trust, infos, host) + _tls_findings(handshake)
    nodes = _nodes(trust, served, path_infos, findings)
    unused = [i for c, i in zip(served, infos, strict=True) if c not in trust.path]
    anchor = trust.anchor.source if trust.anchor else ""
    return AnalysisReport(source, host, nodes, unused, findings, handshake, anchor)


def _nodes(
    trust: TrustResult, served: list[x509.Certificate], infos: list[CertInfo], found: list[Finding]
) -> list[ChainNode]:
    nodes: list[ChainNode] = []
    last = len(trust.path) - 1
    for index, (cert, info) in enumerate(zip(trust.path, infos, strict=True)):
        own = [f for f in found if f.cert == info.sha256]
        role = _role(index, info, index == last, trust.anchor is not None)
        nodes.append(ChainNode(info, role, _origin(cert, served, trust.anchor), worst(own)))
    return nodes
