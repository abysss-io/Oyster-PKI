from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime

from cryptography import x509

from oyster_pki.domain.ciphers import SuiteRating, rate_suite
from oyster_pki.domain.constants import Severity, StartTls
from oyster_pki.domain.lint import Finding, worst
from oyster_pki.domain.tls_constants import HTTPS_PORT, ProbeState, RevocationState
from oyster_pki.features.analyse.http_check import HttpResult, check_http, http_findings
from oyster_pki.features.analyse.probe import ProbeResult, scan_ciphers, scan_protocols
from oyster_pki.features.analyse.remote import Handshake, Target
from oyster_pki.features.analyse.report import AnalysisReport
from oyster_pki.features.analyse.revocation import RevocationResult, check_revocation

_OLD_PROTOCOLS = {"TLS 1.0": "proto-tls1.0", "TLS 1.1": "proto-tls1.1"}
_TLS13 = "TLS 1.3"
_HTTP_ALPN = ("h2", "http/1.1")
CIPHER_SEVERITY = {
    "accepts-null": Severity.ERROR,
    "accepts-anon": Severity.ERROR,
    "accepts-export": Severity.ERROR,
    "accepts-rc4": Severity.ERROR,
    "accepts-3des": Severity.WARNING,
    "accepts-nofs": Severity.WARNING,
    "accepts-cbc": Severity.INFO,
}
_REVOCATION = {
    RevocationState.GOOD: (Severity.OK, "revocation"),
    RevocationState.REVOKED: (Severity.ERROR, "revoked"),
    RevocationState.UNKNOWN: (Severity.WARNING, "revocation-unknown"),
    RevocationState.UNVERIFIED: (Severity.WARNING, "revocation-unverified"),
    RevocationState.FAILED: (Severity.WARNING, "revocation-failed"),
    RevocationState.UNCHECKED: (Severity.INFO, "revocation-unchecked"),
}


@dataclass(frozen=True)
class ScanOptions:
    """protocols and http stay on the address the user entered; revocation contacts the CA."""

    protocols: bool = True
    deep: bool = False
    http: bool = True
    revocation: bool = False


@dataclass(frozen=True)
class TlsAudit:
    suite: SuiteRating | None = None
    protocols: list[ProbeResult] = field(default_factory=list)
    ciphers: list[ProbeResult] = field(default_factory=list)
    http: HttpResult | None = None
    revocation: RevocationResult | None = None

    @property
    def untested(self) -> int:
        return sum(p.state == ProbeState.UNTESTED for p in self.protocols + self.ciphers)


def _suite_findings(suite: SuiteRating) -> list[Finding]:
    found = [
        Finding(p.severity, p.code, f"{p.label}: {p.value} ({p.note})") for p in suite.problems
    ]
    if not found:
        found.append(
            Finding(Severity.OK, "cipher", f"{suite.name}: forward secret and authenticated")
        )
    return found


def _protocol_findings(results: list[ProbeResult], negotiated: str) -> list[Finding]:
    found: list[Finding] = []
    for result in results:
        if result.state == ProbeState.ACCEPTED and result.name in _OLD_PROTOCOLS:
            message = f"Accepts {result.name}, deprecated by RFC 8996"
            found.append(Finding(Severity.WARNING, _OLD_PROTOCOLS[result.name], message))
        elif result.state == ProbeState.UNTESTED:
            found.append(
                Finding(Severity.INFO, "untested", f"{result.name} not tested: {result.detail}")
            )
    tls13 = next((r for r in results if r.name == _TLS13), None)
    if negotiated != "TLSv1.3" and tls13 is not None and tls13.state == ProbeState.REFUSED:
        found.append(Finding(Severity.WARNING, "no-tls13", "TLS 1.3 is not supported"))
    return found


def _cipher_findings(results: list[ProbeResult]) -> list[Finding]:
    found: list[Finding] = []
    for result in results:
        if result.state == ProbeState.ACCEPTED:
            message = f"Accepts {result.name} ciphers ({result.detail})"
            found.append(Finding(CIPHER_SEVERITY[result.code], result.code, message))
        elif result.state == ProbeState.UNTESTED:
            found.append(
                Finding(Severity.INFO, "untested", f"{result.name} not tested: {result.detail}")
            )
    if results and not any(r.state == ProbeState.ACCEPTED for r in results):
        found.append(Finding(Severity.OK, "weak-ciphers", "No weak cipher group was accepted"))
    return found


def revocation_finding(result: RevocationResult, leaf: str) -> Finding:
    severity, code = _REVOCATION[result.state]
    return Finding(severity, code, f"Revocation ({result.method}): {result.detail}", leaf)


def _alpn_finding(shake: Handshake) -> list[Finding]:
    if shake.alpn == "h2":
        return [Finding(Severity.OK, "alpn", "Offers HTTP/2 (ALPN h2)")]
    if shake.alpn:
        return [Finding(Severity.INFO, "alpn", f"ALPN {shake.alpn} only, no HTTP/2")]
    return []


def wants_http(target: Target, shake: Handshake) -> bool:
    return target.starttls == StartTls.NONE and (
        target.port == HTTPS_PORT or shake.alpn in _HTTP_ALPN
    )


def _leaf_and_issuer(report: AnalysisReport) -> tuple[x509.Certificate, x509.Certificate] | None:
    if len(report.nodes) < 2 or report.nodes[0].role != "leaf":
        return None
    leaf, issuer = (x509.load_pem_x509_certificate(n.info.pem.encode()) for n in report.nodes[:2])
    return leaf, issuer


def revocation_check(report: AnalysisReport, now: datetime) -> tuple[RevocationResult, str]:
    pair = _leaf_and_issuer(report)
    if pair is None:
        result = RevocationResult(RevocationState.UNCHECKED, "-", "no leaf with a known issuer")
        return result, ""
    info = report.nodes[0].info
    return check_revocation(*pair, (info.ocsp, info.crl), now), info.sha256


def audit_connection(
    target: Target, report: AnalysisReport, options: ScanOptions, now: datetime
) -> tuple[TlsAudit, list[Finding]]:
    shake = report.handshake
    if shake is None:
        return TlsAudit(), []
    leaf_key = report.nodes[0].info.key if report.nodes else ""
    suite = rate_suite(shake.cipher, shake.bits, leaf_key) if shake.cipher else None
    found = (_suite_findings(suite) if suite else []) + _alpn_finding(shake)
    protocols = scan_protocols(target) if options.protocols else []
    ciphers = scan_ciphers(target) if options.deep else []
    found += _protocol_findings(protocols, shake.version) + _cipher_findings(ciphers)
    http = check_http(target) if options.http and wants_http(target, shake) else None
    found += http_findings(http) if http else []
    revocation = None
    if options.revocation:
        revocation, leaf = revocation_check(report, now)
        found.append(revocation_finding(revocation, leaf))
    return TlsAudit(suite, protocols, ciphers, http, revocation), found


def attach(report: AnalysisReport, extra: list[Finding], audit: TlsAudit | None) -> AnalysisReport:
    findings = report.findings + extra
    nodes = [
        replace(n, status=worst(f for f in findings if f.cert == n.info.sha256))
        for n in report.nodes
    ]
    return replace(report, findings=findings, nodes=nodes, audit=audit)
