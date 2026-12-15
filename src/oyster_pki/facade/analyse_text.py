from __future__ import annotations

from datetime import datetime
from typing import Any

from oyster_pki.domain.constants import Severity
from oyster_pki.domain.inspect import CertInfo, utc_now
from oyster_pki.facade.audit_text import audit_json, audit_lines
from oyster_pki.features.analyse.local import CsrInfo
from oyster_pki.features.analyse.remote import Handshake
from oyster_pki.features.analyse.report import AnalysisReport, ChainNode

SEVERITY_MARK = {
    Severity.ERROR: "✗",
    Severity.WARNING: "!",
    Severity.INFO: "i",
    Severity.OK: "✓",
}
VERDICT_TEXT = {
    Severity.ERROR: "Problems found",
    Severity.WARNING: "Works, with warnings",
    Severity.INFO: "Healthy (notes)",
    Severity.OK: "Healthy",
}


def validity(info: CertInfo, now: datetime) -> str:
    left = info.days_left(now)
    state = f"{left} days left" if left >= 0 else f"expired {-left} days ago"
    return f"{info.not_before:%Y-%m-%d} → {info.not_after:%Y-%m-%d}  ({state})"


def cert_rows(info: CertInfo, now: datetime | None = None) -> list[tuple[str, str]]:
    rows = [
        ("Subject", info.subject),
        ("Issuer", info.issuer),
        ("Valid", validity(info, now or utc_now())),
        ("Key", info.key),
        ("Signature", info.signature),
        ("Names", ", ".join(info.sans) or "-"),
        ("Usage", ", ".join(info.eku) or "-"),
        ("CA", f"yes (pathLen {info.path_length})" if info.is_ca else "no"),
        ("Serial", info.serial),
        ("SHA-256", info.sha256),
        ("SHA-1", info.sha1),
        ("SKI", info.ski or "-"),
        ("AKI", info.aki or "-"),
        ("OCSP", ", ".join(info.ocsp) or "-"),
        ("CA issuers", ", ".join(info.ca_issuers) or "-"),
        ("CRL", ", ".join(info.crl) or "-"),
        ("SCTs", str(info.scts)),
    ]
    return rows


def extension_rows(info: CertInfo) -> list[tuple[str, str]]:
    return [(f"{e.name}{' (critical)' if e.critical else ''}", e.value) for e in info.extensions]


def node_title(node: ChainNode) -> str:
    return f"{node.role.upper():<12} {node.info.common_name}"


def handshake_text(shake: Handshake) -> str:
    alpn = f" · ALPN {shake.alpn}" if shake.alpn else ""
    return f"{shake.address} · {shake.version} · {shake.cipher}{alpn} · {shake.elapsed_ms} ms"


def unused_text(info: CertInfo) -> str:
    return f"{info.common_name} (cross-signed by {info.issuer_name})"


def report_lines(report: AnalysisReport) -> list[str]:
    lines = [f"{report.source}: {VERDICT_TEXT[report.verdict]}"]
    if report.handshake is not None:
        lines.append(handshake_text(report.handshake))
    lines += [*report.notes, *audit_lines(report), "", "Chain"]
    for index, node in enumerate(report.nodes):
        mark = SEVERITY_MARK[node.status]
        lines.append(f"  {'   ' * index}└ {mark} {node_title(node)}  [{node.origin}]")
    lines += [f"  also sent, off the trusted path: {unused_text(i)}" for i in report.unused]
    lines += ["", "Findings"]
    lines += [f"  {SEVERITY_MARK[f.severity]} {f.message}" for f in report.findings]
    return lines


def csr_lines(info: CsrInfo) -> list[str]:
    ok = "valid" if info.signature_ok else "INVALID"
    lines = [
        "Certificate signing request",
        f"  Subject    {info.subject}",
        f"  Key        {info.key}",
        f"  Names      {', '.join(info.sans) or '-'}",
        f"  Signature  {ok}",
    ]
    return lines + [f"  {e.name:<10} {e.value}" for e in info.extensions]


def _cert_json(info: CertInfo) -> dict[str, Any]:
    data = {key.lower().replace(" ", "_").replace("-", ""): value for key, value in cert_rows(info)}
    return {
        **data,
        "not_before": info.not_before.isoformat(),
        "not_after": info.not_after.isoformat(),
    }


def report_json(report: AnalysisReport) -> dict[str, Any]:
    shake = report.handshake
    return {
        "source": report.source,
        "verdict": report.verdict.value,
        "trusted_by": report.anchor or None,
        "tls": (
            {"version": shake.version, "cipher": shake.cipher, "alpn": shake.alpn}
            if shake
            else None
        ),
        "chain": [{"role": n.role, "origin": n.origin, **_cert_json(n.info)} for n in report.nodes],
        "findings": [
            {"severity": f.severity.value, "code": f.code, "message": f.message, "cert": f.cert}
            for f in report.findings
        ],
        **audit_json(report),
    }
