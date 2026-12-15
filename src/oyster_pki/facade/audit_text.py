from __future__ import annotations

from dataclasses import asdict
from typing import Any

from oyster_pki.domain.constants import Severity
from oyster_pki.domain.grade import Grade
from oyster_pki.domain.tls_constants import ProbeState
from oyster_pki.features.analyse.http_check import HttpResult
from oyster_pki.features.analyse.probe import ProbeResult
from oyster_pki.features.analyse.report import AnalysisReport
from oyster_pki.features.analyse.tls_audit import TlsAudit

PROBE_WORD = {
    ProbeState.ACCEPTED: "yes",
    ProbeState.REFUSED: "no",
    ProbeState.UNTESTED: "not tested",
}
CIPHER_WORD = {
    ProbeState.ACCEPTED: "accepted",
    ProbeState.REFUSED: "refused",
    ProbeState.UNTESTED: "not tested",
}
GRADE_TEXT = {
    "A+": "Excellent: modern protocols, strong ciphers and HSTS",
    "A": "Strong configuration",
    "A-": "Good, with minor gaps",
    "B": "Adequate, but parts are outdated",
    "C": "Weak: fix the issues below",
    "D": "Poor",
    "E": "Poor",
    "F": "Failing: clients should not trust this",
}
_MARK = {Severity.ERROR: "✗", Severity.WARNING: "!", Severity.INFO: "i", Severity.OK: "✓"}
_DAY = 86_400


def untested_text(grade: Grade) -> str:
    return f"{grade.untested} check(s) could not run on this system" if grade.untested else ""


def grade_line(grade: Grade) -> str:
    untested = f"  ({untested_text(grade)})" if grade.untested else ""
    return f"Grade {grade.letter}: {GRADE_TEXT[grade.letter]}{untested}"


def protocol_text(results: list[ProbeResult]) -> str:
    return " · ".join(f"{r.name} {PROBE_WORD[r.state]}" for r in reversed(results))


def suite_rows(audit: TlsAudit) -> list[tuple[Severity, str, str, str]]:
    if audit.suite is None:
        return []
    return [(p.severity, p.label, p.value, p.note) for p in audit.suite.parts]


def hsts_text(result: HttpResult | None) -> str:
    if result is None:
        return "not checked"
    if result.hsts is None:
        return "missing" if result.status else f"no HTTP answer ({result.error})"
    extras = [
        n
        for n, on in (
            ("includeSubDomains", result.hsts.subdomains),
            ("preload", result.hsts.preload),
        )
        if on
    ]
    return " · ".join([f"max-age {result.hsts.max_age // _DAY} days", *extras])


def revocation_text(audit: TlsAudit) -> str:
    result = audit.revocation
    return f"{result.state.value} via {result.method}: {result.detail}" if result else "not checked"


def audit_lines(report: AnalysisReport) -> list[str]:
    grade, audit = report.grade, report.audit
    if grade is None or audit is None:
        return []
    lines = ["", grade_line(grade), *(f"  capped at {r}" for r in grade.reasons)]
    if audit.protocols:
        lines.append(f"Protocols   {protocol_text(audit.protocols)}")
    if audit.suite is not None:
        lines.append(f"Cipher      {audit.suite.name}")
        lines += [
            f"  {_MARK[s]} {label:<15} {value:<22} {note}"
            for s, label, value, note in suite_rows(audit)
        ]
    lines += [f"Weak group  {r.name}: {CIPHER_WORD[r.state]}" for r in audit.ciphers]
    if audit.http is not None:
        lines.append(f"HSTS        {hsts_text(audit.http)}")
    if audit.revocation is not None:
        lines.append(f"Revocation  {revocation_text(audit)}")
    return lines


def audit_json(report: AnalysisReport) -> dict[str, Any]:
    grade, audit = report.grade, report.audit
    if grade is None or audit is None:
        return {}
    return {
        "grade": {
            "letter": grade.letter,
            "reasons": list(grade.reasons),
            "untested": grade.untested,
        },
        "protocols": {r.name: r.state.value for r in audit.protocols},
        "cipher": [
            {"part": label, "value": value, "severity": s.value, "note": note}
            for s, label, value, note in suite_rows(audit)
        ],
        "weak_ciphers": {r.name: r.state.value for r in audit.ciphers},
        "hsts": asdict(audit.http.hsts) if audit.http and audit.http.hsts else None,
        "revocation": (
            {
                "state": audit.revocation.state.value,
                "method": audit.revocation.method,
                "detail": audit.revocation.detail,
            }
            if audit.revocation
            else None
        ),
    }
