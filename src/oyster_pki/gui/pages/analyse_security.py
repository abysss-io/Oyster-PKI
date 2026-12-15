from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QGridLayout, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from oyster_pki.domain.constants import Severity
from oyster_pki.domain.grade import Grade
from oyster_pki.domain.lint import Finding
from oyster_pki.domain.tls_constants import ProbeState
from oyster_pki.facade.audit_text import CIPHER_WORD, GRADE_TEXT, suite_rows, untested_text
from oyster_pki.features.analyse.probe import ProbeResult
from oyster_pki.features.analyse.report import AnalysisReport
from oyster_pki.features.analyse.tls_audit import CIPHER_SEVERITY, TlsAudit
from oyster_pki.gui.pages.chain_view import SEVERITY_CHIP
from oyster_pki.gui.theme import SPACE_L, SPACE_M, SPACE_S, SPACE_XS
from oyster_pki.gui.widgets import chip, facts, label

GRADE_SIZE = 88
SUITE_COLUMNS = 4
CHIP_COLUMNS = 3
KIND = {
    Severity.ERROR: "danger",
    Severity.WARNING: "warning",
    Severity.INFO: "accent",
    Severity.OK: "success",
}
_MODERN = ("TLS 1.3", "TLS 1.2")
_REVOCATION_CODES = (
    "revocation",
    "revoked",
    "revocation-unknown",
    "revocation-unverified",
    "revocation-failed",
    "revocation-unchecked",
)
_FACTS = {
    "HSTS": (("hsts", "hsts-short", "hsts-missing", "http-unchecked"), "Not checked"),
    "HTTP/2": (("alpn",), "No ALPN"),
    "Transparency": (("sct", "no-sct"), "No SCTs (private CA)"),
    "Must-Staple": (("must-staple",), "Not set"),
    "Revocation": (_REVOCATION_CODES, "Not checked · tick Check revocation"),
}


def protocol_kind(result: ProbeResult) -> tuple[str, str]:
    """Modern versions should be on and old ones off; anything else is flagged."""
    if result.state == ProbeState.UNTESTED:
        return "muted", f"{result.name} · not tested"
    on = result.state == ProbeState.ACCEPTED
    good = on == (result.name in _MODERN)
    kind = "success" if good else ("warning" if result.name == "TLS 1.3" else "danger")
    return kind, f"{result.name} · {'on' if on else 'off'}"


def cipher_kind(result: ProbeResult) -> str:
    if result.state == ProbeState.UNTESTED:
        return "muted"
    return "success" if result.state == ProbeState.REFUSED else KIND[CIPHER_SEVERITY[result.code]]


def _row(*widgets: QWidget) -> QWidget:
    box = QWidget()
    row = QHBoxLayout(box)
    row.setContentsMargins(0, 0, 0, 0)
    row.setSpacing(SPACE_S)
    for widget in widgets:
        row.addWidget(widget)
    row.addStretch(1)
    return box


def _tile(severity: Severity, caption: str, value: str, note: str) -> QFrame:
    frame = QFrame()
    frame.setProperty("role", "tile")
    column = QVBoxLayout(frame)
    column.setContentsMargins(SPACE_M, SPACE_M, SPACE_M, SPACE_M)
    column.setSpacing(SPACE_XS)
    top = QHBoxLayout()
    top.addWidget(label(caption.upper(), "overline", selectable=False), 1)
    top.addWidget(chip_for(severity))
    column.addLayout(top)
    column.addWidget(plain(value, "lead"))
    column.addWidget(plain(note, "caption"))
    return frame


def chip_for(severity: Severity) -> QLabel:
    words = {Severity.ERROR: "Weak", Severity.WARNING: "Fair", Severity.INFO: "Note"}
    return chip(words.get(severity, "Strong"), KIND[severity])


class SecurityPanel(QWidget):
    """The grade, protocol support, cipher-suite breakdown and HTTP/revocation facts."""

    def __init__(self) -> None:
        super().__init__()
        self.badge = QLabel("-")
        self.badge.setAccessibleName("Security grade")
        self.badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.badge.setFixedSize(GRADE_SIZE, GRADE_SIZE)
        self.headline = plain("", "heading")
        self.reasons = plain("", "caption")
        self.body = QVBoxLayout()
        self.body.setContentsMargins(0, 0, 0, 0)
        self.body.setSpacing(SPACE_L)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE_L)
        layout.addWidget(self._top())
        layout.addLayout(self.body)
        self.setVisible(False)

    def _top(self) -> QWidget:
        text = QWidget()
        column = QVBoxLayout(text)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(SPACE_XS)
        column.addWidget(label("SECURITY GRADE", "overline", selectable=False))
        column.addWidget(self.headline)
        column.addWidget(self.reasons)
        column.addStretch(1)
        box = QWidget()
        row = QHBoxLayout(box)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(SPACE_L)
        row.addWidget(self.badge, 0, Qt.AlignmentFlag.AlignTop)
        row.addWidget(text, 1)
        return box

    def show_report(self, report: AnalysisReport) -> None:
        grade, audit = report.grade, report.audit
        self.setVisible(grade is not None and audit is not None)
        if grade is None or audit is None:
            return
        self._grade(grade)
        self._clear()
        for section in self._sections(audit, report.findings):
            self.body.addWidget(section)

    def _grade(self, grade: Grade) -> None:
        self.badge.setText(grade.letter)
        self.badge.setProperty("grade", KIND[grade.severity])
        self.badge.style().unpolish(self.badge)
        self.badge.style().polish(self.badge)
        self.headline.setText(GRADE_TEXT[grade.letter])
        lines = [f"Capped at {reason}" for reason in grade.reasons]
        self.reasons.setText("\n".join(lines + ([untested_text(grade)] if grade.untested else [])))
        self.reasons.setVisible(bool(self.reasons.text()))

    def _clear(self) -> None:
        while self.body.count():
            item = self.body.takeAt(0)
            widget = item.widget() if item is not None else None
            if widget is not None:
                widget.deleteLater()

    def _sections(self, audit: TlsAudit, findings: list[Finding]) -> list[QWidget]:
        sections: list[QWidget] = []
        if audit.protocols:
            pairs = map(protocol_kind, reversed(audit.protocols))
            chips = [chip(text, kind) for kind, text in pairs]
            sections.append(_titled("PROTOCOLS", _row(*chips)))
        if audit.suite is not None:
            title = f"CIPHER SUITE · {audit.suite.name}"
            sections.append(_titled(title, self._suite(audit)))
        if audit.ciphers:
            sections.append(_titled("WEAK CIPHER GROUPS (DEEP SCAN)", _cipher_chips(audit)))
        sections.append(_titled("HTTP, TRANSPARENCY AND REVOCATION", _facts(findings)))
        return sections

    def _suite(self, audit: TlsAudit) -> QWidget:
        box = QWidget()
        grid = QGridLayout(box)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setSpacing(SPACE_S)
        for index, row in enumerate(suite_rows(audit)):
            grid.addWidget(_tile(*row), index // SUITE_COLUMNS, index % SUITE_COLUMNS)
            grid.setColumnStretch(index % SUITE_COLUMNS, 1)
        return box


def _titled(title: str, body: QWidget) -> QWidget:
    box = QWidget()
    column = QVBoxLayout(box)
    column.setContentsMargins(0, 0, 0, 0)
    column.setSpacing(SPACE_S)
    column.addWidget(label(title, "overline", selectable=False))
    column.addWidget(body)
    return box


def _cipher_chips(audit: TlsAudit) -> QWidget:
    chips = [chip(f"{r.name} · {CIPHER_WORD[r.state]}", cipher_kind(r)) for r in audit.ciphers]
    box = QWidget()
    grid = QGridLayout(box)
    grid.setContentsMargins(0, 0, 0, 0)
    grid.setSpacing(SPACE_S)
    for index, item in enumerate(chips):
        grid.addWidget(
            item, index // CHIP_COLUMNS, index % CHIP_COLUMNS, Qt.AlignmentFlag.AlignLeft
        )
    grid.setColumnStretch(CHIP_COLUMNS, 1)
    return box


def plain(text: str, role: str = "") -> QLabel:
    """Server and certificate data must never be read as Qt rich text."""
    item = label(text, role)
    item.setTextFormat(Qt.TextFormat.PlainText)
    return item


def _finding_row(findings: list[Finding], codes: tuple[str, ...], fallback: str) -> QWidget:
    found = next((f for f in findings if f.code in codes), None)
    if found is None:
        return _row(chip(fallback, "muted"))
    word, kind = SEVERITY_CHIP[found.severity]
    box = QWidget()
    row = QHBoxLayout(box)
    row.setContentsMargins(0, 0, 0, 0)
    row.setSpacing(SPACE_S)
    row.addWidget(chip(word, kind), 0, Qt.AlignmentFlag.AlignTop)
    row.addWidget(plain(found.message), 1)
    return box


def _facts(findings: list[Finding]) -> QWidget:
    box = facts([(name, _finding_row(findings, *spec)) for name, spec in _FACTS.items()])
    grid = box.layout()
    if grid is not None:
        grid.setContentsMargins(0, 0, 0, 0)
    return box
