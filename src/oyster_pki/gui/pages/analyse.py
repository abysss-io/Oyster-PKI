from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from oyster_pki.domain.constants import Severity, StartTls
from oyster_pki.domain.lint import Finding
from oyster_pki.facade.analyse_text import SEVERITY_MARK, VERDICT_TEXT, unused_text
from oyster_pki.features.analyse.report import AnalysisReport
from oyster_pki.gui.pages.analyse_commands import AnalyseCommands
from oyster_pki.gui.pages.analyse_security import SecurityPanel
from oyster_pki.gui.pages.cert_pane import CertPane
from oyster_pki.gui.pages.chain_view import SEVERITY_CHIP, ChainView
from oyster_pki.gui.theme import SPACE_S, SPACE_XS, active_tokens
from oyster_pki.gui.widgets import (
    BasePage,
    Shell,
    button,
    card,
    card_header,
    chip,
    combo,
    header,
    label,
    page_layout,
    secret_edit,
    set_chip,
)

PORT_MAX = 65_535
REVOCATION_TIP = "Ask the OCSP responder or CRL named in the certificate: contacts the CA"
DETAILS_MIN_HEIGHT = 360
_CERT_ROLE = Qt.ItemDataRole.UserRole


class AnalysePage(BasePage):
    """Check a server's TLS chain or local certificate files, with a clickable chain."""

    def __init__(self, shell: Shell) -> None:
        super().__init__()
        self.shell = shell
        self.commands = AnalyseCommands(shell, self)
        self.report: AnalysisReport | None = None
        self._make_inputs()
        self.trust = label("", "caption")
        self.verdict = chip("No analysis yet")
        self.summary = label("", "muted")
        self.findings = QListWidget()
        self.findings.setAccessibleName("Findings")
        self.findings.setWordWrap(True)
        self.findings.itemActivated.connect(self._finding_picked)
        self.findings.itemClicked.connect(self._finding_picked)
        self.security = SecurityPanel()
        self.chain = ChainView()
        self.pane = CertPane(self.commands.copy_pem, self.commands.save_pem)
        self.chain.selected.connect(self._node_picked)
        self._build()

    def _make_inputs(self) -> None:
        self.address = QLineEdit()
        self.address.setPlaceholderText("example.com, host:port, [ipv6]:port or https://…")
        self.address.returnPressed.connect(self.commands.run_remote)
        self.port = QSpinBox()
        self.port.setRange(0, PORT_MAX)
        self.port.setSpecialValueText("auto")
        self.starttls = combo([(s.value, s.value) for s in StartTls])
        self.sni = QLineEdit()
        self.sni.setPlaceholderText("SNI (optional)")
        self.system = QCheckBox("Trust the system's root store")
        self.system.setChecked(True)
        self._make_checks()
        self.host = QLineEdit()
        self.host.setPlaceholderText("Check the leaf against this host name (optional)")
        self.password = secret_edit("Key or PKCS#12 password (optional)")
        self.buttons = {
            "remote": button("Analyse", "primary", "Connect, fetch the chain and check it"),
            "file": button("Open file…", "primary", "PEM, DER, PKCS#7, PKCS#12, CSR or key"),
        }
        self.buttons["remote"].clicked.connect(self.commands.run_remote)
        self.buttons["file"].clicked.connect(self.commands.run_file)

    def _make_checks(self) -> None:
        self.deep = _check("Deep cipher scan", "Also offer RC4, 3DES, CBC and other weak groups")
        self.http = _check("Read HSTS", "One HTTP request to the same address", checked=True)
        self.revocation = _check("Check revocation", REVOCATION_TIP)
        self.file_revocation = _check("Check revocation", REVOCATION_TIP)

    def _inputs(self) -> QTabWidget:
        tabs = QTabWidget()
        tabs.addTab(self._remote_tab(), "Server (host:port)")
        tabs.addTab(self._file_tab(), "Local file")
        return tabs

    def _row(self, *widgets: QWidget, stretch: int = 0) -> QWidget:
        bar = QWidget()
        row = QHBoxLayout(bar)
        row.setContentsMargins(0, SPACE_S, 0, 0)
        row.setSpacing(SPACE_S)
        for position, widget in enumerate(widgets):
            row.addWidget(widget, 1 if position == stretch else 0)
        if stretch < 0:
            row.addStretch(1)
        return bar

    def _remote_tab(self) -> QWidget:
        body = QWidget()
        column = QVBoxLayout(body)
        column.setContentsMargins(0, 0, 0, 0)
        column.addWidget(self._row(self.address, self.port, self.buttons["remote"]))
        starttls = label("STARTTLS", "muted", selectable=False)
        column.addWidget(self._row(starttls, self.starttls, self.sni, self.system, stretch=2))
        checks = label("CHECKS", "muted", selectable=False)
        column.addWidget(self._row(checks, self.http, self.deep, self.revocation, stretch=-1))
        column.addWidget(self.trust)
        return body

    def _file_tab(self) -> QWidget:
        body = QWidget()
        column = QVBoxLayout(body)
        column.setContentsMargins(0, 0, 0, 0)
        column.addWidget(self._row(self.host, self.password, self.buttons["file"]))
        column.addWidget(self._row(self.file_revocation, stretch=-1))
        column.addWidget(
            label(
                "Offline unless revocation is ticked. A key in the file is checked against the "
                "leaf.",
                "caption",
            )
        )
        return body

    def _build(self) -> None:
        content = QWidget()
        layout = page_layout(content)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(content)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)
        subtitle = "Validate a server's chain or inspect certificates, keys and CSRs."
        layout.addWidget(header("Analyse", subtitle, "analyse", self.shell.dialogs))
        layout.addWidget(card(card_header("Target"), self._inputs()))
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(
            self._titled("FINDINGS · CLICK ONE TO SEE ITS CERTIFICATE", self.findings)
        )
        splitter.addWidget(self.pane)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 3)
        splitter.setMinimumHeight(DETAILS_MIN_HEIGHT)
        chain = self._titled("CHAIN · LEAF → ROOT · CLICK A CERTIFICATE", self.chain)
        result = card(
            card_header("Result", self.verdict),
            self.summary,
            self.security,
            chain,
            splitter,
            grow=splitter,
        )
        layout.addWidget(result, 1)

    def _titled(self, title: str, widget: QWidget) -> QWidget:
        box = QWidget()
        column = QVBoxLayout(box)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(SPACE_XS)
        column.addWidget(label(title, "overline", selectable=False))
        column.addWidget(widget, 1)
        return box

    def refresh(self) -> None:
        own, system = self.shell.controller.trust_counts()
        self.trust.setText(
            f"Outbound, only when you click Analyse · trust anchors: {own} workspace and "
            f"{system} system root(s)"
        )

    def show_report(self, report: AnalysisReport, csr: list[str] | None = None) -> None:
        self.report = report
        set_chip(self.verdict, VERDICT_TEXT[report.verdict], SEVERITY_CHIP[report.verdict][1])
        self.summary.setText(self._summary(report, csr))
        self.findings.clear()
        for finding in report.findings:
            self.findings.addItem(self._finding_item(finding))
        self.security.show_report(report)
        self.chain.set_nodes(report.nodes)
        if not report.nodes:
            self.pane.show_cert(None)

    def _summary(self, report: AnalysisReport, csr: list[str] | None) -> str:
        parts = [report.source]
        shake = report.handshake
        if shake is not None:
            alpn = f" · ALPN {shake.alpn}" if shake.alpn else ""
            parts.append(
                f"{shake.address} · {shake.version} · {shake.cipher}{alpn} · {shake.elapsed_ms} ms"
            )
        parts += report.notes
        parts += [f"Also sent, off the trusted path: {unused_text(i)}" for i in report.unused]
        return "\n".join(parts + (csr or []))

    def _finding_item(self, finding: Finding) -> QListWidgetItem:
        item = QListWidgetItem(f"{SEVERITY_MARK[finding.severity]}  {finding.message}")
        item.setData(_CERT_ROLE, finding.cert)
        colors = {
            Severity.ERROR: active_tokens().danger,
            Severity.WARNING: active_tokens().warning,
            Severity.OK: active_tokens().success,
        }
        if finding.severity in colors:
            item.setForeground(QBrush(QColor(colors[finding.severity])))
        return item

    def _finding_picked(self, item: QListWidgetItem) -> None:
        fingerprint = item.data(_CERT_ROLE)
        nodes = self.report.nodes if self.report else []
        index = next((i for i, n in enumerate(nodes) if n.info.sha256 == fingerprint), -1)
        if index >= 0:
            self.chain.select(index)

    def _node_picked(self, index: int) -> None:
        nodes = self.report.nodes if self.report else []
        self.pane.show_cert(nodes[index].info if 0 <= index < len(nodes) else None)


def _check(text: str, tip: str, checked: bool = False) -> QCheckBox:
    box = QCheckBox(text)
    box.setToolTip(tip)
    box.setChecked(checked)
    return box
