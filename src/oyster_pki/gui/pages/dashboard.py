from __future__ import annotations

from datetime import datetime, timezone

from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from oyster_pki.domain.constants import DEFAULT_EXPIRY_WINDOW_DAYS, CertRole
from oyster_pki.facade.controller import Stats
from oyster_pki.facade.vault_actions import VaultStatus
from oyster_pki.gui.constants import STAT_ICON_SIZE, Page
from oyster_pki.gui.copy_support import enable_copy
from oyster_pki.gui.theme import SPACE_L, SPACE_S, active_tokens
from oyster_pki.gui.widgets import (
    BasePage,
    Shell,
    button,
    button_row,
    card,
    card_header,
    chip,
    header,
    icon_label,
    label,
    page_layout,
    set_chip,
)

_STATS = (
    ("total", "Certificates", "certificates"),
    ("cas", "Certificate authorities", "shield"),
    ("expiring", f"Expiring within {DEFAULT_EXPIRY_WINDOW_DAYS} days", "clock"),
    ("revoked", "Revoked", "ban"),
)
_ALERT = {"expiring": "warning", "revoked": "danger"}
_EXPIRY_COLUMNS = ["Name", "Role", "Expires", "Days left"]
_POSTURE = ("roots", "unlock", "key_file", "totp")
_POSTURE_TITLES = {
    "roots": "Root keys sealed",
    "unlock": "Vault unlock",
    "key_file": "Key file",
    "totp": "Authenticator",
}


def _expiry_table() -> QTableWidget:
    table = QTableWidget(0, len(_EXPIRY_COLUMNS))
    table.setHorizontalHeaderLabels(_EXPIRY_COLUMNS)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.verticalHeader().setVisible(False)
    enable_copy(table)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
    return table


def posture(status: VaultStatus | None) -> dict[str, tuple[str, str]]:
    if status is None:
        return {key: ("No vault", "warning") for key in _POSTURE}
    policy = status.policy
    sealed = len(status.sealed)
    unlock = f"{policy.threshold} of {len(policy.custodians)}" if policy.split else "1 passphrase"
    return {
        "roots": (f"{sealed} sealed", "success" if sealed else "warning"),
        "unlock": (unlock, "success" if policy.split else "muted"),
        "key_file": ("Required", "success") if policy.key_file_id else ("Off", "muted"),
        "totp": ("Required", "success") if policy.totp else ("Off", "muted"),
    }


class DashboardPage(BasePage):
    def __init__(self, shell: Shell) -> None:
        super().__init__()
        self.shell = shell
        self.values: dict[str, QLabel] = {}
        self.posture: dict[str, QLabel] = {key: chip("—") for key in _POSTURE}
        self.expiring = _expiry_table()
        self.no_expiry = label("Nothing expires in the next 30 days.", "muted")
        layout = page_layout(self)
        subtitle = "Your private certificate authority at a glance."
        layout.addWidget(header("Dashboard", subtitle, "home", shell.dialogs))
        layout.addWidget(self._stats())
        row = QHBoxLayout()
        row.setSpacing(SPACE_L)
        row.addWidget(self._actions(), 3)
        row.addWidget(self._posture_card(), 2)
        layout.addLayout(row)
        expiring = card(
            card_header("Expiring soon"), self.no_expiry, self.expiring, grow=self.expiring
        )
        layout.addWidget(expiring, 1)

    def _stats(self) -> QWidget:
        grid = QWidget()
        layout = QGridLayout(grid)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE_L)
        color = active_tokens().accent
        for column, (key, caption, icon_name) in enumerate(_STATS):
            self.values[key] = label("0", "stat")
            top = QWidget()
            line = QHBoxLayout(top)
            line.setContentsMargins(0, 0, 0, 0)
            line.addWidget(self.values[key])
            line.addStretch(1)
            line.addWidget(icon_label(icon_name, color, STAT_ICON_SIZE))
            layout.addWidget(card(top, label(caption, "muted")), 0, column)
        return grid

    def _actions(self) -> QFrame:
        server = button("Server certificate", "primary")
        server.clicked.connect(lambda: self.shell.start_issue(CertRole.SERVER))
        client = button("Client certificate", "primary")
        client.clicked.connect(lambda: self.shell.start_issue(CertRole.CLIENT))
        new_ca = button("New CA")
        new_ca.clicked.connect(lambda: self.shell.start_new_ca(None))
        guide = button("Open the guide", "ghost")
        guide.clicked.connect(lambda: self.shell.show_page(Page.GUIDE))
        hint = label("Issue a TLS server certificate or an mTLS client bundle.", "muted")
        return card(card_header("Quick actions"), hint, button_row(server, client, new_ca, guide))

    def _posture_card(self) -> QFrame:
        rows = QWidget()
        grid = QVBoxLayout(rows)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setSpacing(SPACE_S)
        for key in _POSTURE:
            line = QHBoxLayout()
            line.addWidget(label(_POSTURE_TITLES[key]))
            line.addStretch(1)
            line.addWidget(self.posture[key])
            grid.addLayout(line)
        review = button("Review vault security")
        review.clicked.connect(lambda: self.shell.show_page(Page.SETTINGS))
        return card(card_header("Security posture"), rows, button_row(review))

    def refresh(self) -> None:
        controller = self.shell.controller
        self._show_stats(controller.stats())
        for key, (text, kind) in posture(controller.vault_status()).items():
            set_chip(self.posture[key], text, kind)
        self._fill_expiring()

    def _show_stats(self, stats: Stats) -> None:
        for key, _, _ in _STATS:
            value = int(getattr(stats, key))
            widget = self.values[key]
            widget.setText(str(value))
            widget.setProperty("stat", _ALERT.get(key, "accent") if value else "accent")
            widget.style().unpolish(widget)
            widget.style().polish(widget)

    def _fill_expiring(self) -> None:
        records = self.shell.controller.expiring(DEFAULT_EXPIRY_WINDOW_DAYS)
        self.expiring.setRowCount(len(records))
        self.expiring.setVisible(bool(records))
        self.no_expiry.setVisible(not records)
        now = datetime.now(timezone.utc)
        for row, record in enumerate(records):
            cells = [record.slug, record.role.value, record.not_after[:10]]
            cells.append(str((record.expires - now).days))
            for column, text in enumerate(cells):
                self.expiring.setItem(row, column, QTableWidgetItem(text))
