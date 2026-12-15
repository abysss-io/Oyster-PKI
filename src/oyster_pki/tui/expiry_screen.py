from __future__ import annotations

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.widgets import DataTable, Footer, Select, Static

from oyster_pki.domain.constants import DEFAULT_EXPIRY_WINDOW_DAYS
from oyster_pki.tui.base import BaseScreen
from oyster_pki.tui.widgets import AppHeader, labeled

EXPIRY_WINDOWS = (30, 60, 90, 365)


class ExpiryScreen(BaseScreen):
    HELP_TOPIC = "expiry"
    BINDINGS = [Binding("escape", "app.pop_screen", "Back"), Binding("r", "renew", "Renew")]

    def compose(self) -> ComposeResult:
        windows = [(f"within {d} days", d) for d in EXPIRY_WINDOWS]
        yield AppHeader()
        with Vertical(classes="form"):
            yield labeled("Show certificates expiring", "expiry_window")
            yield Select(windows, value=DEFAULT_EXPIRY_WINDOW_DAYS, allow_blank=False, id="window")
            yield DataTable(id="table", cursor_type="row")
            yield Static("Select a row and press r to renew it.", classes="dim")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#table", DataTable).add_columns("name", "role", "key", "expires", "status")
        self.reload()

    def on_select_changed(self) -> None:
        self.reload()

    def reload(self) -> None:
        days = self.query_one("#window", Select).value
        table = self.query_one("#table", DataTable)
        table.clear()
        for r in self.tui.controller.expiring(days if isinstance(days, int) else 0):
            table.add_row(
                r.slug, r.role.value, r.key_algo, r.not_after[:10], r.status.value, key=r.slug
            )

    def action_renew(self) -> None:
        table = self.query_one("#table", DataTable)
        if table.row_count:
            slug = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
            self.tui.renew(str(slug), self)

    def refresh_tree(self) -> None:
        self.reload()
