from __future__ import annotations

from typing import TYPE_CHECKING

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, Checkbox, Collapsible, Footer, Input, Select, Static

from oyster_pki.domain.algorithms import HASH_RATINGS, KEY_RATINGS, P12_RATINGS
from oyster_pki.domain.constants import PQ_ALGOS, PQ_LABEL, CertRole
from oyster_pki.facade.controller import IssueForm
from oyster_pki.features.config.config import Value
from oyster_pki.tui.widgets import AppHeader, HelpButton, labeled, rated_options, with_help

if TYPE_CHECKING:
    from oyster_pki.tui.app import OysterApp


def key_options() -> list[tuple[str, str]]:
    classical = {k: v for k, v in KEY_RATINGS.items() if k not in PQ_ALGOS}
    quantum = {k: v for k, v in KEY_RATINGS.items() if k in PQ_ALGOS}
    return rated_options(classical) + rated_options(quantum)


class IssueScreen(Screen[None]):
    HELP_TOPIC = "new_server"
    BINDINGS = [
        Binding("escape", "app.pop_screen", "Back"),
        Binding("ctrl+p", "preview", "Preview"),
        Binding("ctrl+s", "issue", "Issue"),
    ]

    def __init__(self, kind: CertRole) -> None:
        super().__init__()
        self.kind = kind
        self.HELP_TOPIC = "new_server" if kind == CertRole.SERVER else "new_client"

    @property
    def tui(self) -> OysterApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        is_server = self.kind == CertRole.SERVER
        yield AppHeader()
        with VerticalScroll(classes="form"):
            with Horizontal(classes="field"):
                yield Static(f"New {self.kind.value} certificate", classes="title")
                yield HelpButton(self.HELP_TOPIC)
            yield from self._names(is_server)
            with Collapsible(title="Advanced (every option, all pre-filled)", collapsed=True):
                yield from self._advanced(is_server)
            yield Static("", id="summary")
            with Horizontal(classes="buttons"):
                yield Button("Preview  ^p", id="preview")
                yield Button("Issue  ^s", variant="primary", id="issue")
        yield Footer()

    def _names(self, is_server: bool) -> ComposeResult:
        if is_server:
            yield labeled("Names (DNS, IP, URI; first = common name)", "names_server")
            yield Input(placeholder="api.acme.lan 10.0.0.5", id="names")
        else:
            yield labeled("Identity (email or name)", "names_client")
            yield Input(placeholder="alice@acme.lan", id="names")

    def _advanced(self, is_server: bool) -> ComposeResult:
        controller = self.tui.controller
        yield labeled(f"Key algorithm (ml-dsa-* = {PQ_LABEL})", "key")
        yield Select(key_options(), prompt="(recommended for this kind)", id="key")
        yield labeled("Signature hash", "hash")
        yield Select(rated_options(HASH_RATINGS), prompt="(recommended)", id="hash")
        yield labeled("Validity (days)", "days")
        yield Input(placeholder="(recommended)", type="integer", id="days")
        yield labeled("Issuing CA", "issuer")
        yield Select(controller.issuer_choices(self.kind), prompt="(automatic)", id="issuer")
        yield labeled("Preset", "preset")
        yield Select([(p, p) for p in controller.presets()], prompt="(none)", id="preset")
        yield from self._server_extras() if is_server else self._client_extras()

    def _server_extras(self) -> ComposeResult:
        checkbox = Checkbox("Hybrid quantum-safe key exchange in INSTALL.md", id="pq_kex")
        yield with_help(checkbox, "pq_kex")

    def _client_extras(self) -> ComposeResult:
        yield labeled("Bundle format", "p12")
        yield Select(rated_options(P12_RATINGS), prompt="(recommended: modern)", id="p12")
        yield labeled("Bundle password", "bundle_password")
        yield Input(password=True, placeholder="(generate a strong one)", id="password")

    def on_mount(self) -> None:
        self.query_one("#names", Input).focus()

    def form(self) -> IssueForm:
        names = self.query_one("#names", Input).value.split()
        days = self.query_one("#days", Input).value
        is_client = self.kind == CertRole.CLIENT
        flags: dict[str, Value | None] = {
            "key": self._select("key"),
            "hash": self._select("hash"),
            "days": int(days) if days else None,
            "issuer": self._select("issuer"),
            "p12": self._select("p12") if is_client else None,
        }
        pq_kex = not is_client and self.query_one("#pq_kex", Checkbox).value
        password = self.query_one("#password", Input).value if is_client else None
        return IssueForm(self.kind, names, flags, self._select("preset"), pq_kex, password)

    def _select(self, widget_id: str) -> str | None:
        value = self.query_one(f"#{widget_id}", Select).value
        return None if value is Select.NULL else str(value)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "preview":
            self.action_preview()
        elif event.button.id == "issue":
            self.action_issue()

    def on_input_submitted(self) -> None:
        self.action_preview()

    def action_preview(self) -> None:
        self.tui.preview(self)

    def action_issue(self) -> None:
        self.tui.run_issue(self)

    def show_summary(self, text: str) -> None:
        self.query_one("#summary", Static).update(text)
