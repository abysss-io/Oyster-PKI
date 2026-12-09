from __future__ import annotations

from typing import TYPE_CHECKING

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, Collapsible, Footer, Input, Select, Static

from oyster_pki.domain.algorithms import HASH_RATINGS
from oyster_pki.domain.constants import PQ_LABEL, CertRole, HashAlgo, KeyAlgo, Profile
from oyster_pki.domain.errors import InputError
from oyster_pki.facade.ca_actions import CA_KINDS, HIERARCHY, CAForm
from oyster_pki.tui.issue_screen import key_options
from oyster_pki.tui.widgets import AppHeader, HelpButton, PassphraseFields, labeled, rated_options

if TYPE_CHECKING:
    from oyster_pki.tui.app import OysterApp

_PROFILES = [
    ("classical: ECDSA, works everywhere", Profile.CLASSICAL.value),
    (f"pq: {PQ_LABEL}", Profile.PQ.value),
    ("both: classical and quantum-safe side by side", Profile.BOTH.value),
]


class CAScreen(Screen[None]):
    HELP_TOPIC = "new_ca"
    BINDINGS = [Binding("escape", "app.pop_screen", "Back"), Binding("ctrl+s", "create", "Create")]

    def __init__(self, parent: str | None = None) -> None:
        super().__init__()
        self._parent_slug = parent
        self._kind = CertRole.INTERMEDIATE.value if parent else HIERARCHY

    @property
    def tui(self) -> OysterApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        yield AppHeader()
        with VerticalScroll(classes="form"):
            with Horizontal(classes="field"):
                yield Static("New certificate authority", classes="title")
                yield HelpButton(self.HELP_TOPIC)
            yield labeled("What to create", "ca_kind")
            yield Select(
                [(text, value) for value, text in CA_KINDS],
                value=self._kind,
                allow_blank=False,
                id="kind",
            )
            yield labeled("Name (a prefix such as 'Lab' for a hierarchy)", "ca_name")
            yield Input(placeholder="Lab", id="name")
            yield from self._placement()
            yield from self._advanced()
            yield PassphraseFields("Passphrase for the new CA(s)", "ca_new_passphrase", "")
            yield Button("Create  ^s", variant="primary", id="create")
        yield Footer()

    def _placement(self) -> ComposeResult:
        with Vertical(id="parent-group"):
            yield labeled("Parent CA", "parent")
            yield Select([], prompt="(choose)", id="parent")
        with Vertical(id="profile-group"):
            yield labeled("Profile", "profile")
            yield Select(_PROFILES, value=Profile.CLASSICAL.value, allow_blank=False, id="profile")
        with Vertical(id="domains-group"):
            yield labeled("Restrict to domains (comma-separated, optional)", "domain")
            yield Input(placeholder="acme.lan", id="domains")

    def _advanced(self) -> ComposeResult:
        with Collapsible(title="Advanced (all pre-filled)", collapsed=True, id="advanced"):
            yield labeled(f"Key algorithm (ml-dsa-* = {PQ_LABEL})", "key")
            yield Select(key_options(), prompt="(recommended for this kind)", id="key")
            yield labeled("Signature hash", "hash")
            yield Select(rated_options(HASH_RATINGS), prompt="(recommended)", id="hash")
            yield labeled("Validity (days)", "days")
            yield Input(placeholder="(recommended)", type="integer", id="days")
            yield labeled("Path length", "path_len")
            yield Input(placeholder="(recommended)", type="integer", id="path_len")

    def on_mount(self) -> None:
        self._apply_kind(self._kind)
        self.query_one("#name", Input).focus()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "kind" and isinstance(event.value, str):
            self._apply_kind(event.value)

    def _apply_kind(self, kind: str) -> None:
        self._kind = kind
        single = kind != HIERARCHY
        self.query_one("#advanced").display = single
        self.query_one("#profile-group").display = not single
        self.query_one("#domains-group").display = kind != CertRole.ROOT.value
        choices = self.tui.controller.parent_choices(kind)
        self.query_one("#parent-group").display = bool(single and kind != CertRole.ROOT.value)
        parent = self.query_one("#parent", Select)
        parent.set_options(choices)
        if self._parent_slug in {slug for _, slug in choices}:
            parent.value = self._parent_slug
        hint = (
            "(blank = reuse the parent's passphrase)"
            if self.query_one("#parent-group").display
            else ""
        )
        self.query_one("#pass1", Input).placeholder = hint

    def form(self) -> CAForm:
        domains = tuple(d.strip() for d in self._text("domains").split(",") if d.strip())
        return CAForm(
            kind=self._kind,
            name=self._text("name"),
            passphrase=self.query_one(PassphraseFields).value(),
            parent=self._select("parent"),
            profile=Profile(self._select("profile") or Profile.CLASSICAL.value),
            domains=domains,
            key=KeyAlgo(key) if (key := self._select("key")) else None,
            hash=HashAlgo(digest) if (digest := self._select("hash")) else None,
            days=self._int("days"),
            path_len=self._int("path_len"),
        )

    def _text(self, widget_id: str) -> str:
        return self.query_one(f"#{widget_id}", Input).value.strip()

    def _int(self, widget_id: str) -> int | None:
        text = self._text(widget_id)
        if text and not text.isdigit():
            raise InputError(f"{widget_id.replace('_', ' ')} must be a whole number")
        return int(text) if text else None

    def _select(self, widget_id: str) -> str | None:
        value = self.query_one(f"#{widget_id}", Select).value
        return None if value is Select.NULL else str(value)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "create":
            self.action_create()

    def action_create(self) -> None:
        self.tui.create_ca(self)
