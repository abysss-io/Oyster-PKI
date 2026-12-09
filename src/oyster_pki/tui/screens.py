from __future__ import annotations

from typing import TYPE_CHECKING

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, DataTable, Footer, Input, Select, Static, Tree
from textual.widgets.tree import TreeNode

from oyster_pki.domain.constants import (
    DEFAULT_EXPIRY_WINDOW_DAYS,
    PQ_ALGOS,
    PQ_LABEL,
    CertRole,
    CertStatus,
    KeyAlgo,
    Profile,
)
from oyster_pki.domain.errors import InputError
from oyster_pki.features.ca.bootstrap import InitOptions
from oyster_pki.features.inventory.db import CertRecord
from oyster_pki.tui.guide_screen import GuideScreen
from oyster_pki.tui.vault_screen import VaultScreen
from oyster_pki.tui.widgets import AppHeader, HelpButton, PassphraseFields, labeled, with_help

if TYPE_CHECKING:
    from oyster_pki.tui.app import OysterApp

EXPIRY_WINDOWS = (30, 60, 90, 365)
_HOME_ACTIONS = (
    ("server", "New server certificate  [s]", "primary", "new_server"),
    ("client", "New client certificate  [c]", "primary", "new_client"),
    ("new_ca", "New CA or hierarchy  [a]", "default", "new_ca"),
    ("browse", "Browse certificates  [b]", "default", "browse"),
    ("expiry", "Expiring soon  [e]", "default", "expiry"),
    ("vault", "Certificate vault  [v]", "default", "vault"),
    ("guide", "Guide  [g]", "default", "guide"),
)
_BROWSE_ACTIONS = (
    ("renew", "Renew [r]", "default", "renew"),
    ("verify", "Verify [v]", "default", "verify"),
    ("export", "Export [p]", "default", "export"),
    ("use_default", "Default issuer [d]", "default", "use_default"),
    ("new_ca", "New sub-CA [a]", "default", "new_ca"),
    ("seal", "Seal/unseal [l]", "default", "vault_seal"),
    ("revoke", "Revoke [x]", "error", "revoke"),
)


class _Base(Screen[None]):
    HELP_TOPIC = "home"

    @property
    def tui(self) -> OysterApp:
        return self.app  # type: ignore[return-value]

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        await self.run_action(event.button.id or "")


def _action_buttons(actions: tuple[tuple[str, str, str, str], ...]) -> ComposeResult:
    for action, text, variant, topic in actions:
        yield with_help(Button(text, id=action, variant=variant), topic)  # type: ignore[arg-type]


class HomeScreen(_Base):
    BINDINGS = [
        Binding("s", "server", "Server cert"),
        Binding("c", "client", "Client cert"),
        Binding("a", "new_ca", "New CA"),
        Binding("b", "browse", "Browse"),
        Binding("e", "expiry", "Expiring"),
        Binding("v", "vault", "Vault"),
        Binding("g", "guide", "Guide"),
        Binding("q", "app.quit", "Quit"),
    ]

    def compose(self) -> ComposeResult:
        yield AppHeader()
        with Vertical(classes="home"), Vertical(classes="home-box"):
            with Horizontal(classes="field"):
                yield Static("Oyster", classes="title")
                yield HelpButton("home")
            yield Static(f"Workspace: {self.tui.controller.root}", classes="dim", markup=False)
            yield Static("", id="stats", classes="dim")
            yield from _action_buttons(_HOME_ACTIONS)
        yield Footer()

    def on_screen_resume(self) -> None:
        stats = self.tui.controller.stats()
        due = f"[b]{stats.expiring} expiring within {DEFAULT_EXPIRY_WINDOW_DAYS} days[/b]"
        text = f"{stats.total} certificates · {stats.cas} CAs · {due} · {stats.revoked} revoked"
        self.query_one("#stats", Static).update(text)

    def action_server(self) -> None:
        self.tui.open_issue(CertRole.SERVER)

    def action_client(self) -> None:
        self.tui.open_issue(CertRole.CLIENT)

    def action_new_ca(self) -> None:
        self.tui.open_ca(None)

    def action_browse(self) -> None:
        self.app.push_screen(BrowseScreen())

    def action_expiry(self) -> None:
        self.app.push_screen(ExpiryScreen())

    def action_vault(self) -> None:
        self.app.push_screen(VaultScreen())

    def action_guide(self) -> None:
        self.app.push_screen(GuideScreen())


class BrowseScreen(_Base):
    HELP_TOPIC = "browse"
    BINDINGS = [
        Binding("escape", "app.pop_screen", "Back"),
        Binding("r", "renew", "Renew"),
        Binding("v", "verify", "Verify"),
        Binding("p", "export", "Export"),
        Binding("d", "use_default", "Default"),
        Binding("a", "new_ca", "Sub-CA"),
        Binding("l", "seal", "Seal/unseal"),
        Binding("x", "revoke", "Revoke"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.selected: str | None = None

    def compose(self) -> ComposeResult:
        yield AppHeader()
        with Horizontal():
            yield Tree("certificates", id="tree", classes="tree")
            with VerticalScroll(classes="details"):
                yield Static("Select a certificate in the tree", id="detail", markup=False)
                with Horizontal(classes="actions"):
                    yield from _action_buttons(_BROWSE_ACTIONS)
        yield Footer()

    def on_screen_resume(self) -> None:
        self.refresh_tree()

    def refresh_tree(self) -> None:
        tree = self.query_one("#tree", Tree)
        tree.clear()
        by_parent: dict[str | None, list[CertRecord]] = {}
        for record in self.tui.controller.records():
            by_parent.setdefault(record.parent_slug, []).append(record)
        defaults = {
            self.tui.controller.default_issuer(k) for k in (CertRole.SERVER, CertRole.CLIENT)
        }
        self._grow(tree.root, None, by_parent, defaults)
        tree.root.expand_all()
        if self.selected:
            self.show_detail(self.selected)

    def _grow(
        self,
        node: TreeNode[str],
        parent: str | None,
        by_parent: dict[str | None, list[CertRecord]],
        defaults: set[str | None],
    ) -> None:
        for record in by_parent.get(parent, []):
            pq = " [PQ]" if KeyAlgo(record.key_algo) in PQ_ALGOS else ""
            mark = " ✗" if record.status == CertStatus.REVOKED else ""
            pearl = " ●" if record.slug in defaults else ""
            label = f"{record.slug}{pq}{pearl}{mark}"
            if record.slug not in by_parent:
                node.add_leaf(label, data=record.slug)
                continue
            self._grow(node.add(label, data=record.slug), record.slug, by_parent, defaults)

    def on_tree_node_highlighted(self, event: Tree.NodeHighlighted[str]) -> None:
        if event.node.data:
            self.show_detail(event.node.data)

    def show_detail(self, slug: str) -> None:
        self.selected = slug
        self.query_one("#detail", Static).update(self.tui.controller.detail(slug))

    def _with_selection(self, action: str) -> None:
        if self.selected is None:
            self.notify("Select a certificate first", severity="warning")
            return
        getattr(self.tui, action)(self.selected, self)

    def action_renew(self) -> None:
        self._with_selection("renew")

    def action_verify(self) -> None:
        self._with_selection("verify")

    def action_export(self) -> None:
        self._with_selection("export")

    def action_use_default(self) -> None:
        self._with_selection("use_default")

    def action_revoke(self) -> None:
        self._with_selection("revoke")

    def action_seal(self) -> None:
        self._with_selection("toggle_seal")

    def action_new_ca(self) -> None:
        self.tui.open_ca(self.selected)


class ExpiryScreen(_Base):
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


class InitScreen(_Base):
    def compose(self) -> ComposeResult:
        yield AppHeader()
        with VerticalScroll(classes="form"):
            with Horizontal(classes="field"):
                yield Static("Create your PKI (one time)", classes="title")
                yield HelpButton("new_ca")
            yield from self._identity_fields()
            yield PassphraseFields("CA passphrase (min 12 characters)", "ca_passphrase")
            yield Button("Create", variant="primary", id="create")
        yield Footer()

    def _identity_fields(self) -> ComposeResult:
        yield labeled("Organization", "organization")
        yield Input(id="org")
        yield labeled("Country code (optional)", "country")
        yield Input(max_length=2, id="country")
        yield labeled(f"Profile (pq / both = {PQ_LABEL})", "profile")
        profiles = [(p.value, p.value) for p in Profile]
        yield Select(profiles, value=Profile.CLASSICAL.value, allow_blank=False, id="profile")
        yield labeled("Restrict to domains, e.g. acme.lan (optional)", "domain")
        yield Input(id="domain")

    def action_create(self) -> None:
        try:
            passphrase = self.query_one(PassphraseFields).value()
        except InputError as exc:
            self.notify(str(exc), severity="error")
            return
        value = {
            w: self.query_one(f"#{w}", Input).value.strip() for w in ("org", "country", "domain")
        }
        profile = Profile(str(self.query_one("#profile", Select).value))
        domains = tuple(d.strip() for d in value["domain"].split(",") if d.strip())
        opts = InitOptions(value["org"], value["country"] or None, None, profile, domains)
        self.tui.initialize(opts, passphrase)
