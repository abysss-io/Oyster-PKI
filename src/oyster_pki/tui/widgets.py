from __future__ import annotations

import contextlib
from collections.abc import Mapping
from enum import Enum
from typing import Any, TypeVar

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.css.query import NoMatches
from textual.dom import NoScreen
from textual.events import Mount
from textual.screen import ModalScreen
from textual.widget import Widget
from textual.widgets import Button, DataTable, Header, Input, Label, Static
from textual.widgets._header import HeaderTitle

from oyster_pki.domain.algorithms import (
    HASH_RATINGS,
    KEY_RATINGS,
    P12_RATINGS,
    RATING_AXES,
    Rating,
    compact,
    pearls,
)
from oyster_pki.domain.errors import InputError
from oyster_pki.domain.util import generate_password
from oyster_pki.facade.help import topics
from oyster_pki.tui.clipboard import copy_text

E = TypeVar("E", bound=Enum)
TITLE_SEPARATOR = " · "
RATED_TOPICS: dict[str, Mapping[Any, Rating]] = {
    "key": KEY_RATINGS,
    "hash": HASH_RATINGS,
    "p12": P12_RATINGS,
}


class AppHeader(Header):
    # Textual's Header only tolerates NoScreen in its title watcher. When a screen is switched
    # or the app quits before HeaderTitle is composed (slow machines), NoMatches crashed the app.
    def _on_mount(self, event: Mount) -> None:
        event.prevent_default()
        Widget._on_mount(self, event)

        async def set_title() -> None:
            with contextlib.suppress(NoScreen, NoMatches):
                self.query_one(HeaderTitle).update(self.format_title())

        for owner in (self.app, self.screen):
            self.watch(owner, "title", set_title)
            self.watch(owner, "sub_title", set_title)

    def format_title(self) -> Content:
        title, sub_title = self.screen_title, self.screen_sub_title
        if not sub_title:
            return Content(title)
        return Content.assemble(title, (TITLE_SEPARATOR, "dim"), (sub_title, "dim"))


def rated_options(ratings: Mapping[E, Rating], note: str = "") -> list[tuple[str, str]]:
    return [(f"{e.value:<10} {compact(r)}{note}", str(e.value)) for e, r in ratings.items()]


class HelpButton(Button):
    """The (?) next to a field or action: tooltip = brief, click = brief + details."""

    def __init__(self, topic: str) -> None:
        super().__init__("?", classes="help", compact=True)
        self.topic = topic
        self.tooltip = topics()[topic].brief

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        self.app.push_screen(HelpModal(self.topic))


def labeled(text: str, topic: str) -> Horizontal:
    return Horizontal(Label(text), HelpButton(topic), classes="field")


def with_help(widget: Widget, topic: str) -> Horizontal:
    return Horizontal(widget, HelpButton(topic), classes="action")


class CopyButton(Button):
    def __init__(self, secret: str = "") -> None:
        super().__init__("Copy", variant="success", classes="copy")
        self.secret = secret

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        method = copy_text(self.app, self.secret)
        self.app.notify(f"Copied via {method}. Paste it somewhere safe, then clear the clipboard.")


class SecretBox(Horizontal):
    """A generated secret with a Copy button; hidden until it has a value."""

    def __init__(self, secret: str = "", id: str | None = None) -> None:
        super().__init__(classes="secretbox", id=id)
        self._secret = secret
        self.display = bool(secret)

    def compose(self) -> ComposeResult:
        yield Static(self._secret, classes="secret", markup=False)
        yield CopyButton(self._secret)
        yield HelpButton("copy")

    def show(self, secret: str) -> None:
        self._secret = secret
        self.query_one(Static).update(secret)
        self.query_one(CopyButton).secret = secret
        self.display = True


class PassphraseFields(Vertical):
    """Passphrase + repeat, with a Generate button that fills both and offers Copy."""

    def __init__(self, label: str, topic: str, optional_hint: str = "") -> None:
        super().__init__(classes="passphrase")
        self._label = label
        self._topic = topic
        self._hint = optional_hint

    def compose(self) -> ComposeResult:
        yield labeled(self._label, self._topic)
        yield Input(password=True, placeholder=self._hint, id="pass1")
        yield Input(password=True, placeholder="repeat", id="pass2")
        yield Button("Generate strong passphrase", id="generate")
        yield SecretBox(id="generated")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "generate":
            return
        event.stop()
        secret = generate_password()
        for widget_id in ("pass1", "pass2"):
            self.query_one(f"#{widget_id}", Input).value = secret
        box = self.query_one(SecretBox)
        box.show(secret)
        self.call_after_refresh(box.scroll_visible)
        self.app.notify("Store this passphrase in a password manager; it cannot be recovered.")

    def value(self) -> str:
        first, second = (self.query_one(f"#{w}", Input).value for w in ("pass1", "pass2"))
        if first != second:
            raise InputError("Passphrases do not match")
        return first


class HelpModal(ModalScreen[None]):
    BINDINGS = [Binding("escape", "close", "Close"), Binding("q", "close", "Close")]

    def __init__(self, topic: str) -> None:
        super().__init__()
        self.topic = topic

    def compose(self) -> ComposeResult:
        item = topics()[self.topic]
        with VerticalScroll(classes="dialog wide help-dialog"):
            yield Label(item.title, classes="title")
            yield Static(item.brief, classes="brief", markup=False)
            if self.topic in RATED_TOPICS:
                yield Label("Comparison (● more pearls is better)", classes="subtitle")
                yield ratings_table(RATED_TOPICS[self.topic])
            if item.detail:
                yield Label("Details", classes="subtitle")
                yield Static(item.detail, markup=False)
            yield Button("Close", variant="primary", id="close")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)


def ratings_table(ratings: Mapping[E, Rating]) -> DataTable[str]:
    table: DataTable[str] = DataTable(cursor_type="row", zebra_stripes=True, classes="ratings")
    table.add_columns("Option", *(label for _, label, _ in RATING_AXES), "Level", "PQ", "Best for")
    for option, rating in ratings.items():
        scores = (pearls(getattr(rating, attr)) for attr, _, _ in RATING_AXES)
        pq = "yes" if rating.quantum_safe else "-"
        table.add_row(str(option.value), *scores, rating.security, pq, rating.best_for)
    return table
