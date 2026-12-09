from __future__ import annotations

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import Footer, Input, ListItem, ListView, Markdown, Static

from oyster_pki.facade.guide import section, sections
from oyster_pki.tui.widgets import AppHeader


class GuideScreen(Screen[None]):
    HELP_TOPIC = "guide"
    BINDINGS = [
        Binding("escape", "app.pop_screen", "Back"),
        Binding("slash", "search", "Search"),
    ]

    def __init__(self, section_id: str | None = None) -> None:
        super().__init__()
        self.current = section_id or sections()[0].id

    def compose(self) -> ComposeResult:
        yield AppHeader()
        with Horizontal(classes="guide"):
            with Vertical(classes="guide-toc"):
                yield Input(placeholder="Search the guide  [/]", id="search")
                yield ListView(*self._items(""), id="toc")
            with VerticalScroll(classes="guide-body"):
                yield Markdown(section(self.current).markdown(), id="reader")
        yield Footer()

    @staticmethod
    def _items(query: str) -> list[ListItem]:
        found = [item for item in sections() if item.matches(query)]
        if not found:
            return [ListItem(Static("No matches", classes="dim"), id="none")]
        return [ListItem(Static(item.title), id=item.id) for item in found]

    async def on_input_changed(self, event: Input.Changed) -> None:
        toc = self.query_one("#toc", ListView)
        await toc.clear()
        await toc.extend(self._items(event.value))

    async def on_list_view_selected(self, event: ListView.Selected) -> None:
        item_id = event.item.id
        if item_id and item_id != "none":
            await self.show(item_id)

    async def show(self, section_id: str) -> None:
        self.current = section_id
        await self.query_one("#reader", Markdown).update(section(section_id).markdown())

    def action_search(self) -> None:
        self.query_one("#search", Input).focus()
