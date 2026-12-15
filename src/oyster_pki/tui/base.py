from __future__ import annotations

from typing import TYPE_CHECKING

from textual.screen import Screen
from textual.widgets import Button

if TYPE_CHECKING:
    from oyster_pki.tui.app import OysterApp


class BaseScreen(Screen[None]):
    """Buttons run the action named by their id; tui gives typed access to the app."""

    HELP_TOPIC = "home"

    @property
    def tui(self) -> OysterApp:
        return self.app  # type: ignore[return-value]

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        await self.run_action(event.button.id or "")
