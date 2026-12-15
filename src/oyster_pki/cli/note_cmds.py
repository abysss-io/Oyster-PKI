from __future__ import annotations

from typing import Annotated

import typer
from rich.markup import escape

from oyster_pki.cli.complete import complete_slug
from oyster_pki.cli.context import console, open_ws
from oyster_pki.features.inventory.notes import get_note, set_note


def note_cmd(
    slug: Annotated[str, typer.Argument(autocompletion=complete_slug)],
    text: Annotated[
        str | None, typer.Argument(help="New note; omit to show the current one.")
    ] = None,
    clear: Annotated[bool, typer.Option("--clear", help="Remove the note.")] = False,
) -> None:
    """Show, set or clear the comment kept next to a certificate."""
    ws = open_ws()
    try:
        if clear or text is not None:
            note = set_note(ws.db, slug, "" if clear else text or "")
            console.print(f"Note {'saved' if note else 'cleared'} for {escape(slug)}")
            return
        ws.db.get(slug)
        current = get_note(ws.db, slug)
        console.print(escape(current) if current else f"No note for {escape(slug)}")
    finally:
        ws.close()
