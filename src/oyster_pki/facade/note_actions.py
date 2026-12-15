from __future__ import annotations

from oyster_pki.domain.tls_constants import NOTE_PREVIEW_CHARS
from oyster_pki.features.inventory.notes import all_notes, get_note, set_note
from oyster_pki.features.inventory.workspace import Workspace

_ELLIPSIS = "…"


def preview(note: str, width: int = NOTE_PREVIEW_CHARS) -> str:
    """First line, cut to width, for table cells and tree labels."""
    first = note.strip().splitlines()[0] if note.strip() else ""
    more = len(first) > width or "\n" in note.strip()
    return (
        (first[: width - 1] + _ELLIPSIS)
        if len(first) > width
        else first + (_ELLIPSIS if more else "")
    )


class NoteActions:
    """Free-text comments kept next to each certificate in the workspace database."""

    @property
    def workspace(self) -> Workspace:
        raise NotImplementedError

    def note(self, slug: str) -> str:
        return get_note(self.workspace.db, slug)

    def notes(self) -> dict[str, str]:
        return all_notes(self.workspace.db)

    def set_note(self, slug: str, text: str) -> str:
        return set_note(self.workspace.db, slug, text)
