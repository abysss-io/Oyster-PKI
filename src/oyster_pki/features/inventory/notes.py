from __future__ import annotations

from oyster_pki.domain.errors import InputError
from oyster_pki.domain.tls_constants import NOTE_MAX_CHARS
from oyster_pki.features.inventory.db import Database, now_iso

NOTE_AUDIT_ACTION = "note"


def clean_note(text: str) -> str:
    note = text.replace("\r\n", "\n").strip()
    if len(note) > NOTE_MAX_CHARS:
        raise InputError(f"A note can be at most {NOTE_MAX_CHARS} characters")
    return note


def get_note(db: Database, slug: str) -> str:
    with db.transaction() as conn:
        row = conn.execute("SELECT note FROM cert_notes WHERE slug = ?", (slug,)).fetchone()
    return str(row[0]) if row else ""


def all_notes(db: Database) -> dict[str, str]:
    with db.transaction() as conn:
        rows = conn.execute("SELECT slug, note FROM cert_notes").fetchall()
    return {str(slug): str(note) for slug, note in rows}


def set_note(db: Database, slug: str, text: str) -> str:
    """Empty text removes the note. The audit log records that it changed, never its text."""
    db.get(slug)
    note = clean_note(text)
    with db.transaction() as conn:
        conn.execute("DELETE FROM cert_notes WHERE slug = ?", (slug,))
        if note:
            conn.execute(
                "INSERT INTO cert_notes (slug, note, updated_at) VALUES (?, ?, ?)",
                (slug, note, now_iso()),
            )
    db.audit(NOTE_AUDIT_ACTION, slug, "set" if note else "cleared")
    return note
