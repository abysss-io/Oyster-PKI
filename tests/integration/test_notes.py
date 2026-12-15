from __future__ import annotations

import pytest

from oyster_pki.domain.errors import InputError, NotFoundError
from oyster_pki.facade import describe
from oyster_pki.features.inventory.notes import NOTE_AUDIT_ACTION, all_notes, get_note, set_note
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.lifecycle.renew import renew
from tests.conftest import StaticProvider

SECRET_TEXT = "deployed on db-7, owner: ops team"


def _root(ws: Workspace) -> str:
    return ws.cas()[0].slug


def test_set_get_list_and_clear(ws: Workspace) -> None:
    slug = _root(ws)

    assert set_note(ws.db, slug, f"  {SECRET_TEXT}\n") == SECRET_TEXT
    assert get_note(ws.db, slug) == SECRET_TEXT
    assert all_notes(ws.db) == {slug: SECRET_TEXT}

    assert set_note(ws.db, slug, "   ") == ""
    assert get_note(ws.db, slug) == ""
    assert all_notes(ws.db) == {}


def test_audit_records_the_change_but_not_the_text(ws: Workspace) -> None:
    slug = _root(ws)
    set_note(ws.db, slug, SECRET_TEXT)
    set_note(ws.db, slug, "")

    entries = [e for e in ws.db.audit_log(10) if e.action == NOTE_AUDIT_ACTION]
    assert [e.detail for e in entries] == ["cleared", "set"]
    assert all(SECRET_TEXT not in e.detail for e in ws.db.audit_log(50))


def test_unknown_certificate_and_too_long(ws: Workspace) -> None:
    with pytest.raises(NotFoundError):
        set_note(ws.db, "nope", "x")
    with pytest.raises(InputError):
        set_note(ws.db, _root(ws), "x" * 5000)


def test_note_survives_renewal_and_shows_in_details(
    ws: Workspace, provider: StaticProvider
) -> None:
    slug = _root(ws)
    set_note(ws.db, slug, "line one\nline two")
    renew(ws, slug, provider)

    detail = describe.detail(ws, slug, False)
    assert get_note(ws.db, slug) == "line one\nline two"
    assert "note        line one" in detail and "            line two" in detail
