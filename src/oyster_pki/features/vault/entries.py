from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from oyster_pki.domain.constants import (
    SECRET_FILE_MODE,
    VAULT_HISTORY_MAX,
    VAULT_LOCK_FILE,
    VAULT_MAX_ENTRY_BYTES,
    JournalAction,
    VaultEntryKind,
)
from oyster_pki.domain.errors import (
    AlreadyExistsError,
    InputError,
    NotFoundError,
    VaultIntegrityError,
)
from oyster_pki.domain.journal import Journal, JournalEvent
from oyster_pki.domain.vault import RecordInfo, VaultEntry, VaultIndex, check_entry_name
from oyster_pki.features.inventory.db import now_iso
from oyster_pki.features.inventory.filelock import exclusive
from oyster_pki.features.vault.objects import ObjectStore

CheckTarget = tuple[str, str | None, str]


@dataclass(frozen=True)
class Draft:
    data: bytes
    kind: VaultEntryKind
    origin: str | None = None
    refs: tuple[str, ...] = ()
    info: RecordInfo | None = None


class EntryStore:
    """Entries, revisions, attachments and the journal of an unlocked vault."""

    path: Path
    _objects: ObjectStore

    def entries(self) -> dict[str, VaultEntry]:
        return dict(self._objects.read_index().entries)

    def entry(self, name: str) -> VaultEntry:
        entry = self._objects.read_index().entries.get(name)
        if entry is None:
            raise NotFoundError(f"No vault entry named {name!r}")
        return entry

    def put(
        self,
        name: str,
        data: bytes,
        kind: VaultEntryKind,
        origin: str | None = None,
        replace: bool = False,
    ) -> VaultEntry:
        return self.store(name, Draft(data, kind, origin), replace)

    def store(
        self, name: str, draft: Draft, replace: bool = False, keep_history: bool = False
    ) -> VaultEntry:
        check_entry_name(name, draft.kind)
        if len(draft.data) > VAULT_MAX_ENTRY_BYTES:
            raise InputError(f"Vault entries are limited to {VAULT_MAX_ENTRY_BYTES} bytes")
        with self._locked():
            index = self._objects.read_index()
            previous = index.entries.get(name)
            if previous is not None and not replace:
                raise AlreadyExistsError(f"Vault entry {name!r} already exists")
            entry = self._new_entry(draft, previous, keep_history)
            self._commit(index, index.with_entry(name, entry))
        action = JournalAction.UPDATED if previous else JournalAction.CREATED
        self.log(action, name, draft.kind.value)
        return entry

    def _new_entry(
        self, draft: Draft, previous: VaultEntry | None, keep_history: bool
    ) -> VaultEntry:
        stored = self._objects.write(draft.data)
        now = now_iso()
        kept = previous.history if previous and keep_history else ()
        history = (previous.revision(now), *kept) if previous and keep_history else ()
        return VaultEntry(
            object_id=stored.object_id,
            kind=draft.kind,
            size=stored.size,
            sha256=stored.sha256,
            created_at=previous.created_at if previous else now,
            origin=draft.origin,
            updated_at=now if previous else None,
            refs=draft.refs,
            history=history[:VAULT_HISTORY_MAX],
            info=draft.info,
        )

    def add_object(self, data: bytes) -> tuple[str, int, str]:
        if len(data) > VAULT_MAX_ENTRY_BYTES:
            raise InputError(f"Vault entries are limited to {VAULT_MAX_ENTRY_BYTES} bytes")
        stored = self._objects.write(data)
        return stored.object_id, stored.size, stored.sha256

    def read_object(self, object_id: str, sha256: str, what: str) -> bytes:
        return self._objects.read(object_id, sha256, what)

    def get(self, name: str) -> bytes:
        entry = self.entry(name)
        return self._objects.read(entry.object_id, entry.sha256, f"entry {name!r}")

    def read_revision(self, name: str, position: int) -> tuple[bytes, tuple[str, ...]]:
        history = self.entry(name).history
        if not 0 <= position < len(history):
            raise NotFoundError(f"{name!r} has no revision {position + 1}")
        old = history[position]
        what = f"revision {position + 1} of {name!r}"
        return self._objects.read(old.object_id, old.sha256, what), old.refs

    def remove(self, name: str) -> VaultEntry:
        with self._locked():
            index = self._objects.read_index()
            entry = index.entries.get(name)
            if entry is None:
                raise NotFoundError(f"No vault entry named {name!r}")
            self._commit(index, index.without(name))
        self.log(JournalAction.DELETED, name, entry.kind.value)
        return entry

    def rename(self, old: str, new: str) -> None:
        with self._locked():
            index = self._objects.read_index()
            entry = index.entries.get(old)
            if entry is None:
                raise NotFoundError(f"No vault entry named {old!r}")
            if new in index.entries:
                raise AlreadyExistsError(f"Vault entry {new!r} already exists")
            check_entry_name(new, entry.kind)
            self._objects.write_index(index.without(old).with_entry(new, entry))
        self.log(JournalAction.RENAMED, new, f"from {old}")

    def _commit(self, before: VaultIndex, after: VaultIndex) -> None:
        self._objects.write_index(after)
        self._objects.delete(before.object_ids() - after.object_ids())

    def journal(self) -> Journal:
        return self._objects.read_journal()

    def log(self, action: JournalAction, entry: str, detail: str = "") -> None:
        event = JournalEvent(at=now_iso(), action=action, entry=entry, detail=detail)
        with self._locked():
            self._objects.write_journal(self._objects.read_journal().append(event))

    def check(self) -> list[str]:
        index = self._objects.read_index()
        problems: list[str] = []
        for name, entry in sorted(index.entries.items()):
            problems += self._check_entry(name, entry)
        orphans = self._objects.ids() - index.object_ids()
        problems += [f"Orphan vault object {oid} (not in the index)" for oid in sorted(orphans)]
        try:
            self._objects.read_journal()
        except VaultIntegrityError as exc:
            problems.append(str(exc))
        return problems

    def _check_entry(self, name: str, entry: VaultEntry) -> list[str]:
        targets: list[CheckTarget] = [(entry.object_id, entry.sha256, f"entry {name!r}")]
        targets += [(r.object_id, r.sha256, f"history of {name!r}") for r in entry.history]
        refs = set(entry.refs).union(*(r.refs for r in entry.history))
        targets += [(ref, None, f"attachment of {name!r}") for ref in sorted(refs)]
        problems: list[str] = []
        for object_id, sha256, what in targets:
            try:
                self._objects.read(object_id, sha256, what)
            except VaultIntegrityError as exc:
                problems.append(str(exc))
        return problems

    @contextmanager
    def _locked(self) -> Iterator[None]:
        with exclusive(self.path / VAULT_LOCK_FILE, SECRET_FILE_MODE):
            yield
