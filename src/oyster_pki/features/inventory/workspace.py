from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509

from oyster_pki.domain.constants import (
    APP_DIR,
    CONFIG_FILE,
    DB_FILE,
    DEFAULT_WORKSPACE,
    ENV_STORE,
    PRESETS_FILE,
    CertRole,
)
from oyster_pki.domain.errors import AlreadyExistsError, NotInitializedError, OysterError
from oyster_pki.features.config.config import Presets, WorkspaceConfig
from oyster_pki.features.inventory.db import CertRecord, Database
from oyster_pki.features.inventory.store import Store


def default_store_path() -> Path:
    if os.environ.get(ENV_STORE):
        return Path(os.environ[ENV_STORE]).expanduser()
    return _data_home() / APP_DIR / DEFAULT_WORKSPACE


def _data_home() -> Path:
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")


@dataclass
class Workspace:
    root: Path
    store: Store
    db: Database
    config: WorkspaceConfig
    presets: Presets

    @classmethod
    def _build(cls, root: Path) -> Workspace:
        return cls(
            root=root,
            store=Store(root),
            db=Database(root / DB_FILE),
            config=WorkspaceConfig(root / CONFIG_FILE),
            presets=Presets(root / PRESETS_FILE),
        )

    @classmethod
    def open(cls, root: Path) -> Workspace:
        if not (root / DB_FILE).is_file():
            raise NotInitializedError(f"No workspace at {root}. Run: oyster init")
        return cls._build(root)

    @classmethod
    def create(cls, root: Path) -> Workspace:
        if (root / DB_FILE).is_file():
            existing = Database(root / DB_FILE)
            populated = bool(existing.all())
            existing.close()
            if populated:
                raise AlreadyExistsError(f"Workspace at {root} already contains certificates")
        Store(root).create_layout()
        return cls._build(root)

    def close(self) -> None:
        self.db.close()

    def record(self, slug: str) -> CertRecord:
        return self.db.get(slug)

    def cert(self, slug: str) -> x509.Certificate:
        record = self.db.get(slug)
        return self.store.load_cert(record.role, slug)

    def chain(self, slug: str) -> list[x509.Certificate]:
        return [self.store.load_cert(r.role, r.slug) for r in self.chain_records(slug)]

    def chain_records(self, slug: str) -> list[CertRecord]:
        records: list[CertRecord] = []
        current: str | None = slug
        while current is not None:
            if any(r.slug == current for r in records):
                raise OysterError(f"Index corrupted: issuer loop at {current!r}; run oyster doctor")
            record = self.db.get(current)
            records.append(record)
            current = record.parent_slug
        return records

    def cas(self) -> list[CertRecord]:
        return [r for r in self.db.all() if r.role not in (CertRole.SERVER, CertRole.CLIENT)]
