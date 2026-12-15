from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import astuple, dataclass, fields
from datetime import datetime, timezone
from pathlib import Path

from oyster_pki.domain.constants import DEFAULT_VAULT, CertRole, CertStatus, KeyProtection
from oyster_pki.domain.errors import AlreadyExistsError, NotFoundError

SCHEMA_VERSION = 3
_SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS certificates (
    slug TEXT PRIMARY KEY,
    parent_slug TEXT REFERENCES certificates(slug),
    role TEXT NOT NULL,
    common_name TEXT NOT NULL,
    serial TEXT NOT NULL UNIQUE,
    key_algo TEXT NOT NULL,
    not_before TEXT NOT NULL,
    not_after TEXT NOT NULL,
    status TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    key_protection TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cert_not_after ON certificates(not_after);
CREATE INDEX IF NOT EXISTS idx_cert_parent ON certificates(parent_slug);
CREATE TABLE IF NOT EXISTS history (
    slug TEXT NOT NULL, serial TEXT NOT NULL, not_after TEXT NOT NULL, archived_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS revocations (
    serial TEXT PRIMARY KEY, slug TEXT NOT NULL, issuer_slug TEXT NOT NULL,
    revoked_at TEXT NOT NULL, reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS crl_numbers (issuer_slug TEXT PRIMARY KEY, number INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, action TEXT NOT NULL,
    slug TEXT, detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS vault_keys (slug TEXT PRIMARY KEY, vault TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cert_notes (
    slug TEXT PRIMARY KEY, note TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
    BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
    BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
"""


@dataclass(frozen=True)
class CertRecord:
    slug: str
    parent_slug: str | None
    role: CertRole
    common_name: str
    serial: str
    key_algo: str
    not_before: str
    not_after: str
    status: CertStatus
    fingerprint: str
    key_protection: KeyProtection
    created_at: str

    @property
    def expires(self) -> datetime:
        return datetime.fromisoformat(self.not_after)


@dataclass(frozen=True)
class Revocation:
    serial: str
    slug: str
    issuer_slug: str
    revoked_at: str
    reason: str


@dataclass(frozen=True)
class AuditEntry:
    at: str
    action: str
    slug: str | None
    detail: str


_COLUMNS = ", ".join(f.name for f in fields(CertRecord))
_PLACEHOLDERS = ", ".join("?" for _ in fields(CertRecord))


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path
        # The GUI runs one use case at a time on a worker thread; access is never concurrent.
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._migrate()

    def close(self) -> None:
        self._conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._conn:
            yield self._conn

    def _migrate(self) -> None:
        with self.transaction() as conn:
            conn.executescript(_SCHEMA)
            row = conn.execute("SELECT version FROM schema_version").fetchone()
            if row is None:
                conn.execute("INSERT INTO schema_version (version) VALUES (?)", (SCHEMA_VERSION,))
            elif row[0] < SCHEMA_VERSION:
                # Each step only adds a table (v2 vault_keys, v3 cert_notes); empty means default.
                conn.execute("UPDATE schema_version SET version = ?", (SCHEMA_VERSION,))

    @property
    def schema_version(self) -> int:
        return int(self._conn.execute("SELECT version FROM schema_version").fetchone()[0])

    def insert(self, record: CertRecord) -> None:
        try:
            with self.transaction() as conn:
                conn.execute(
                    f"INSERT INTO certificates ({_COLUMNS}) VALUES ({_PLACEHOLDERS})",  # noqa: S608
                    _row(record),
                )
        except sqlite3.IntegrityError as exc:
            raise AlreadyExistsError(f"Certificate {record.slug!r} already exists") from exc

    def replace(self, record: CertRecord, old: CertRecord) -> None:
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO history (slug, serial, not_after, archived_at) VALUES (?, ?, ?, ?)",
                (old.slug, old.serial, old.not_after, now_iso()),
            )
            conn.execute(
                "UPDATE certificates SET serial = ?, key_algo = ?, not_before = ?, not_after = ?,"
                " status = ?, fingerprint = ?, key_protection = ? WHERE slug = ?",
                (
                    record.serial,
                    record.key_algo,
                    record.not_before,
                    record.not_after,
                    record.status.value,
                    record.fingerprint,
                    record.key_protection.value,
                    record.slug,
                ),
            )

    def get(self, slug: str) -> CertRecord:
        row = self._conn.execute(
            f"SELECT {_COLUMNS} FROM certificates WHERE slug = ?", (slug,)  # noqa: S608
        ).fetchone()
        if row is None:
            raise NotFoundError(f"No certificate named {slug!r}")
        return _record(row)

    def find(self, slug: str) -> CertRecord | None:
        try:
            return self.get(slug)
        except NotFoundError:
            return None

    def all(self) -> list[CertRecord]:
        rows = self._conn.execute(
            f"SELECT {_COLUMNS} FROM certificates ORDER BY rowid"  # noqa: S608
        ).fetchall()
        return [_record(r) for r in rows]

    def by_role(self, role: CertRole, status: CertStatus = CertStatus.ACTIVE) -> list[CertRecord]:
        rows = self._conn.execute(
            f"SELECT {_COLUMNS} FROM certificates WHERE role = ? AND status = ?"  # noqa: S608
            " ORDER BY rowid",
            (role.value, status.value),
        ).fetchall()
        return [_record(r) for r in rows]

    def children(self, slug: str) -> list[CertRecord]:
        rows = self._conn.execute(
            f"SELECT {_COLUMNS} FROM certificates WHERE parent_slug = ? ORDER BY rowid",  # noqa: S608
            (slug,),
        ).fetchall()
        return [_record(r) for r in rows]

    def expiring_before(self, cutoff: datetime) -> list[CertRecord]:
        rows = self._conn.execute(
            f"SELECT {_COLUMNS} FROM certificates WHERE status = ? AND not_after <= ?"  # noqa: S608
            " ORDER BY not_after",
            (CertStatus.ACTIVE.value, cutoff.isoformat(timespec="seconds")),
        ).fetchall()
        return [_record(r) for r in rows]

    def set_status(self, slug: str, status: CertStatus) -> None:
        with self.transaction() as conn:
            conn.execute("UPDATE certificates SET status = ? WHERE slug = ?", (status.value, slug))

    def set_key_protection(self, slug: str, protection: KeyProtection) -> None:
        with self.transaction() as conn:
            conn.execute(
                "UPDATE certificates SET key_protection = ? WHERE slug = ?",
                (protection.value, slug),
            )

    def key_vault(self, slug: str) -> str:
        row = self._conn.execute("SELECT vault FROM vault_keys WHERE slug = ?", (slug,)).fetchone()
        return str(row[0]) if row else DEFAULT_VAULT

    def set_key_vault(self, slug: str, vault: str | None) -> None:
        with self.transaction() as conn:
            conn.execute("DELETE FROM vault_keys WHERE slug = ?", (slug,))
            if vault is not None and vault != DEFAULT_VAULT:
                conn.execute("INSERT INTO vault_keys (slug, vault) VALUES (?, ?)", (slug, vault))

    def add_revocation(self, rev: Revocation) -> None:
        with self.transaction() as conn:
            conn.execute("INSERT OR REPLACE INTO revocations VALUES (?, ?, ?, ?, ?)", astuple(rev))

    def revocations_for(self, issuer_slug: str) -> list[Revocation]:
        rows = self._conn.execute(
            "SELECT serial, slug, issuer_slug, revoked_at, reason FROM revocations"
            " WHERE issuer_slug = ? ORDER BY revoked_at",
            (issuer_slug,),
        ).fetchall()
        return [Revocation(*r) for r in rows]

    def next_crl_number(self, issuer_slug: str) -> int:
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO crl_numbers (issuer_slug, number) VALUES (?, 1)"
                " ON CONFLICT(issuer_slug) DO UPDATE SET number = number + 1",
                (issuer_slug,),
            )
            row = conn.execute(
                "SELECT number FROM crl_numbers WHERE issuer_slug = ?", (issuer_slug,)
            ).fetchone()
        return int(row[0])

    def audit(self, action: str, slug: str | None, detail: str = "") -> None:
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO audit (at, action, slug, detail) VALUES (?, ?, ?, ?)",
                (now_iso(), action, slug, detail),
            )

    def audit_log(self, limit: int) -> list[AuditEntry]:
        rows = self._conn.execute(
            "SELECT at, action, slug, detail FROM audit ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [AuditEntry(*r) for r in rows]


def _row(record: CertRecord) -> tuple[object, ...]:
    return tuple(v.value if hasattr(v, "value") else v for v in astuple(record))


def _record(row: tuple[object, ...]) -> CertRecord:
    values = list(row)
    values[2] = CertRole(values[2])
    values[8] = CertStatus(values[8])
    values[10] = KeyProtection(values[10])
    return CertRecord(*values)  # type: ignore[arg-type]
