from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum

from oyster_pki.domain.constants import (
    DEFAULT_EXPIRY_WINDOW_DAYS,
    CertRole,
    CertStatus,
)
from oyster_pki.features.inventory.db import CertRecord

SORT_COLUMNS = ("Name", "Role", "Key", "Expires", "Days left", "Status", "Key storage", "Note")
_COL_NAME, _COL_ROLE, _COL_KEY, _COL_EXPIRES, _COL_DAYS, _COL_STATUS, _COL_STORAGE = range(7)
COL_NOTE = 7
SortKey = str | float


class RoleGroup(str, Enum):
    ROOT = "root"
    INTERMEDIATE = "intermediate"
    ISSUING = "issuing"
    SERVER = "server"
    CLIENT = "client"


class StatusGroup(str, Enum):
    VALID = "valid"
    EXPIRING = "expiring"
    EXPIRED = "expired"
    REVOKED = "revoked"


ROLE_LABELS = (
    (RoleGroup.ROOT, "Root CA"),
    (RoleGroup.INTERMEDIATE, "Intermediate CA"),
    (RoleGroup.ISSUING, "Issuing CA"),
    (RoleGroup.SERVER, "Server certificate"),
    (RoleGroup.CLIENT, "Client certificate"),
)
STATUS_LABELS = (
    (StatusGroup.VALID, "Valid"),
    (StatusGroup.EXPIRING, "Expiring soon"),
    (StatusGroup.EXPIRED, "Expired"),
    (StatusGroup.REVOKED, "Revoked"),
)
_ROLE_GROUPS = {
    CertRole.ROOT: RoleGroup.ROOT,
    CertRole.INTERMEDIATE: RoleGroup.INTERMEDIATE,
    CertRole.ISSUING_SERVER: RoleGroup.ISSUING,
    CertRole.ISSUING_CLIENT: RoleGroup.ISSUING,
    CertRole.SERVER: RoleGroup.SERVER,
    CertRole.CLIENT: RoleGroup.CLIENT,
}


@dataclass(frozen=True)
class Filters:
    text: str = ""
    role: RoleGroup | None = None
    status: StatusGroup | None = None
    key_algo: str | None = None
    within_days: int | None = None

    @property
    def active(self) -> bool:
        return self != Filters()


def role_group(record: CertRecord) -> RoleGroup:
    return _ROLE_GROUPS[record.role]


def days_left(record: CertRecord, now: datetime) -> int:
    return (_aware(record.expires) - now).days


def status_groups(record: CertRecord, now: datetime) -> frozenset[StatusGroup]:
    if record.status == CertStatus.REVOKED:
        return frozenset({StatusGroup.REVOKED})
    if _aware(record.expires) <= now:
        return frozenset({StatusGroup.EXPIRED})
    if days_left(record, now) <= DEFAULT_EXPIRY_WINDOW_DAYS:
        return frozenset({StatusGroup.VALID, StatusGroup.EXPIRING})
    return frozenset({StatusGroup.VALID})


def matches(record: CertRecord, filters: Filters, now: datetime, note: str = "") -> bool:
    """The search box matches the name or the note."""
    needle = filters.text.strip().lower()
    checks = (
        not needle or needle in record.slug.lower() or needle in note.lower(),
        filters.role is None or role_group(record) == filters.role,
        filters.status is None or filters.status in status_groups(record, now),
        filters.key_algo is None or record.key_algo == filters.key_algo,
        filters.within_days is None or _expires_within(record, filters.within_days, now),
    )
    return all(checks)


def visible_slugs(
    records: Iterable[CertRecord],
    filters: Filters,
    now: datetime,
    notes: dict[str, str] | None = None,
) -> tuple[set[str], set[str]]:
    """Return (matching slugs, matching slugs plus all their ancestors)."""
    by_slug = {record.slug: record for record in records}
    notes = notes or {}
    hits = {s for s, r in by_slug.items() if matches(r, filters, now, notes.get(s, ""))}
    shown = set(hits)
    for slug in hits:
        shown.update(_ancestors(by_slug, slug))
    return hits, shown


def sort_key(column: int, record: CertRecord, now: datetime, note: str = "") -> SortKey:
    keys: dict[int, SortKey] = {
        _COL_NAME: record.slug.casefold(),
        _COL_ROLE: record.role.value,
        _COL_KEY: record.key_algo.casefold(),
        _COL_EXPIRES: _aware(record.expires).timestamp(),
        _COL_DAYS: float(days_left(record, now)),
        _COL_STATUS: record.status.value,
        _COL_STORAGE: record.key_protection.value,
        COL_NOTE: note.casefold(),
    }
    if column not in keys:
        raise ValueError(f"No sortable column {column}")
    return keys[column]


def _expires_within(record: CertRecord, days: int, now: datetime) -> bool:
    expires = _aware(record.expires)
    return now < expires <= now + timedelta(days=days)


def _ancestors(by_slug: dict[str, CertRecord], slug: str) -> Iterable[str]:
    seen = {slug}
    parent = by_slug[slug].parent_slug
    while parent is not None and parent in by_slug and parent not in seen:
        seen.add(parent)
        yield parent
        parent = by_slug[parent].parent_slug


def _aware(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
