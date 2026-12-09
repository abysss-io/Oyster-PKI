from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from oyster_pki.domain.constants import CertRole, CertStatus, KeyProtection
from oyster_pki.features.inventory.db import CertRecord
from oyster_pki.gui.pages.cert_filters import (
    SORT_COLUMNS,
    Filters,
    RoleGroup,
    StatusGroup,
    days_left,
    matches,
    sort_key,
    status_groups,
    visible_slugs,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def record(
    slug: str,
    role: CertRole = CertRole.SERVER,
    parent: str | None = None,
    days: int = 365,
    status: CertStatus = CertStatus.ACTIVE,
    algo: str = "ecdsa-p256",
) -> CertRecord:
    expires = (NOW + timedelta(days=days, hours=1)).isoformat()
    return CertRecord(
        slug=slug,
        parent_slug=parent,
        role=role,
        common_name=slug,
        serial="01",
        key_algo=algo,
        not_before=NOW.isoformat(),
        not_after=expires,
        status=status,
        fingerprint="ff",
        key_protection=KeyProtection.OWN,
        created_at=NOW.isoformat(),
    )


@pytest.fixture
def tree() -> list[CertRecord]:
    return [
        record("root", CertRole.ROOT, days=3650, algo="ed25519"),
        record("srv-ca", CertRole.ISSUING_SERVER, "root", days=1000),
        record("web", CertRole.SERVER, "srv-ca", days=10),
        record("api", CertRole.SERVER, "srv-ca", days=-5),
        record("old", CertRole.SERVER, "srv-ca", status=CertStatus.REVOKED),
        record("cli-ca", CertRole.ISSUING_CLIENT, "root", days=1000),
        record("bob", CertRole.CLIENT, "cli-ca", days=200),
    ]


def test_default_filters_match_everything_and_are_inactive(tree: list[CertRecord]) -> None:
    assert not Filters().active
    assert all(matches(r, Filters(), NOW) for r in tree)


def test_text_is_case_insensitive_and_trimmed(tree: list[CertRecord]) -> None:
    hits, _ = visible_slugs(tree, Filters(text="  WEB "), NOW)
    assert hits == {"web"}


@pytest.mark.parametrize(
    ("group", "expected"),
    [
        (RoleGroup.ROOT, {"root"}),
        (RoleGroup.ISSUING, {"srv-ca", "cli-ca"}),
        (RoleGroup.SERVER, {"web", "api", "old"}),
        (RoleGroup.CLIENT, {"bob"}),
        (RoleGroup.INTERMEDIATE, set()),
    ],
)
def test_role_groups(tree: list[CertRecord], group: RoleGroup, expected: set[str]) -> None:
    hits, _ = visible_slugs(tree, Filters(role=group), NOW)
    assert hits == expected


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (StatusGroup.EXPIRING, {"web"}),
        (StatusGroup.EXPIRED, {"api"}),
        (StatusGroup.REVOKED, {"old"}),
        (StatusGroup.VALID, {"root", "srv-ca", "web", "cli-ca", "bob"}),
    ],
)
def test_status_groups(tree: list[CertRecord], status: StatusGroup, expected: set[str]) -> None:
    hits, _ = visible_slugs(tree, Filters(status=status), NOW)
    assert hits == expected


def test_revoked_is_never_valid_even_when_expired() -> None:
    gone = record("x", days=-3, status=CertStatus.REVOKED)
    assert status_groups(gone, NOW) == {StatusGroup.REVOKED}


def test_key_algorithm_and_expiry_window(tree: list[CertRecord]) -> None:
    assert visible_slugs(tree, Filters(key_algo="ed25519"), NOW)[0] == {"root"}
    within = visible_slugs(tree, Filters(within_days=30), NOW)[0]
    assert within == {"web"}
    assert "api" not in within


def test_filters_combine_and_keep_ancestors(tree: list[CertRecord]) -> None:
    filters = Filters(text="web", role=RoleGroup.SERVER, status=StatusGroup.EXPIRING)
    hits, shown = visible_slugs(tree, filters, NOW)
    assert hits == {"web"}
    assert shown == {"web", "srv-ca", "root"}
    assert visible_slugs(tree, Filters(text="web", role=RoleGroup.CLIENT), NOW)[1] == set()


def test_orphans_and_parent_cycles_do_not_hang() -> None:
    records = [record("a", parent="missing"), record("b", parent="c"), record("c", parent="b")]
    _, shown = visible_slugs(records, Filters(text="b"), NOW)
    assert shown == {"b", "c"}
    assert visible_slugs(records, Filters(text="a"), NOW)[1] == {"a"}


def test_naive_timestamps_are_treated_as_utc() -> None:
    naive = record("n")
    object.__setattr__(naive, "not_after", "2030-01-01T00:00:00")
    assert days_left(naive, NOW) > 0


def test_numeric_sort_keys_order_numbers_not_text() -> None:
    low, high = record("a", days=9), record("b", days=120)
    column = SORT_COLUMNS.index("Days left")
    assert sort_key(column, low, NOW) < sort_key(column, high, NOW)
    assert str(days_left(high, NOW)) < str(days_left(low, NOW))


def test_date_and_name_sort_keys() -> None:
    soon, later = record("Zed", days=1), record("alpha", days=400)
    assert sort_key(SORT_COLUMNS.index("Expires"), soon, NOW) < sort_key(3, later, NOW)
    assert sort_key(0, later, NOW) < sort_key(0, soon, NOW)


def test_unknown_sort_column_is_an_error() -> None:
    with pytest.raises(ValueError, match="No sortable column"):
        sort_key(99, record("a"), NOW)
