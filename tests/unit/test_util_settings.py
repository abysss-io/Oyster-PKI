from __future__ import annotations

import pytest

from oyster_pki.domain.constants import MIN_PASSPHRASE_LENGTH, Source
from oyster_pki.domain.errors import InputError
from oyster_pki.domain.settings import resolve, value_of
from oyster_pki.domain.util import (
    check_new_passphrase,
    check_slug,
    generate_password,
    parse_duration_days,
    parse_ttl_seconds,
    slugify,
)


@pytest.mark.parametrize(
    ("text", "slug"),
    [("api.acme.lan", "api-acme-lan"), ("Acme Root CA", "acme-root-ca"), ("  Ünï  ", "n")],
)
def test_slugify(text: str, slug: str) -> None:
    assert slugify(text) == slug


def test_slugify_rejects_unusable() -> None:
    with pytest.raises(InputError):
        slugify("!!!")


@pytest.mark.parametrize("bad", ["../etc", "A", "-x", "x-", "a/b", "", "x" * 65])
def test_check_slug_blocks_traversal_and_bad_names(bad: str) -> None:
    with pytest.raises(InputError):
        check_slug(bad)


def test_generate_password() -> None:
    passwords = {generate_password() for _ in range(20)}

    assert len(passwords) == 20
    for password in passwords:
        assert any(c.isupper() for c in password) and any(c.isdigit() for c in password)
    with pytest.raises(InputError):
        generate_password(4)


def test_new_passphrase_length() -> None:
    assert check_new_passphrase("x" * MIN_PASSPHRASE_LENGTH) == b"x" * MIN_PASSPHRASE_LENGTH
    with pytest.raises(InputError):
        check_new_passphrase("short")


@pytest.mark.parametrize(
    ("text", "days"), [("30", 30), ("30d", 30), ("2w", 14), ("3m", 90), ("1y", 365)]
)
def test_durations(text: str, days: int) -> None:
    assert parse_duration_days(text) == days


@pytest.mark.parametrize(("text", "seconds"), [("900", 900), ("15m", 900), ("1h", 3600), ("5s", 5)])
def test_ttl(text: str, seconds: int) -> None:
    assert parse_ttl_seconds(text) == seconds


def test_bad_durations() -> None:
    with pytest.raises(InputError):
        parse_duration_days("soon")
    with pytest.raises(InputError):
        parse_ttl_seconds("1d")


def test_resolve_uses_first_non_empty_layer() -> None:
    layers = [
        (Source.FLAG, {"key": None, "days": 10}),
        (Source.PRESET, {"key": "", "hash": "sha384"}),
        (Source.WORKSPACE, {"key": "ec-p384"}),
        (Source.ROLE, {"key": "ec-p256", "hash": "sha256", "days": 397}),
    ]

    resolved = resolve(["key", "hash", "days", "missing"], layers)

    assert resolved["key"].value == "ec-p384" and resolved["key"].source == Source.WORKSPACE
    assert resolved["hash"].source == Source.PRESET
    assert resolved["days"].source == Source.FLAG
    assert "missing" not in resolved
    assert value_of(resolved, "days") == 10 and value_of(resolved, "missing") is None
