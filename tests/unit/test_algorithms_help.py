from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from oyster_pki.domain.algorithms import (
    HASH_RATINGS,
    KEY_RATINGS,
    P12_RATINGS,
    RATING_MAX,
    compact,
    pearls,
)
from oyster_pki.domain.constants import PQ_ALGOS, CertRole, HashAlgo, KeyAlgo, P12Mode
from oyster_pki.domain.errors import InputError
from oyster_pki.domain.hierarchy import can_issue_ca, child_path_len
from oyster_pki.domain.util import check_p12_password
from oyster_pki.tui import clipboard
from oyster_pki.tui.widgets import topics
from tests.conftest import posix_only


def test_every_option_is_rated() -> None:
    assert set(KEY_RATINGS) == set(KeyAlgo)
    assert set(HASH_RATINGS) == set(HashAlgo)
    assert set(P12_RATINGS) == set(P12Mode)
    assert {k for k, r in KEY_RATINGS.items() if r.quantum_safe} == set(PQ_ALGOS)


def test_ratings_are_in_range() -> None:
    for rating in [*KEY_RATINGS.values(), *HASH_RATINGS.values(), *P12_RATINGS.values()]:
        scores = (rating.strength, rating.speed, rating.size, rating.compatibility)
        assert all(1 <= s <= RATING_MAX for s in scores)


@pytest.mark.parametrize(("score", "text"), [(0, "○○○○○"), (3, "●●●○○"), (9, "●●●●●")])
def test_pearls_clamps(score: int, text: str) -> None:
    assert pearls(score) == text


def test_compact_marks_quantum_safe() -> None:
    assert "Quantum-safe" in compact(KEY_RATINGS[KeyAlgo.ML_DSA_65])
    assert "Quantum-safe" not in compact(KEY_RATINGS[KeyAlgo.EC_P256])


@pytest.mark.parametrize(
    ("default", "limit", "expected"),
    [(1, 2, 1), (1, 1, 0), (0, 2, 0), (None, 2, None), (2, None, 2)],
)
def test_child_path_len(default: int | None, limit: int | None, expected: int | None) -> None:
    assert child_path_len(default, limit) == expected


def test_can_issue_ca() -> None:
    assert can_issue_ca(CertRole.INTERMEDIATE, 2) and not can_issue_ca(CertRole.INTERMEDIATE, 1)
    assert can_issue_ca(CertRole.ISSUING_SERVER, 1) and not can_issue_ca(CertRole.ISSUING_SERVER, 0)
    assert can_issue_ca(CertRole.ISSUING_CLIENT, None)


def test_check_p12_password() -> None:
    assert check_p12_password("eight888") == "eight888"
    with pytest.raises(InputError):
        check_p12_password("short")


def test_help_topics_complete() -> None:
    items = topics()

    assert len(items) >= 30
    assert all(t.title and t.brief and len(t.brief) <= 120 for t in items.values())
    assert {"key", "hash", "p12", "copy", "new_ca", "ca_new_passphrase"} <= set(items)


def _fake_tool(directory: Path, name: str, sink: Path) -> None:
    tool = directory / name
    tool.write_text(f"#!/bin/sh\ncat > {sink}\n")
    tool.chmod(tool.stat().st_mode | stat.S_IXUSR)


@posix_only
def test_system_copy_uses_stdin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sink = tmp_path / "clip"
    _fake_tool(tmp_path, "xclip", sink)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setenv("DISPLAY", ":0")

    assert clipboard._system_copy("s3cret-value") == "xclip"
    assert sink.read_text() == "s3cret-value"


def test_system_copy_without_display(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("WAYLAND_DISPLAY", "DISPLAY", "SYSTEMROOT"):
        monkeypatch.delenv(name, raising=False)

    assert clipboard._system_copy("x") is None
