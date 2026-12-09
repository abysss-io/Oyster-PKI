from __future__ import annotations

from collections.abc import Mapping
from enum import Enum
from typing import Any

from rich.table import Table

from oyster_pki.cli.context import console
from oyster_pki.domain.algorithms import (
    HASH_RATINGS,
    KEY_RATINGS,
    P12_RATINGS,
    RATING_AXES,
    Rating,
    pearls,
)

BEST_FOR_MIN_WIDTH = 24
_SECTIONS: tuple[tuple[str, Mapping[Any, Rating]], ...] = (
    ("Key algorithms (--key)", KEY_RATINGS),
    ("Signature hashes (--hash)", HASH_RATINGS),
    ("Client bundle formats (--p12)", P12_RATINGS),
)


def algorithms_cmd() -> None:
    """Compare algorithms and formats: strength, speed, size, compatibility (● = pearls)."""
    for title, ratings in _SECTIONS:
        console.print(_table(title, ratings))
    console.print(
        "[dim]" + " · ".join(f"{label}: {text}" for _, label, text in RATING_AXES) + "[/]"
    )


def _table(title: str, ratings: Mapping[Enum, Rating]) -> Table:
    table = Table(title=title, title_justify="left")
    for column in ("Option", *(label for _, label, _ in RATING_AXES), "Level", "PQ"):
        table.add_column(column, no_wrap=True)
    table.add_column("Best for", min_width=BEST_FOR_MIN_WIDTH)
    for option, rating in ratings.items():
        scores = (pearls(getattr(rating, attr)) for attr, _, _ in RATING_AXES)
        pq = "[green]yes[/]" if rating.quantum_safe else "-"
        table.add_row(str(option.value), *scores, rating.security, pq, rating.best_for)
    return table
