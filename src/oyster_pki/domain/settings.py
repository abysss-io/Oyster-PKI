from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from oyster_pki.domain.constants import Source

Layer = tuple[Source, Mapping[str, object]]


@dataclass(frozen=True)
class Resolved:
    value: object
    source: Source

    def text(self) -> str:
        return str(getattr(self.value, "value", self.value))


def resolve(keys: Sequence[str], layers: Sequence[Layer]) -> dict[str, Resolved]:
    resolved: dict[str, Resolved] = {}
    for key in keys:
        for source, values in layers:
            value = values.get(key)
            if value is not None and value != "":
                resolved[key] = Resolved(value, source)
                break
    return resolved


def value_of(settings: Mapping[str, Resolved], key: str) -> object | None:
    item = settings.get(key)
    return item.value if item else None
