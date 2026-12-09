from __future__ import annotations

import sys
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib  # type: ignore[import-not-found,no-redef,unused-ignore]

HELP_FILE = Path(__file__).with_name("help.toml")


@dataclass(frozen=True)
class HelpTopic:
    title: str
    brief: str
    detail: str = ""


@lru_cache(maxsize=1)
def topics() -> dict[str, HelpTopic]:
    with HELP_FILE.open("rb") as handle:
        raw = tomllib.load(handle)
    return {key: HelpTopic(**{k: v.strip() for k, v in data.items()}) for key, data in raw.items()}
