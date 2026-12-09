from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib  # type: ignore[import-not-found,no-redef,unused-ignore]

GUIDE_FILE = Path(__file__).with_name("guide.toml")
CALLOUT_KINDS = ("tip", "note", "warning")
CALLOUT_PATTERN = re.compile(r"^> \[!(TIP|NOTE|WARNING)\][ \t]*", re.IGNORECASE | re.MULTILINE)


@dataclass(frozen=True)
class GuideSection:
    id: str
    group: str
    title: str
    summary: str
    body: str
    icon: str = ""
    illustration: str = ""

    def matches(self, query: str) -> bool:
        needle = query.strip().casefold()
        haystack = f"{self.title}\n{self.summary}\n{self.body}".casefold()
        return all(word in haystack for word in needle.split())

    def markdown(self) -> str:
        return f"# {self.title}\n\n*{self.summary}*\n\n{plain_callouts(self.body)}"


@lru_cache(maxsize=1)
def sections() -> tuple[GuideSection, ...]:
    with GUIDE_FILE.open("rb") as handle:
        raw = tomllib.load(handle)
    return tuple(
        GuideSection(**{key: str(value).strip() for key, value in item.items()})
        for item in raw["section"]
    )


def section(section_id: str) -> GuideSection:
    return next(item for item in sections() if item.id == section_id)


def plain_callouts(markdown: str) -> str:
    return CALLOUT_PATTERN.sub(lambda m: f"> **{m.group(1).capitalize()}:** ", markdown)
