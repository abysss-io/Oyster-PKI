from __future__ import annotations

from collections.abc import Callable

from oyster_pki.domain.passwords import GeneratorOptions, Strength
from oyster_pki.facade.vault_records import RecordForm

Generate = Callable[[GeneratorOptions], str]
Rate = Callable[[str], Strength]
Check = Callable[[RecordForm], object]
RecordTools = tuple[Generate, Rate, Check]
