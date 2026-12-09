from __future__ import annotations

import json
import sys
from enum import Enum
from pathlib import Path

from pydantic import ValidationError

from oyster_pki.domain.constants import (
    MAX_VALIDITY_DAYS,
    HashAlgo,
    KeyAlgo,
    P12Mode,
    Profile,
)
from oyster_pki.domain.errors import InputError, NotFoundError
from oyster_pki.domain.models import SubjectSpec
from oyster_pki.domain.util import check_slug
from oyster_pki.features.inventory.store import write_public

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib  # type: ignore[import-not-found,no-redef,unused-ignore]

Value = str | int
SUBJECT_KEYS = ("organization", "org_unit", "country", "state", "locality")
LEAF_KEYS = ("key", "hash", "days", "p12", "issuer")
WORKSPACE_KEYS = (
    *SUBJECT_KEYS,
    "profile",
    "crl_url",
    "p12",
    "hash",
    "server_key",
    "server_days",
    "client_key",
    "client_days",
    "server_issuer",
    "client_issuer",
)
PRESET_KEYS = (*LEAF_KEYS, *SUBJECT_KEYS)
_ENUMS: dict[str, type[Enum]] = {
    "key": KeyAlgo,
    "server_key": KeyAlgo,
    "client_key": KeyAlgo,
    "hash": HashAlgo,
    "p12": P12Mode,
    "profile": Profile,
}
PRINTABLE_MIN = 0x20
_INT_KEYS = ("days", "server_days", "client_days")
_SLUG_KEYS = ("issuer", "server_issuer", "client_issuer")


def validate_value(key: str, raw: Value) -> Value:
    if key in _ENUMS:
        return str(_parse_enum(key, str(raw)))
    if key in _INT_KEYS:
        return _parse_days(key, raw)
    if key in _SLUG_KEYS:
        return check_slug(str(raw))
    if key == "country":
        return _subject_field(key, str(raw))
    if key == "crl_url" and not str(raw).startswith(("http://", "https://")):
        raise InputError("crl_url must be an http(s) URL")
    if any(ord(c) < PRINTABLE_MIN for c in str(raw)):
        raise InputError(f"{key} must not contain control characters")
    return str(raw)


def _parse_enum(key: str, raw: str) -> str:
    try:
        return str(_ENUMS[key](raw).value)
    except ValueError as exc:
        allowed = ", ".join(m.value for m in _ENUMS[key])
        raise InputError(f"Invalid {key} {raw!r}; choose one of: {allowed}") from exc


def _parse_days(key: str, raw: Value) -> int:
    try:
        days = int(raw)
    except ValueError as exc:
        raise InputError(f"{key} must be a number of days") from exc
    if not 1 <= days <= MAX_VALIDITY_DAYS:
        raise InputError(f"{key} must be between 1 and {MAX_VALIDITY_DAYS}")
    return days


def _subject_field(key: str, raw: str) -> str:
    try:
        spec = SubjectSpec(common_name="x", **{key: raw})
    except ValidationError as exc:
        raise InputError(f"Invalid {key}: {exc.errors()[0]['msg']}") from exc
    return str(getattr(spec, key))


def dumps(data: dict[str, dict[str, Value]] | dict[str, Value]) -> str:
    lines: list[str] = []
    tables: list[tuple[str, dict[str, Value]]] = []
    for key, value in data.items():
        if isinstance(value, dict):
            tables.append((key, value))
        else:
            lines.append(f"{key} = {_literal(value)}")
    for name, table in tables:
        lines += ["", f"[{name}]"] + [f"{k} = {_literal(v)}" for k, v in table.items()]
    return "\n".join(lines).strip() + "\n"


def _literal(value: Value) -> str:
    if isinstance(value, int):
        return str(value)
    return json.dumps(value)


def _load(path: Path) -> dict[str, object]:
    if not path.is_file():
        return {}
    try:
        return dict(tomllib.loads(path.read_text(encoding="utf-8")))
    except tomllib.TOMLDecodeError as exc:
        raise InputError(f"Cannot parse {path}: {exc}") from exc


class WorkspaceConfig:
    def __init__(self, path: Path) -> None:
        self.path = path

    def values(self) -> dict[str, Value]:
        raw = _load(self.path)
        return {k: v for k, v in raw.items() if k in WORKSPACE_KEYS and isinstance(v, str | int)}

    def get(self, key: str) -> Value | None:
        return self.values().get(key)

    def set(self, key: str, value: Value) -> Value:
        if key not in WORKSPACE_KEYS:
            raise InputError(f"Unknown setting {key!r}; known: {', '.join(WORKSPACE_KEYS)}")
        data = self.values()
        data[key] = validate_value(key, value)
        write_public(self.path, dumps(data).encode())
        return data[key]

    def update(self, values: dict[str, Value]) -> None:
        for key, value in values.items():
            self.set(key, value)

    def unset(self, key: str) -> None:
        data = self.values()
        data.pop(key, None)
        write_public(self.path, dumps(data).encode())


class Presets:
    def __init__(self, path: Path) -> None:
        self.path = path

    def all(self) -> dict[str, dict[str, Value]]:
        raw = _load(self.path)
        return {k: v for k, v in raw.items() if isinstance(v, dict)}

    def get(self, name: str) -> dict[str, Value]:
        presets = self.all()
        if name not in presets:
            raise NotFoundError(f"No preset named {name!r}")
        return presets[name]

    def save(self, name: str, values: dict[str, Value]) -> dict[str, Value]:
        check_slug(name)
        unknown = set(values) - set(PRESET_KEYS)
        if unknown:
            raise InputError(f"Unknown preset settings: {', '.join(sorted(unknown))}")
        if not values:
            raise InputError("A preset needs at least one setting")
        cleaned = {k: validate_value(k, v) for k, v in values.items()}
        presets = self.all()
        presets[name] = cleaned
        write_public(self.path, dumps(presets).encode())
        return cleaned

    def delete(self, name: str) -> None:
        presets = self.all()
        if presets.pop(name, None) is None:
            raise NotFoundError(f"No preset named {name!r}")
        write_public(self.path, dumps(presets).encode())
