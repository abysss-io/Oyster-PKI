from __future__ import annotations

import re
import secrets
import string

from oyster_pki.domain.constants import (
    DEFAULT_PASSWORD_LENGTH,
    MIN_GENERATED_PASSWORD_LENGTH,
    MIN_P12_PASSWORD_LENGTH,
    MIN_PASSPHRASE_LENGTH,
)
from oyster_pki.domain.errors import InputError

SLUG_MAX_LENGTH = 64
SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
_NON_SLUG = re.compile(r"[^a-z0-9]+")
_PASSWORD_ALPHABET = string.ascii_letters + string.digits + "-_.+=@%"


def slugify(text: str) -> str:
    slug = _NON_SLUG.sub("-", text.lower()).strip("-")[:SLUG_MAX_LENGTH].strip("-")
    if not slug:
        raise InputError(f"Cannot derive an identifier from {text!r}")
    return slug


def check_slug(slug: str) -> str:
    if not SLUG_RE.match(slug):
        raise InputError(f"Invalid identifier {slug!r}: use a-z, 0-9 and '-' (max 64)")
    return slug


def check_p12_password(password: str) -> str:
    if len(password) < MIN_P12_PASSWORD_LENGTH:
        raise InputError(f"Bundle password must be at least {MIN_P12_PASSWORD_LENGTH} characters")
    return password


def generate_password(length: int = DEFAULT_PASSWORD_LENGTH) -> str:
    if length < MIN_GENERATED_PASSWORD_LENGTH:
        raise InputError(f"Password length must be at least {MIN_GENERATED_PASSWORD_LENGTH}")
    while True:
        candidate = "".join(secrets.choice(_PASSWORD_ALPHABET) for _ in range(length))
        if _has_classes(candidate):
            return candidate


def _has_classes(value: str) -> bool:
    return (
        any(c.islower() for c in value)
        and any(c.isupper() for c in value)
        and any(c.isdigit() for c in value)
    )


def check_new_passphrase(passphrase: str) -> bytes:
    if len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise InputError(f"Passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters")
    return passphrase.encode()


def parse_duration_days(text: str) -> int:
    match = re.fullmatch(r"(\d+)\s*([dwmy]?)", text.strip().lower())
    if not match:
        raise InputError(f"Invalid duration {text!r}: use e.g. 30d, 8w, 6m, 1y")
    factor = {"": 1, "d": 1, "w": 7, "m": 30, "y": 365}[match.group(2)]
    return int(match.group(1)) * factor


def parse_ttl_seconds(text: str) -> int:
    match = re.fullmatch(r"(\d+)\s*([smh]?)", text.strip().lower())
    if not match:
        raise InputError(f"Invalid TTL {text!r}: use e.g. 900, 15m, 1h")
    factor = {"": 1, "s": 1, "m": 60, "h": 3600}[match.group(2)]
    return int(match.group(1)) * factor
