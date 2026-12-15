from __future__ import annotations

import math
import secrets
import string
from dataclasses import dataclass

from oyster_pki.domain.constants import (
    DEFAULT_PASSWORD_LENGTH,
    GENERATOR_AMBIGUOUS,
    GENERATOR_MAX_LENGTH,
    GENERATOR_MIN_LENGTH,
    GENERATOR_SYMBOLS,
    STRENGTH_GOOD_BELOW_BITS,
    STRENGTH_POOR_BELOW_BITS,
    STRENGTH_WEAK_BELOW_BITS,
    PasswordStrength,
)
from oyster_pki.domain.errors import InputError

_CLASSES = (string.ascii_lowercase, string.ascii_uppercase, string.digits, GENERATOR_SYMBOLS)
_REPEAT_FACTOR = 0.5


@dataclass(frozen=True)
class GeneratorOptions:
    length: int = DEFAULT_PASSWORD_LENGTH
    lower: bool = True
    upper: bool = True
    digits: bool = True
    symbols: bool = True
    avoid_ambiguous: bool = True

    def pools(self) -> list[str]:
        chosen = (self.lower, self.upper, self.digits, self.symbols)
        drop = GENERATOR_AMBIGUOUS if self.avoid_ambiguous else ""
        return [
            "".join(c for c in pool if c not in drop)
            for pool, on in zip(_CLASSES, chosen, strict=True)
            if on
        ]


@dataclass(frozen=True)
class Strength:
    bits: float
    level: PasswordStrength


def generate(options: GeneratorOptions) -> str:
    pools = options.pools()
    if not pools:
        raise InputError("Choose at least one character class")
    if not GENERATOR_MIN_LENGTH <= options.length <= GENERATOR_MAX_LENGTH:
        raise InputError(
            f"Password length must be {GENERATOR_MIN_LENGTH} to {GENERATOR_MAX_LENGTH}"
        )
    if options.length < len(pools):
        raise InputError("The password is too short to hold every chosen class")
    alphabet = "".join(pools)
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(options.length))
        if all(any(c in pool for c in candidate) for pool in pools):
            return candidate


def _charset_size(password: str) -> int:
    size = sum(len(pool) for pool in _CLASSES if any(c in pool for c in password))
    others = {c for c in password if not any(c in pool for pool in _CLASSES)}
    return size + len(others)


def estimate(password: str) -> Strength:
    """Charset entropy with a penalty for repeated characters; a guide, not a guarantee."""
    if not password:
        return Strength(0.0, PasswordStrength.POOR)
    unique = len(set(password))
    effective = unique + (len(password) - unique) * _REPEAT_FACTOR
    bits = effective * math.log2(max(_charset_size(password), 2))
    return Strength(round(bits, 1), _level(bits))


def _level(bits: float) -> PasswordStrength:
    if bits < STRENGTH_POOR_BELOW_BITS:
        return PasswordStrength.POOR
    if bits < STRENGTH_WEAK_BELOW_BITS:
        return PasswordStrength.WEAK
    if bits < STRENGTH_GOOD_BELOW_BITS:
        return PasswordStrength.GOOD
    return PasswordStrength.EXCELLENT
