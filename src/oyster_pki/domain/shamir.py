from __future__ import annotations

import secrets
from dataclasses import dataclass

from oyster_pki.domain.errors import InputError

FIELD_SIZE = 256
_REDUCTION = 0x11B
_GENERATOR = 3
_MAX_SHARES = FIELD_SIZE - 1


def _tables() -> tuple[list[int], list[int]]:
    exp = [0] * (2 * FIELD_SIZE)
    log = [0] * FIELD_SIZE
    value = 1
    for power in range(_MAX_SHARES):
        exp[power] = value
        log[value] = power
        value = _multiply_slow(value, _GENERATOR)
    for power in range(_MAX_SHARES, 2 * FIELD_SIZE):
        exp[power] = exp[power - _MAX_SHARES]
    return exp, log


def _multiply_slow(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a <<= 1
        if a & FIELD_SIZE:
            a ^= _REDUCTION
        b >>= 1
    return result


_EXP, _LOG = _tables()


def _mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _div(a: int, b: int) -> int:
    if a == 0:
        return 0
    return _EXP[(_LOG[a] - _LOG[b]) % _MAX_SHARES]


@dataclass(frozen=True)
class Share:
    x: int
    y: bytes

    def to_bytes(self) -> bytes:
        return bytes([self.x]) + self.y

    @classmethod
    def from_bytes(cls, data: bytes) -> Share:
        if len(data) < 2 or data[0] == 0:
            raise InputError("Malformed secret share")
        return cls(data[0], data[1:])


def _evaluate(coefficients: list[int], x: int) -> int:
    result = 0
    for coefficient in reversed(coefficients):
        result = _mul(result, x) ^ coefficient
    return result


def split(secret: bytes, count: int, threshold: int) -> list[Share]:
    if not 1 <= threshold <= count <= _MAX_SHARES:
        raise InputError(f"Need 1 <= threshold <= shares <= {_MAX_SHARES}")
    rows: list[bytearray] = [bytearray() for _ in range(count)]
    for byte in secret:
        coefficients = [byte] + [secrets.randbelow(FIELD_SIZE) for _ in range(threshold - 1)]
        for index in range(count):
            rows[index].append(_evaluate(coefficients, index + 1))
    return [Share(index + 1, bytes(row)) for index, row in enumerate(rows)]


def _basis_at_zero(xs: list[int], j: int) -> int:
    numerator, denominator = 1, 1
    for m, xm in enumerate(xs):
        if m != j:
            numerator = _mul(numerator, xm)
            denominator = _mul(denominator, xm ^ xs[j])
    return _div(numerator, denominator)


def combine(shares: list[Share]) -> bytes:
    xs = [share.x for share in shares]
    if not shares or len(set(xs)) != len(xs) or len({len(s.y) for s in shares}) != 1:
        raise InputError("Shares must be distinct and of equal length")
    weights = [_basis_at_zero(xs, j) for j in range(len(shares))]
    secret = bytearray(len(shares[0].y))
    for share, weight in zip(shares, weights, strict=True):
        for position, value in enumerate(share.y):
            secret[position] ^= _mul(value, weight)
    return bytes(secret)
