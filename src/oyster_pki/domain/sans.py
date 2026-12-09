from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import TypeVar
from urllib.parse import urlparse

from cryptography import x509

from oyster_pki.domain.errors import InputError

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_DNS_LABEL = r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
_DNS_RE = re.compile(rf"^(\*\.)?({_DNS_LABEL}\.)*{_DNS_LABEL}\.?$")
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,253}$")
_DNS_MAX_LENGTH = 253
_PREFIXES = ("dns", "ip", "email", "uri")
_T = TypeVar("_T")


@dataclass(frozen=True)
class SanSet:
    dns: tuple[str, ...] = field(default_factory=tuple)
    ips: tuple[IPAddress, ...] = field(default_factory=tuple)
    emails: tuple[str, ...] = field(default_factory=tuple)
    uris: tuple[str, ...] = field(default_factory=tuple)

    def is_empty(self) -> bool:
        return not (self.dns or self.ips or self.emails or self.uris)

    def describe(self) -> str:
        parts = [f"DNS:{d}" for d in self.dns] + [f"IP:{i}" for i in self.ips]
        parts += [f"email:{e}" for e in self.emails] + [f"URI:{u}" for u in self.uris]
        return ", ".join(parts) or "(none)"

    def to_extension(self) -> x509.SubjectAlternativeName | None:
        if self.is_empty():
            return None
        names: list[x509.GeneralName] = [x509.DNSName(d) for d in self.dns]
        names += [x509.IPAddress(i) for i in self.ips]
        names += [x509.RFC822Name(e) for e in self.emails]
        names += [x509.UniformResourceIdentifier(u) for u in self.uris]
        return x509.SubjectAlternativeName(names)


def classify(names: Sequence[str]) -> SanSet:
    buckets: dict[str, list[str]] = {p: [] for p in _PREFIXES}
    for raw in names:
        kind, value = _split(raw.strip())
        buckets[kind].append(value)
    return SanSet(
        dns=_dedupe(d.lower().rstrip(".") for d in buckets["dns"]),
        ips=_dedupe(ipaddress.ip_address(i) for i in buckets["ip"]),
        emails=_dedupe(buckets["email"]),
        uris=_dedupe(buckets["uri"]),
    )


def merge(a: SanSet, b: SanSet) -> SanSet:
    return SanSet(
        dns=_dedupe([*a.dns, *b.dns]),
        ips=_dedupe([*a.ips, *b.ips]),
        emails=_dedupe([*a.emails, *b.emails]),
        uris=_dedupe([*a.uris, *b.uris]),
    )


def from_extension(ext: x509.SubjectAlternativeName) -> SanSet:
    return SanSet(
        dns=tuple(ext.get_values_for_type(x509.DNSName)),
        ips=tuple(ext.get_values_for_type(x509.IPAddress)),  # type: ignore[arg-type]
        emails=tuple(ext.get_values_for_type(x509.RFC822Name)),
        uris=tuple(ext.get_values_for_type(x509.UniformResourceIdentifier)),
    )


def _split(raw: str) -> tuple[str, str]:
    if not raw:
        raise InputError("Empty name")
    prefix, sep, rest = raw.partition(":")
    if sep and prefix.lower() in _PREFIXES:
        return _validated(prefix.lower(), rest)
    return _validated(detect_kind(raw), raw)


def detect_kind(value: str) -> str:
    if _is_ip(value):
        return "ip"
    if ":" in value:
        return "uri"
    if "@" in value:
        return "email"
    return "dns"


def _validated(kind: str, value: str) -> tuple[str, str]:
    checks = {"dns": _valid_dns, "ip": _is_ip, "email": _valid_email, "uri": _valid_uri}
    if not checks[kind](value):
        raise InputError(f"Invalid {kind.upper()} name: {value!r}")
    return kind, value


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _valid_dns(value: str) -> bool:
    return len(value) <= _DNS_MAX_LENGTH and bool(_DNS_RE.match(value))


def _valid_email(value: str) -> bool:
    return bool(_EMAIL_RE.match(value))


def _valid_uri(value: str) -> bool:
    parsed = urlparse(value)
    return bool(parsed.scheme and (parsed.netloc or parsed.path)) and " " not in value


def _dedupe(values: Iterable[_T]) -> tuple[_T, ...]:
    return tuple(dict.fromkeys(values))
