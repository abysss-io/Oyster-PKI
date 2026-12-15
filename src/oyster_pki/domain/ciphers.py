from __future__ import annotations

from dataclasses import dataclass

from oyster_pki.domain.constants import Severity
from oyster_pki.domain.tls_constants import MIN_CIPHER_BITS

_TLS13_PREFIX = "TLS_"
_KX_EPHEMERAL = {"ECDHE": "ECDHE", "DHE": "DHE", "EDH": "DHE"}
_KX_STATIC = {"ECDH": "ECDH (static)", "DH": "DH (static)"}
_KX_ANON = {"ADH": "DH (anonymous)", "AECDH": "ECDH (anonymous)"}
_KX_PSK = {"PSK": "PSK", "SRP": "SRP"}
_AUTH = {"RSA": "RSA", "ECDSA": "ECDSA", "DSS": "DSA", "PSK": "PSK", "aNULL": "none"}
_MACS = {"SHA": "HMAC-SHA1", "SHA256": "HMAC-SHA256", "SHA384": "HMAC-SHA384", "MD5": "HMAC-MD5"}
_AEAD_MARKS = ("GCM", "CCM", "POLY1305")
_ENC_NAMES = {"DES-CBC3": "3DES-CBC", "DES-CBC": "DES-CBC"}


@dataclass(frozen=True)
class SuitePart:
    label: str
    value: str
    severity: Severity
    note: str
    code: str = ""


@dataclass(frozen=True)
class SuiteRating:
    name: str
    parts: tuple[SuitePart, ...]

    @property
    def forward_secret(self) -> bool:
        return self.parts[0].severity == Severity.OK

    @property
    def problems(self) -> list[SuitePart]:
        return [p for p in self.parts if p.code]


@dataclass(frozen=True)
class _Split:
    kx: str
    auth: str
    enc: str
    mac: str
    export: bool = False


def split_suite(name: str, cert_key: str = "") -> _Split:
    """OpenSSL names (ECDHE-RSA-AES128-GCM-SHA256, AES256-SHA) and TLS 1.3 IANA names."""
    if name.startswith(_TLS13_PREFIX):
        body = name[len(_TLS13_PREFIX) :].rsplit("_", 1)[0].replace("_", "-")
        return _Split("ECDHE/DHE (TLS 1.3)", cert_key or "certificate", body, "AEAD")
    tokens = name.split("-")
    export = tokens[0] == "EXP"
    tokens = tokens[1:] if export else tokens
    kx, tokens = _kx(tokens)
    auth, tokens = _auth(kx, tokens)
    mac = tokens[-1] if tokens and tokens[-1] in _MACS else ""
    enc = "-".join(tokens[:-1] if mac else tokens)
    aead = any(mark in enc for mark in _AEAD_MARKS)
    return _Split(
        kx, auth, _ENC_NAMES.get(enc, enc), "AEAD" if aead else _MACS.get(mac, mac), export
    )


def _kx(tokens: list[str]) -> tuple[str, list[str]]:
    head = tokens[0]
    for table in (_KX_EPHEMERAL, _KX_STATIC, _KX_ANON, _KX_PSK):
        if head in table:
            return table[head], tokens[1:]
    if head == "RSA" and len(tokens) > 1 and tokens[1] == "PSK":
        return "RSA-PSK", tokens[2:]
    return "RSA", tokens


def _auth(kx: str, tokens: list[str]) -> tuple[str, list[str]]:
    if "anonymous" in kx:
        return "none", tokens
    if tokens and tokens[0] in _AUTH:
        return _AUTH[tokens[0]], tokens[1:]
    return ("PSK" if "PSK" in kx else "RSA"), tokens


def rate_suite(name: str, bits: int = 0, cert_key: str = "") -> SuiteRating:
    split = split_suite(name, cert_key)
    parts = (
        _rate_kx(split),
        _rate_auth(split.auth),
        _rate_enc(split.enc, bits),
        _rate_mac(split.mac),
    )
    return SuiteRating(name, parts)


def _rate_kx(split: _Split) -> SuitePart:
    label, kx = "Key exchange", split.kx
    if split.export:
        return SuitePart(
            label, f"{kx} export", Severity.ERROR, "Export-grade, breakable", "kx-export"
        )
    if "anonymous" in kx:
        return SuitePart(label, kx, Severity.ERROR, "No server authentication", "kx-anon")
    if kx.startswith(("ECDHE", "DHE")):
        return SuitePart(label, kx, Severity.OK, "Forward secrecy")
    if "PSK" in kx or kx == "SRP":
        return SuitePart(label, kx, Severity.INFO, "Pre-shared key")
    return SuitePart(label, kx, Severity.WARNING, "No forward secrecy", "kx-nofs")


def _rate_auth(auth: str) -> SuitePart:
    label = "Authentication"
    if auth == "none":
        return SuitePart(label, "none", Severity.ERROR, "Anyone can impersonate", "auth-none")
    if auth == "DSA":
        return SuitePart(label, auth, Severity.WARNING, "DSA is deprecated", "auth-dsa")
    return SuitePart(label, auth, Severity.OK, "Certificate signature")


_ENC_ERRORS = (
    ("NULL", "No encryption", "enc-null"),
    ("RC4", "RC4 is broken (RFC 7465)", "enc-rc4"),
    ("3DES", "64-bit block, Sweet32", "enc-3des"),
    ("DES", "56-bit key, broken", "enc-des"),
)


def _rate_enc(enc: str, bits: int) -> SuitePart:
    label = "Encryption"
    for mark, note, code in _ENC_ERRORS:
        if enc.startswith(mark):
            return SuitePart(label, enc, Severity.ERROR, note, code)
    if 0 < bits < MIN_CIPHER_BITS:
        return SuitePart(label, enc, Severity.ERROR, f"Only {bits}-bit", "enc-weak-bits")
    if any(mark in enc for mark in _AEAD_MARKS):
        strength = f"{bits}-bit, authenticated" if bits else "Authenticated (AEAD)"
        return SuitePart(label, enc, Severity.OK, strength)
    return SuitePart(label, enc, Severity.WARNING, "CBC mode: padding-oracle risk", "enc-cbc")


def _rate_mac(mac: str) -> SuitePart:
    label = "Integrity"
    if mac == "AEAD":
        return SuitePart(label, "AEAD", Severity.OK, "Built into the cipher")
    if mac == "HMAC-MD5":
        return SuitePart(label, mac, Severity.ERROR, "MD5 is broken", "mac-md5")
    if mac == "HMAC-SHA1":
        return SuitePart(label, mac, Severity.INFO, "Legacy but not broken")
    return SuitePart(label, mac or "-", Severity.OK, "HMAC")
