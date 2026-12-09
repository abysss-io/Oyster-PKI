from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass, field
from urllib.parse import quote

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.twofactor import InvalidToken
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from pydantic import BaseModel, ConfigDict, Field

from oyster_pki.domain.constants import (
    KEK_INFO,
    KEY_FILE_HEADER,
    KEY_FILE_ID_HEX,
    KEY_FILE_ID_LABEL,
    RECOVERY_CODE_COUNT,
    RECOVERY_CODE_GROUP,
    RECOVERY_CODE_GROUPS,
    TOTP_DIGITS,
    TOTP_ISSUER,
    TOTP_PERIOD,
    TOTP_SECRET_BYTES,
    TOTP_WINDOW_STEPS,
    VAULT_KEY_BYTES,
)
from oyster_pki.domain.errors import InputError

_BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_SEPARATOR = "-"


@dataclass(frozen=True)
class Credentials:
    passphrase: bytes | None = None
    custodians: dict[str, bytes] = field(default_factory=dict)
    key_file: bytes | None = None
    code: str | None = None


@dataclass(frozen=True)
class UnlockPolicy:
    custodians: tuple[str, ...] = ()
    threshold: int = 0
    key_file_id: str | None = None
    totp: bool = False

    @property
    def split(self) -> bool:
        return bool(self.custodians)

    @property
    def factors(self) -> bool:
        return self.split or self.key_file_id is not None or self.totp


class TotpConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    secret: str = Field(pattern=r"^[A-Z2-7]+$")
    digits: int = TOTP_DIGITS
    period: int = TOTP_PERIOD
    recovery: tuple[str, ...] = ()


def kek(material: bytes, vault_id: str) -> bytes:
    hkdf = HKDF(hashes.SHA256(), VAULT_KEY_BYTES, bytes.fromhex(vault_id), KEK_INFO)
    return hkdf.derive(material)


def new_key_file() -> bytes:
    return secrets.token_bytes(VAULT_KEY_BYTES)


def render_key_file(secret: bytes) -> str:
    return f"{KEY_FILE_HEADER}\n{secret.hex()}\n"


def parse_key_file(text: str) -> bytes:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) != 2 or lines[0] != KEY_FILE_HEADER:
        raise InputError("Not an Oyster vault key file")
    try:
        secret = bytes.fromhex(lines[1])
    except ValueError as exc:
        raise InputError("Vault key file is damaged") from exc
    if len(secret) != VAULT_KEY_BYTES:
        raise InputError("Vault key file is damaged")
    return secret


def key_file_id(secret: bytes) -> str:
    return hashlib.sha256(KEY_FILE_ID_LABEL + secret).hexdigest()[:KEY_FILE_ID_HEX]


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(TOTP_SECRET_BYTES)).decode().rstrip("=")


def _totp(config_secret: str, digits: int, period: int) -> TOTP:
    padded = config_secret + "=" * (-len(config_secret) % 8)
    key = base64.b32decode(padded)
    return TOTP(key, digits, hashes.SHA1(), period, enforce_key_length=False)  # noqa: S303


def totp_code(secret: str, at: float) -> str:
    return _totp(secret, TOTP_DIGITS, TOTP_PERIOD).generate(int(at)).decode()


def verify_totp(config: TotpConfig, code: str, at: float) -> bool:
    token = code.strip().replace(" ", "").encode()
    if len(token) != config.digits or not token.isdigit():
        return False
    engine = _totp(config.secret, config.digits, config.period)
    for step in range(-TOTP_WINDOW_STEPS, TOTP_WINDOW_STEPS + 1):
        try:
            engine.verify(token, int(at) + step * config.period)
        except InvalidToken:
            continue
        return True
    return False


def provisioning_uri(secret: str, account: str) -> str:
    label = quote(f"{TOTP_ISSUER}:{account}")
    query = f"secret={secret}&issuer={TOTP_ISSUER}&algorithm=SHA1"
    return f"otpauth://totp/{label}?{query}&digits={TOTP_DIGITS}&period={TOTP_PERIOD}"


def new_recovery_codes() -> list[str]:
    def group() -> str:
        return "".join(secrets.choice(_BASE32) for _ in range(RECOVERY_CODE_GROUP))

    return [
        _SEPARATOR.join(group() for _ in range(RECOVERY_CODE_GROUPS))
        for _ in range(RECOVERY_CODE_COUNT)
    ]


def _normalize(code: str) -> str:
    return code.strip().upper().replace(_SEPARATOR, "").replace(" ", "")


def recovery_hash(code: str) -> str:
    return hashlib.sha256(_normalize(code).encode()).hexdigest()


def match_recovery(config: TotpConfig, code: str) -> str | None:
    if len(_normalize(code)) != RECOVERY_CODE_GROUP * RECOVERY_CODE_GROUPS:
        return None
    wanted = recovery_hash(code)
    for stored in config.recovery:
        if hmac.compare_digest(stored, wanted):
            return stored
    return None
