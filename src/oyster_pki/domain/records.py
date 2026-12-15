from __future__ import annotations

import base64
import binascii
from datetime import date
from urllib.parse import parse_qs, unquote, urlparse

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from oyster_pki.domain.constants import (
    OTP_ALGORITHMS,
    OTP_DIGITS_RANGE,
    OTP_PERIOD_RANGE,
    RECORD_ATTACHMENTS_MAX,
    RECORD_FIELDS_MAX,
    RECORD_NOTES_MAX,
    RECORD_TAG_MAX,
    RECORD_TAGS_MAX,
    RECORD_TEXT_MAX,
    TOTP_DIGITS,
    TOTP_ISSUER,
    TOTP_PERIOD,
    VAULT_MAX_NAME_LENGTH,
)
from oyster_pki.domain.errors import InputError

_FROZEN = ConfigDict(frozen=True, extra="forbid")
_HASHES: dict[str, type[hashes.SHA1 | hashes.SHA256 | hashes.SHA512]] = {
    "SHA1": hashes.SHA1,
    "SHA256": hashes.SHA256,
    "SHA512": hashes.SHA512,
}
_OTPAUTH = "otpauth"


class CustomField(BaseModel):
    model_config = _FROZEN
    name: str = Field(min_length=1, max_length=RECORD_TAG_MAX)
    value: str = Field(max_length=RECORD_TEXT_MAX)
    protected: bool = False


class Attachment(BaseModel):
    model_config = _FROZEN
    name: str = Field(min_length=1, max_length=VAULT_MAX_NAME_LENGTH)
    object_id: str
    size: int = Field(ge=0)
    sha256: str


class OtpSpec(BaseModel):
    model_config = _FROZEN
    secret: str
    digits: int = Field(default=TOTP_DIGITS, ge=OTP_DIGITS_RANGE[0], le=OTP_DIGITS_RANGE[1])
    period: int = Field(default=TOTP_PERIOD, ge=OTP_PERIOD_RANGE[0], le=OTP_PERIOD_RANGE[1])
    algorithm: str = "SHA1"

    @field_validator("secret")
    @classmethod
    def _base32(cls, value: str) -> str:
        cleaned = value.replace(" ", "").upper().rstrip("=")
        try:
            base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))
        except (binascii.Error, ValueError) as exc:
            raise ValueError("the OTP secret is not valid base32") from exc
        if not cleaned:
            raise ValueError("the OTP secret is empty")
        return cleaned

    @field_validator("algorithm")
    @classmethod
    def _algorithm(cls, value: str) -> str:
        if value.upper() not in OTP_ALGORITHMS:
            raise ValueError(f"OTP algorithm must be one of {', '.join(OTP_ALGORITHMS)}")
        return value.upper()


class Record(BaseModel):
    model_config = _FROZEN
    username: str = Field(default="", max_length=RECORD_TEXT_MAX)
    password: str = Field(default="", max_length=RECORD_TEXT_MAX)
    url: str = Field(default="", max_length=RECORD_TEXT_MAX)
    notes: str = Field(default="", max_length=RECORD_NOTES_MAX)
    tags: tuple[str, ...] = Field(default=(), max_length=RECORD_TAGS_MAX)
    fields: tuple[CustomField, ...] = Field(default=(), max_length=RECORD_FIELDS_MAX)
    otp: OtpSpec | None = None
    expires: date | None = None
    attachments: tuple[Attachment, ...] = Field(default=(), max_length=RECORD_ATTACHMENTS_MAX)

    @field_validator("tags")
    @classmethod
    def _tags(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        cleaned = tuple(dict.fromkeys(t.strip() for t in value if t.strip()))
        if any(len(t) > RECORD_TAG_MAX for t in cleaned):
            raise ValueError(f"tags are limited to {RECORD_TAG_MAX} characters")
        return cleaned

    @field_validator("fields")
    @classmethod
    def _unique_fields(cls, value: tuple[CustomField, ...]) -> tuple[CustomField, ...]:
        if len({f.name.casefold() for f in value}) != len(value):
            raise ValueError("custom field names must be different")
        return value

    def expired(self, today: date) -> bool:
        return self.expires is not None and self.expires <= today

    def attachment(self, name: str) -> Attachment | None:
        return next((a for a in self.attachments if a.name == name), None)


def parse_otp(text: str) -> OtpSpec:
    """A bare base32 secret, or an otpauth://totp/… URI as shown under a QR code."""
    value = text.strip()
    try:
        if not value.lower().startswith(f"{_OTPAUTH}:"):
            return OtpSpec(secret=value)
        return _from_uri(value)
    except ValidationError as exc:
        message = str(exc.errors()[0]["msg"]).removeprefix("Value error, ")
        raise InputError(f"Invalid OTP setup: {message}") from exc
    except ValueError as exc:
        raise InputError(f"Invalid OTP setup: {exc}") from exc


def _from_uri(uri: str) -> OtpSpec:
    parsed = urlparse(uri)
    if parsed.netloc.lower() != "totp":
        raise ValueError("only time-based (totp) codes are supported")
    query = {k.lower(): unquote(v[0]) for k, v in parse_qs(parsed.query).items()}
    return OtpSpec(
        secret=query.get("secret", ""),
        digits=int(query.get("digits", TOTP_DIGITS)),
        period=int(query.get("period", TOTP_PERIOD)),
        algorithm=query.get("algorithm", "SHA1"),
    )


def otp_text(spec: OtpSpec | None) -> str:
    """What a user would paste back: the bare secret, or a URI when settings differ."""
    if spec is None:
        return ""
    if (spec.digits, spec.period, spec.algorithm) == (TOTP_DIGITS, TOTP_PERIOD, "SHA1"):
        return spec.secret
    query = f"secret={spec.secret}&digits={spec.digits}&period={spec.period}"
    return f"{_OTPAUTH}://totp/{TOTP_ISSUER}?{query}&algorithm={spec.algorithm}"


def otp_now(spec: OtpSpec, at: float) -> tuple[str, int]:
    """The current code and the seconds it stays valid."""
    key = base64.b32decode(spec.secret + "=" * (-len(spec.secret) % 8))
    engine = TOTP(
        key, spec.digits, _HASHES[spec.algorithm](), spec.period, enforce_key_length=False
    )
    seconds = int(at)
    return engine.generate(seconds).decode(), spec.period - seconds % spec.period
