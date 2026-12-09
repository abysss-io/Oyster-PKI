from __future__ import annotations

from cryptography import x509
from cryptography.x509.oid import NameOID
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from oyster_pki.domain.constants import (
    CA_ROLES,
    CN_MAX_LENGTH,
    COUNTRY_CODE_LENGTH,
    MAX_VALIDITY_DAYS,
    CertRole,
    HashAlgo,
    KeyAlgo,
)
from oyster_pki.domain.sans import SanSet

_FIELD_MAX = 128
_PRINTABLE_MIN = 0x20
_DEL = 0x7F
_NAME_ATTRS = (
    ("country", NameOID.COUNTRY_NAME),
    ("state", NameOID.STATE_OR_PROVINCE_NAME),
    ("locality", NameOID.LOCALITY_NAME),
    ("organization", NameOID.ORGANIZATION_NAME),
    ("org_unit", NameOID.ORGANIZATIONAL_UNIT_NAME),
    ("common_name", NameOID.COMMON_NAME),
)


class SubjectSpec(BaseModel):
    model_config = ConfigDict(frozen=True, str_strip_whitespace=True)

    common_name: str = Field(min_length=1, max_length=CN_MAX_LENGTH)
    organization: str | None = Field(default=None, max_length=_FIELD_MAX)
    org_unit: str | None = Field(default=None, max_length=_FIELD_MAX)
    country: str | None = None
    state: str | None = Field(default=None, max_length=_FIELD_MAX)
    locality: str | None = Field(default=None, max_length=_FIELD_MAX)

    @field_validator("country")
    @classmethod
    def _country(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        if len(value) != COUNTRY_CODE_LENGTH or not value.isalpha():
            raise ValueError("country must be a 2-letter ISO code")
        return value.upper()

    @field_validator("organization", "org_unit", "state", "locality")
    @classmethod
    def _blank_to_none(cls, value: str | None) -> str | None:
        return value or None

    @field_validator("common_name", "organization", "org_unit", "state", "locality")
    @classmethod
    def _printable(cls, value: str | None) -> str | None:
        if value and any(ord(c) < _PRINTABLE_MIN or ord(c) == _DEL for c in value):
            raise ValueError("control characters are not allowed in names")
        return value

    def to_name(self) -> x509.Name:
        attrs = [
            x509.NameAttribute(oid, str(getattr(self, field)))
            for field, oid in _NAME_ATTRS
            if getattr(self, field)
        ]
        return x509.Name(attrs)

    @classmethod
    def from_name(cls, name: x509.Name) -> SubjectSpec:
        values: dict[str, str] = {}
        for field, oid in _NAME_ATTRS:
            attrs = name.get_attributes_for_oid(oid)
            if attrs:
                values[field] = str(attrs[0].value)
        values.setdefault("common_name", name.rfc4514_string() or "unnamed")
        return cls(**values)


class CertSpec(BaseModel):
    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    role: CertRole
    subject: SubjectSpec
    sans: SanSet = Field(default_factory=SanSet)
    key_algo: KeyAlgo
    hash_algo: HashAlgo = HashAlgo.SHA256
    days: int = Field(ge=1, le=MAX_VALIDITY_DAYS)
    path_len: int | None = Field(default=None, ge=0)
    permitted_domains: tuple[str, ...] = ()
    crl_url: str | None = None

    @model_validator(mode="after")
    def _role_rules(self) -> CertSpec:
        if self.role == CertRole.SERVER and self.sans.is_empty():
            raise ValueError("server certificates need at least one DNS name or IP address")
        if self.role not in CA_ROLES and (self.path_len is not None or self.permitted_domains):
            raise ValueError("path length and name constraints apply to CAs only")
        if self.crl_url and not self.crl_url.startswith(("http://", "https://")):
            raise ValueError("crl_url must be an http(s) URL")
        return self
