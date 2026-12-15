from __future__ import annotations

import hashlib
import re
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from oyster_pki.domain.constants import (
    CA_KEY_ENTRY_PREFIX,
    CUSTODIAN_NAME_MAX,
    GCM_NONCE_BYTES,
    KEY_FILE_ID_HEX,
    MAX_CUSTODIANS,
    MIN_CUSTODIANS,
    MIN_THRESHOLD,
    SCRYPT_MAX_N,
    SCRYPT_MAX_P,
    SCRYPT_MAX_R,
    SCRYPT_MIN_N,
    SCRYPT_N,
    SCRYPT_P,
    SCRYPT_R,
    VAULT_FORMAT,
    VAULT_ID_BYTES,
    VAULT_KEY_BYTES,
    VAULT_MAX_NAME_LENGTH,
    VAULT_MAX_ORIGIN_LENGTH,
    VAULT_SALT_BYTES,
    VAULT_VERSION,
    VAULT_VERSION_FACTORS,
    VaultEntryKind,
)
from oyster_pki.domain.errors import InputError, VaultIntegrityError

HEX_PATTERN = r"^[0-9a-f]+$"
SHA256_HEX_LENGTH = 64
KDF_NAME = "scrypt"
# Unicode letters and digits; inner spaces are fine (record titles), edges are not.
_SEGMENT = r"[^\W_](?:[\w .@+-]*[\w.@+-])?"
ENTRY_NAME_RE = re.compile(rf"^{_SEGMENT}(?:/{_SEGMENT})*$")
CUSTODIAN_RE = r"^[A-Za-z0-9][A-Za-z0-9 ._@+-]*$"
_FROZEN = ConfigDict(frozen=True, extra="forbid")


class KdfParams(BaseModel):
    model_config = _FROZEN
    name: str = KDF_NAME
    salt: str = Field(pattern=HEX_PATTERN, min_length=2 * VAULT_SALT_BYTES)
    n: int = Field(default=SCRYPT_N, ge=SCRYPT_MIN_N, le=SCRYPT_MAX_N)
    r: int = Field(default=SCRYPT_R, ge=1, le=SCRYPT_MAX_R)
    p: int = Field(default=SCRYPT_P, ge=1, le=SCRYPT_MAX_P)

    @field_validator("name")
    @classmethod
    def _known_kdf(cls, value: str) -> str:
        if value != KDF_NAME:
            raise ValueError(f"unsupported KDF {value!r}")
        return value

    @field_validator("n")
    @classmethod
    def _power_of_two(cls, value: int) -> int:
        if value & (value - 1):
            raise ValueError("scrypt n must be a power of two")
        return value

    def derive(self, passphrase: bytes) -> bytes:
        kdf = Scrypt(bytes.fromhex(self.salt), VAULT_KEY_BYTES, self.n, self.r, self.p)
        return kdf.derive(passphrase)


class Custodian(BaseModel):
    model_config = _FROZEN
    name: str = Field(pattern=CUSTODIAN_RE, max_length=CUSTODIAN_NAME_MAX)
    x: int = Field(ge=1, le=MAX_CUSTODIANS)
    kdf: KdfParams
    share: str = Field(pattern=HEX_PATTERN)


class SplitPolicy(BaseModel):
    model_config = _FROZEN
    threshold: int = Field(ge=MIN_THRESHOLD, le=MAX_CUSTODIANS)
    custodians: tuple[Custodian, ...] = Field(min_length=MIN_CUSTODIANS, max_length=MAX_CUSTODIANS)

    @model_validator(mode="after")
    def _consistent(self) -> SplitPolicy:
        names = {c.name.casefold() for c in self.custodians}
        xs = {c.x for c in self.custodians}
        if len(names) != len(self.custodians) or len(xs) != len(self.custodians):
            raise ValueError("custodian names and shares must be unique")
        if self.threshold > len(self.custodians):
            raise ValueError("threshold is larger than the number of custodians")
        return self

    def custodian(self, name: str) -> Custodian | None:
        return next((c for c in self.custodians if c.name.casefold() == name.casefold()), None)


class VaultHeader(BaseModel):
    model_config = _FROZEN
    format: str
    version: int
    vault_id: str = Field(pattern=HEX_PATTERN, min_length=2 * VAULT_ID_BYTES)
    created_at: str
    kdf: KdfParams | None = None
    split: SplitPolicy | None = None
    key_file_id: str | None = Field(default=None, pattern=HEX_PATTERN, min_length=KEY_FILE_ID_HEX)
    totp: str | None = Field(default=None, pattern=HEX_PATTERN)
    wrapped_key: str = Field(pattern=HEX_PATTERN)

    @field_validator("format")
    @classmethod
    def _format(cls, value: str) -> str:
        if value != VAULT_FORMAT:
            raise ValueError("not a Oyster vault")
        return value

    @field_validator("version")
    @classmethod
    def _version(cls, value: int) -> int:
        if value not in (VAULT_VERSION, VAULT_VERSION_FACTORS):
            raise ValueError(f"unsupported vault version {value}")
        return value

    @model_validator(mode="after")
    def _protection(self) -> VaultHeader:
        if (self.kdf is None) == (self.split is None):
            raise ValueError("vault needs exactly one of a passphrase or a custodian split")
        if (self.version == VAULT_VERSION) == self.has_factors:
            raise ValueError("vault version does not match its unlock factors")
        return self

    @property
    def has_factors(self) -> bool:
        return self.split is not None or self.key_file_id is not None or self.totp is not None


class Revision(BaseModel):
    model_config = _FROZEN
    object_id: str = Field(pattern=HEX_PATTERN, min_length=2 * VAULT_ID_BYTES)
    size: int = Field(ge=0)
    sha256: str = Field(pattern=HEX_PATTERN, min_length=SHA256_HEX_LENGTH)
    saved_at: str
    refs: tuple[str, ...] = ()


class RecordInfo(BaseModel):
    """Plain listing data of a record, kept in the (encrypted) index for search."""

    model_config = _FROZEN
    username: str = ""
    url: str = ""
    tags: tuple[str, ...] = ()
    expires: str | None = None
    otp: bool = False
    attachments: int = 0


class VaultEntry(BaseModel):
    model_config = _FROZEN
    object_id: str = Field(pattern=HEX_PATTERN, min_length=2 * VAULT_ID_BYTES)
    kind: VaultEntryKind
    size: int = Field(ge=0)
    sha256: str = Field(pattern=HEX_PATTERN, min_length=SHA256_HEX_LENGTH)
    created_at: str
    origin: str | None = Field(default=None, max_length=VAULT_MAX_ORIGIN_LENGTH)
    updated_at: str | None = None
    refs: tuple[str, ...] = ()
    history: tuple[Revision, ...] = ()
    info: RecordInfo | None = None

    def revision(self, saved_at: str) -> Revision:
        return Revision(
            object_id=self.object_id,
            size=self.size,
            sha256=self.sha256,
            saved_at=saved_at,
            refs=self.refs,
        )

    def object_ids(self) -> set[str]:
        ids = {self.object_id, *self.refs}
        for old in self.history:
            ids |= {old.object_id, *old.refs}
        return ids


class VaultIndex(BaseModel):
    model_config = _FROZEN
    version: int = VAULT_VERSION
    entries: dict[str, VaultEntry] = Field(default_factory=dict)

    @field_validator("entries")
    @classmethod
    def _names(cls, value: dict[str, VaultEntry]) -> dict[str, VaultEntry]:
        for name, entry in value.items():
            check_entry_name(name, entry.kind)
        return value

    def with_entry(self, name: str, entry: VaultEntry) -> VaultIndex:
        return self.model_copy(update={"entries": {**self.entries, name: entry}})

    def without(self, name: str) -> VaultIndex:
        kept = {k: v for k, v in self.entries.items() if k != name}
        return self.model_copy(update={"entries": kept})

    def object_ids(self) -> set[str]:
        return {oid for entry in self.entries.values() for oid in entry.object_ids()}


def check_entry_name(name: str, kind: VaultEntryKind) -> str:
    if len(name) > VAULT_MAX_NAME_LENGTH or not ENTRY_NAME_RE.match(name):
        raise InputError(
            f"Invalid vault entry name {name!r}: use letters, digits, '._@+-' and '/' "
            f"(max {VAULT_MAX_NAME_LENGTH})"
        )
    if name.startswith(CA_KEY_ENTRY_PREFIX) != (kind == VaultEntryKind.CA_KEY):
        raise InputError(f"The {CA_KEY_ENTRY_PREFIX!r} prefix is reserved for sealed CA keys")
    return name


def seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = secrets.token_bytes(GCM_NONCE_BYTES)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def open_sealed(key: bytes, blob: bytes, aad: bytes, what: str) -> bytes:
    if len(blob) <= GCM_NONCE_BYTES:
        raise VaultIntegrityError(f"Vault {what} is truncated")
    try:
        return AESGCM(key).decrypt(blob[:GCM_NONCE_BYTES], blob[GCM_NONCE_BYTES:], aad)
    except InvalidTag as exc:
        raise VaultIntegrityError(f"Vault {what} failed authentication (tampered?)") from exc


def header_aad(vault_id: str, kdf: KdfParams) -> bytes:
    fields = (VAULT_FORMAT, str(VAULT_VERSION), vault_id, kdf.name, kdf.salt)
    return "/".join((*fields, str(kdf.n), str(kdf.r), str(kdf.p))).encode()


def index_aad(vault_id: str) -> bytes:
    return f"{VAULT_FORMAT}/{vault_id}/index".encode()


def object_aad(vault_id: str, object_id: str) -> bytes:
    return f"{VAULT_FORMAT}/{vault_id}/object/{object_id}".encode()


def new_kdf() -> KdfParams:
    return KdfParams(salt=secrets.token_hex(VAULT_SALT_BYTES))


def encrypt_index(data_key: bytes, vault_id: str, index: VaultIndex) -> bytes:
    # Defaults are left out so vaults that never use records stay readable by 0.7.
    return seal(
        data_key, index.model_dump_json(exclude_defaults=True).encode(), index_aad(vault_id)
    )


def decrypt_index(data_key: bytes, vault_id: str, blob: bytes) -> VaultIndex:
    plain = open_sealed(data_key, blob, index_aad(vault_id), "index")
    try:
        return VaultIndex.model_validate_json(plain)
    except ValidationError as exc:
        raise VaultIntegrityError("Vault index is malformed") from exc


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
