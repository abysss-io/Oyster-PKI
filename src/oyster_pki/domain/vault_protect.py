from __future__ import annotations

import json
import secrets
from dataclasses import dataclass

from oyster_pki.domain.constants import (
    SHARE_BYTES,
    VAULT_FORMAT,
    VAULT_ID_BYTES,
    VAULT_KEY_BYTES,
    VAULT_VERSION,
    VAULT_VERSION_FACTORS,
)
from oyster_pki.domain.errors import FactorError, InputError, VaultIntegrityError
from oyster_pki.domain.factors import Credentials, TotpConfig, UnlockPolicy, kek, key_file_id
from oyster_pki.domain.shamir import Share, combine, split
from oyster_pki.domain.vault import (
    Custodian,
    KdfParams,
    SplitPolicy,
    VaultHeader,
    header_aad,
    new_kdf,
    open_sealed,
    seal,
)

Unlock = KdfParams | SplitPolicy
_PLACEHOLDER = "00"


@dataclass(frozen=True)
class Protection:
    unlock: Unlock
    base: bytes
    key_file: bytes | None = None
    totp: str | None = None

    @property
    def has_factors(self) -> bool:
        split_mode = isinstance(self.unlock, SplitPolicy)
        return split_mode or self.key_file is not None or self.totp is not None

    @property
    def token(self) -> bytes:
        return make_token(self.base, self.key_file)


def make_token(base: bytes, key_file: bytes | None) -> bytes:
    return (base + (key_file or b"")).hex().encode()


def new_vault_id() -> str:
    return secrets.token_hex(VAULT_ID_BYTES)


def factor_aad(header: VaultHeader) -> bytes:
    group = header.split
    policy = {
        "kdf": header.kdf.model_dump() if header.kdf else None,
        "split": (
            None
            if group is None
            else [group.threshold, [[c.name, c.x, c.kdf.model_dump()] for c in group.custodians]]
        ),
        "key_file_id": header.key_file_id,
        "totp": header.totp is not None,
    }
    body = json.dumps(policy, sort_keys=True, separators=(",", ":"))
    return f"{VAULT_FORMAT}/{VAULT_VERSION_FACTORS}/{header.vault_id}/{body}".encode()


def share_aad(vault_id: str, name: str, x: int, kdf: KdfParams) -> bytes:
    fields = (VAULT_FORMAT, vault_id, "share", str(x), name, kdf.salt)
    return "/".join((*fields, str(kdf.n), str(kdf.r), str(kdf.p))).encode()


def totp_aad(vault_id: str) -> bytes:
    return f"{VAULT_FORMAT}/{vault_id}/totp".encode()


def passphrase_protection(passphrase: bytes) -> Protection:
    kdf = new_kdf()
    return Protection(kdf, kdf.derive(passphrase))


def split_protection(vault_id: str, custodians: dict[str, bytes], threshold: int) -> Protection:
    base = secrets.token_bytes(VAULT_KEY_BYTES)
    shares = split(base, len(custodians), threshold)
    members = tuple(
        _custodian(vault_id, name, secret, share)
        for (name, secret), share in zip(custodians.items(), shares, strict=True)
    )
    return Protection(SplitPolicy(threshold=threshold, custodians=members), base)


def _custodian(vault_id: str, name: str, passphrase: bytes, share: Share) -> Custodian:
    kdf = new_kdf()
    aad = share_aad(vault_id, name, share.x, kdf)
    wrapped = seal(kdf.derive(passphrase), share.to_bytes(), aad)
    return Custodian(name=name, x=share.x, kdf=kdf, share=wrapped.hex())


def assemble(vault_id: str, created_at: str, data_key: bytes, p: Protection) -> VaultHeader:
    if isinstance(p.unlock, KdfParams) and not p.has_factors:
        wrapped = seal(p.base, data_key, header_aad(vault_id, p.unlock))
        return VaultHeader(
            format=VAULT_FORMAT,
            version=VAULT_VERSION,
            vault_id=vault_id,
            created_at=created_at,
            kdf=p.unlock,
            wrapped_key=wrapped.hex(),
        )
    draft = VaultHeader(
        format=VAULT_FORMAT,
        version=VAULT_VERSION_FACTORS,
        vault_id=vault_id,
        created_at=created_at,
        kdf=p.unlock if isinstance(p.unlock, KdfParams) else None,
        split=p.unlock if isinstance(p.unlock, SplitPolicy) else None,
        key_file_id=key_file_id(p.key_file) if p.key_file else None,
        totp=p.totp,
        wrapped_key=_PLACEHOLDER,
    )
    material = p.base + (p.key_file or b"")
    wrapped = seal(kek(material, vault_id), data_key, factor_aad(draft))
    return draft.model_copy(update={"wrapped_key": wrapped.hex()})


def _untoken(header: VaultHeader, value: bytes) -> tuple[bytes, bytes | None] | None:
    try:
        raw = bytes.fromhex(value.decode())
    except (ValueError, UnicodeDecodeError):
        return None
    if len(raw) != VAULT_KEY_BYTES * (2 if header.key_file_id else 1):
        return None
    return raw[:VAULT_KEY_BYTES], raw[VAULT_KEY_BYTES:] or None


def _open_key(key: bytes, header: VaultHeader, aad: bytes) -> bytes | None:
    try:
        data = open_sealed(key, bytes.fromhex(header.wrapped_key), aad, "key")
    except VaultIntegrityError:
        return None
    return data if len(data) == VAULT_KEY_BYTES else None


def unwrap_key(header: VaultHeader, secret: bytes) -> bytes | None:
    # Plain (v1) vaults take the passphrase; factor vaults take the session token instead.
    if header.version == VAULT_VERSION and header.kdf is not None:
        return _open_key(header.kdf.derive(secret), header, header_aad(header.vault_id, header.kdf))
    parts = _untoken(header, secret)
    if parts is None:
        return None
    material = parts[0] + (parts[1] or b"")
    return _open_key(kek(material, header.vault_id), header, factor_aad(header))


def current_protection(header: VaultHeader, secret: bytes) -> Protection:
    if header.version == VAULT_VERSION and header.kdf is not None:
        return Protection(header.kdf, header.kdf.derive(secret))
    parts = _untoken(header, secret)
    unlock = header.kdf or header.split
    if parts is None or unlock is None:
        raise FactorError("The vault session is no longer valid; unlock again")
    return Protection(unlock, parts[0], parts[1], header.totp)


def credentials_token(header: VaultHeader, creds: Credentials) -> bytes:
    base = _combine(header, creds) if header.split else _passphrase_base(header, creds)
    return make_token(base, _key_file(header, creds))


def _passphrase_base(header: VaultHeader, creds: Credentials) -> bytes:
    if not creds.passphrase or header.kdf is None:
        raise FactorError("Enter the vault passphrase")
    return header.kdf.derive(creds.passphrase)


def _combine(header: VaultHeader, creds: Credentials) -> bytes:
    group = header.split
    if group is None:
        raise FactorError("This vault has no custodians")
    vault_id = header.vault_id
    shares = [_open_share(vault_id, _member(group, n), s) for n, s in creds.custodians.items()]
    if len(shares) < group.threshold:
        total = len(group.custodians)
        raise FactorError(f"{group.threshold} of {total} custodians must enter their passphrases")
    return combine(shares)


def _member(group: SplitPolicy, name: str) -> Custodian:
    member = group.custodian(name)
    if member is None:
        raise InputError(f"Unknown custodian {name!r}")
    return member


def _open_share(vault_id: str, member: Custodian, secret: bytes) -> Share:
    aad = share_aad(vault_id, member.name, member.x, member.kdf)
    try:
        raw = open_sealed(member.kdf.derive(secret), bytes.fromhex(member.share), aad, "share")
    except VaultIntegrityError as exc:
        raise FactorError(f"Wrong passphrase for custodian {member.name}") from exc
    if len(raw) != SHARE_BYTES or raw[0] != member.x:
        raise VaultIntegrityError(f"Share of custodian {member.name} is malformed")
    return Share.from_bytes(raw)


def _key_file(header: VaultHeader, creds: Credentials) -> bytes | None:
    if header.key_file_id is None:
        return None
    if creds.key_file is None:
        raise FactorError("This vault needs its key file")
    if key_file_id(creds.key_file) != header.key_file_id:
        raise FactorError("This key file belongs to another vault")
    return creds.key_file


def policy_of(header: VaultHeader) -> UnlockPolicy:
    group = header.split
    names = tuple(c.name for c in group.custodians) if group else ()
    threshold = group.threshold if group else 0
    return UnlockPolicy(names, threshold, header.key_file_id, header.totp is not None)


def seal_totp(data_key: bytes, vault_id: str, config: TotpConfig) -> str:
    return seal(data_key, config.model_dump_json().encode(), totp_aad(vault_id)).hex()


def open_totp(data_key: bytes, header: VaultHeader) -> TotpConfig | None:
    if header.totp is None:
        return None
    blob = bytes.fromhex(header.totp)
    plain = open_sealed(data_key, blob, totp_aad(header.vault_id), "authenticator settings")
    return TotpConfig.model_validate_json(plain)
