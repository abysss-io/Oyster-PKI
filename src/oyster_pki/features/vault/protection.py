from __future__ import annotations

import os
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING

from oyster_pki.domain.constants import (
    CUSTODIAN_NAME_MAX,
    MAX_CUSTODIANS,
    MIN_CUSTODIANS,
    MIN_THRESHOLD,
    SECRET_FILE_MODE,
)
from oyster_pki.domain.errors import AlreadyExistsError, FactorError, InputError, PolicyError
from oyster_pki.domain.factors import (
    TotpConfig,
    match_recovery,
    new_key_file,
    new_recovery_codes,
    new_totp_secret,
    parse_key_file,
    provisioning_uri,
    recovery_hash,
    render_key_file,
    verify_totp,
)
from oyster_pki.domain.util import check_new_passphrase
from oyster_pki.domain.vault_protect import passphrase_protection, seal_totp, split_protection
from oyster_pki.features.inventory.filelock import OPEN_FLAGS

if TYPE_CHECKING:
    from oyster_pki.features.vault.container import Vault


@dataclass(frozen=True)
class TotpEnrollment:
    secret: str
    uri: str


@dataclass(frozen=True)
class TotpEnabled:
    recovery_codes: list[str]
    token: bytes | None


def read_key_file(path: Path) -> bytes:
    if not path.is_file():
        raise InputError(f"No key file at {path}")
    return parse_key_file(path.read_text(encoding="utf-8"))


def _inside(path: Path, folder: Path) -> bool:
    return path.resolve().is_relative_to(folder.resolve())


def write_key_file(target: Path, workspace: Path) -> bytes:
    if _inside(target, workspace):
        raise PolicyError("Keep the key file away from the workspace, e.g. on a USB stick")
    secret = new_key_file()
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | OPEN_FLAGS, SECRET_FILE_MODE)
    except FileExistsError as exc:
        raise AlreadyExistsError(f"{target} already exists; choose a new file name") from exc
    with os.fdopen(fd, "wb") as handle:
        handle.write(render_key_file(secret).encode())
    return secret


def check_code(vault: Vault, code: str | None, now: float) -> None:
    config = vault.totp_config()
    if config is None:
        return
    if not code:
        raise FactorError("Enter the 6-digit code from your authenticator app")
    if verify_totp(config, code, now):
        return
    used = match_recovery(config, code)
    if used is None:
        raise FactorError("Wrong authenticator or recovery code")
    left = tuple(item for item in config.recovery if item != used)
    _store_totp(vault, config.model_copy(update={"recovery": left}))


def _store_totp(vault: Vault, config: TotpConfig | None) -> bytes | None:
    blob = seal_totp(vault.data_key, vault.header.vault_id, config) if config else None
    return vault.reprotect(replace(vault.protection(), totp=blob))


def set_passphrase(vault: Vault, passphrase: str) -> bytes | None:
    secret = check_new_passphrase(passphrase)
    fresh = passphrase_protection(secret)
    current = vault.protection()
    return vault.reprotect(replace(current, unlock=fresh.unlock, base=fresh.base), secret)


Custodians = list[tuple[str, str]]


def check_custodians(custodians: Custodians, threshold: int) -> dict[str, bytes]:
    count = len(custodians)
    if not MIN_CUSTODIANS <= count <= MAX_CUSTODIANS:
        raise InputError(f"Use {MIN_CUSTODIANS} to {MAX_CUSTODIANS} custodians")
    if not MIN_THRESHOLD <= threshold <= count:
        raise InputError(f"The threshold must be between {MIN_THRESHOLD} and {count}")
    names = [name.strip() for name, _ in custodians]
    if any(not n or len(n) > CUSTODIAN_NAME_MAX for n in names):
        raise InputError(f"Custodian names need 1 to {CUSTODIAN_NAME_MAX} characters")
    if len({n.casefold() for n in names}) != count:
        raise InputError("Custodian names must be different")
    pairs = zip(names, custodians, strict=True)
    return {name: _custodian_secret(name, secret) for name, (_, secret) in pairs}


def _custodian_secret(name: str, passphrase: str) -> bytes:
    try:
        return check_new_passphrase(passphrase)
    except InputError as exc:
        raise InputError(f"{name}: {exc}") from exc


def set_split(vault: Vault, custodians: Custodians, threshold: int) -> bytes | None:
    secrets_by_name = check_custodians(custodians, threshold)
    fresh = split_protection(vault.header.vault_id, secrets_by_name, threshold)
    current = vault.protection()
    return vault.reprotect(replace(current, unlock=fresh.unlock, base=fresh.base))


def add_key_file(vault: Vault, target: Path, workspace: Path) -> bytes | None:
    if vault.header.key_file_id is not None:
        raise PolicyError("This vault already uses a key file; remove it first")
    secret = write_key_file(target, workspace)
    return vault.reprotect(replace(vault.protection(), key_file=secret))


def remove_key_file(vault: Vault) -> bytes | None:
    if vault.header.key_file_id is None:
        raise PolicyError("This vault does not use a key file")
    return vault.reprotect(replace(vault.protection(), key_file=None))


def begin_totp(account: str) -> TotpEnrollment:
    secret = new_totp_secret()
    return TotpEnrollment(secret, provisioning_uri(secret, account))


def enable_totp(vault: Vault, secret: str, code: str, now: float) -> TotpEnabled:
    if vault.header.totp is not None:
        raise PolicyError("The authenticator is already on; turn it off first")
    config = TotpConfig(secret=secret)
    if not verify_totp(config, code, now):
        raise FactorError("That code does not match; check the device clock and try again")
    codes = new_recovery_codes()
    stored = config.model_copy(update={"recovery": tuple(recovery_hash(c) for c in codes)})
    return TotpEnabled(codes, _store_totp(vault, stored))


def disable_totp(vault: Vault, code: str, now: float) -> bytes | None:
    if vault.header.totp is None:
        raise PolicyError("The authenticator is not on")
    check_code(vault, code, now)
    return _store_totp(vault, None)
