from __future__ import annotations

import re

from oyster_pki.domain.constants import (
    DEFAULT_VAULT,
    VAULT_LABEL,
    VAULT_NAME_MAX,
    VAULT_SLOT,
    VAULT_SLOT_SEPARATOR,
)
from oyster_pki.domain.errors import InputError

VAULT_NAME_RE = re.compile(rf"^[a-z0-9](?:[a-z0-9-]{{0,{VAULT_NAME_MAX - 2}}}[a-z0-9])?$")


def check_vault_name(name: str) -> str:
    if not VAULT_NAME_RE.match(name):
        raise InputError(
            f"Invalid vault name {name!r}: use a-z, 0-9 and '-' (max {VAULT_NAME_MAX})"
        )
    return name


def vault_slot(name: str) -> str:
    if name == DEFAULT_VAULT:
        return VAULT_SLOT
    return f"{VAULT_SLOT}{VAULT_SLOT_SEPARATOR}{check_vault_name(name)}"


def is_vault_slot(slot: str) -> bool:
    return slot == VAULT_SLOT or slot.startswith(VAULT_SLOT + VAULT_SLOT_SEPARATOR)


def vault_label(name: str) -> str:
    return VAULT_LABEL if name == DEFAULT_VAULT else f"passphrase of vault {name!r}"


def vault_of_slot(slot: str) -> str:
    prefix = VAULT_SLOT + VAULT_SLOT_SEPARATOR
    return slot[len(prefix) :] if slot.startswith(prefix) else DEFAULT_VAULT
