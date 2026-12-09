from __future__ import annotations

import pytest
from pydantic import ValidationError

from oyster_pki.domain.constants import SCRYPT_MIN_N, VaultEntryKind
from oyster_pki.domain.errors import InputError, VaultIntegrityError
from oyster_pki.domain.vault import (
    KdfParams,
    VaultHeader,
    VaultIndex,
    check_entry_name,
    decrypt_index,
    encrypt_index,
    object_aad,
    open_sealed,
    seal,
)
from oyster_pki.domain.vault_protect import (
    assemble,
    new_vault_id,
    passphrase_protection,
    unwrap_key,
)

PASS = b"correct horse battery"
KEY = bytes(32)


def new_header(passphrase: bytes, created_at: str) -> tuple[VaultHeader, bytes]:
    return assemble(new_vault_id(), created_at, KEY, passphrase_protection(passphrase)), KEY


def test_header_unwraps_with_right_passphrase_only() -> None:
    header, data_key = new_header(PASS, "2026-01-01T00:00:00+00:00")

    assert unwrap_key(header, PASS) == data_key
    assert unwrap_key(header, b"wrong passphrase!!") is None


def test_header_params_are_authenticated() -> None:
    header, _ = new_header(PASS, "t")
    weakened = header.model_copy(
        update={"kdf": header.kdf.model_copy(update={"n": SCRYPT_MIN_N * 2})}
    )

    assert unwrap_key(weakened, PASS) is None


def test_plain_header_stays_version_one() -> None:
    header, _ = new_header(PASS, "t")

    assert header.version == 1 and not header.has_factors
    assert set(header.model_dump(exclude_none=True)) == {
        "format",
        "version",
        "vault_id",
        "created_at",
        "kdf",
        "wrapped_key",
    }


def test_rewrap_keeps_data_key_and_changes_salt() -> None:
    header, data_key = new_header(PASS, "t")
    fresh = passphrase_protection(b"another long passphrase")
    changed = assemble(header.vault_id, header.created_at, data_key, fresh)

    assert unwrap_key(changed, b"another long passphrase") == data_key
    assert unwrap_key(changed, PASS) is None
    assert changed.kdf.salt != header.kdf.salt and changed.vault_id == header.vault_id


def test_seal_roundtrip_and_aad_binding() -> None:
    blob = seal(KEY, b"secret", object_aad("a" * 32, "b" * 32))

    assert open_sealed(KEY, blob, object_aad("a" * 32, "b" * 32), "x") == b"secret"
    with pytest.raises(VaultIntegrityError, match="authentication"):
        open_sealed(KEY, blob, object_aad("a" * 32, "c" * 32), "x")


def test_truncated_blob_rejected() -> None:
    with pytest.raises(VaultIntegrityError, match="truncated"):
        open_sealed(KEY, b"short", b"", "x")


def test_index_roundtrip_and_tamper_detection() -> None:
    index = VaultIndex()
    blob = encrypt_index(KEY, "a" * 32, index)

    assert decrypt_index(KEY, "a" * 32, blob) == index
    with pytest.raises(VaultIntegrityError):
        decrypt_index(KEY, "b" * 32, blob)


@pytest.mark.parametrize("name", ["notes.txt", "bundles/alice.p12", "a@b+c-d_e.f"])
def test_valid_entry_names(name: str) -> None:
    assert check_entry_name(name, VaultEntryKind.FILE) == name


@pytest.mark.parametrize("name", ["", "../x", "/abs", "a//b", "a\nb", ".hidden", "x" * 129])
def test_invalid_entry_names(name: str) -> None:
    with pytest.raises(InputError):
        check_entry_name(name, VaultEntryKind.FILE)


def test_ca_key_prefix_is_reserved() -> None:
    with pytest.raises(InputError, match="reserved"):
        check_entry_name("ca-key/root", VaultEntryKind.FILE)
    with pytest.raises(InputError, match="reserved"):
        check_entry_name("root", VaultEntryKind.CA_KEY)
    assert check_entry_name("ca-key/root", VaultEntryKind.CA_KEY) == "ca-key/root"


@pytest.mark.parametrize(
    "changes", [{"n": 3 * 2**14}, {"n": 2**10}, {"r": 0}, {"name": "pbkdf2"}, {"salt": "zz"}]
)
def test_kdf_params_validated(changes: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        KdfParams.model_validate({"salt": "00" * 16, **changes})
