from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from oyster_pki.domain.constants import (
    ENV_VAULT_KEY_FILE,
    ENV_VAULT_PASSPHRASE,
    VAULT_HEADER_FILE,
    VaultEntryKind,
)
from oyster_pki.domain.errors import FactorError, InputError, PolicyError, VaultIntegrityError
from oyster_pki.domain.factors import Credentials, UnlockPolicy, totp_code
from oyster_pki.features.session.provider import SessionPassphrases, VaultFactorsNeeded
from oyster_pki.features.vault import protection
from oyster_pki.features.vault.container import Vault
from tests.conftest import VAULT_BYTES, VAULT_PASSPHRASE, StaticProvider

TEAM = [
    ("alice", "alice long passphrase"),
    ("bob", "bob long passphrase!"),
    ("carol", "carol passphrase 33"),
]
SECRETS = {name: secret.encode() for name, secret in TEAM}


@pytest.fixture
def vault(tmp_path: Path) -> Vault:
    created = Vault.create(tmp_path / "ws" / "vault", VAULT_BYTES)
    created.put("note", b"hello", VaultEntryKind.SECRET)
    return created


def _header(vault: Vault) -> dict[str, object]:
    loaded: dict[str, object] = json.loads((vault.path / VAULT_HEADER_FILE).read_text())
    return loaded


def _open_with(vault: Vault, credentials: Credentials) -> Vault:
    provider = SessionPassphrases(None, None)
    provider.offer(credentials)
    return Vault.open(vault.path, provider)


def test_split_needs_threshold_custodians(vault: Vault) -> None:
    protection.set_split(vault, TEAM, 2)

    pair = {"alice": SECRETS["alice"], "carol": SECRETS["carol"]}
    assert _open_with(vault, Credentials(custodians=pair)).get("note") == b"hello"
    with pytest.raises(VaultFactorsNeeded, match="2 of 3 custodians"):
        _open_with(vault, Credentials(custodians={"bob": SECRETS["bob"]}))
    with pytest.raises(VaultFactorsNeeded, match="custodian bob"):
        _open_with(vault, Credentials(custodians={**pair, "bob": b"wrong passphrase!!"}))


def test_split_vault_refuses_plain_passphrase_providers(vault: Vault) -> None:
    protection.set_split(vault, TEAM, 2)

    with pytest.raises(VaultFactorsNeeded) as caught:
        Vault.open(vault.path, StaticProvider(VAULT_BYTES))
    assert caught.value.policy == UnlockPolicy(("alice", "bob", "carol"), 2, None, False)


def test_back_to_single_passphrase_restores_version_one(vault: Vault) -> None:
    protection.set_split(vault, TEAM, 3)
    assert _header(vault)["version"] == 2

    protection.set_passphrase(vault, VAULT_PASSPHRASE)

    assert _header(vault)["version"] == 1
    assert Vault.unlock(vault.path, VAULT_BYTES).get("note") == b"hello"


def test_key_file_is_required_and_bound(vault: Vault, tmp_path: Path) -> None:
    key_path = tmp_path / "usb" / "vault.oysterkey"
    key_path.parent.mkdir()
    protection.add_key_file(vault, key_path, vault.path.parent)
    secret = protection.read_key_file(key_path)

    opened = _open_with(vault, Credentials(passphrase=VAULT_BYTES, key_file=secret))
    assert opened.get("note") == b"hello"
    with pytest.raises(VaultFactorsNeeded, match="needs its key file"):
        _open_with(vault, Credentials(passphrase=VAULT_BYTES))
    other = Vault.create(tmp_path / "other", VAULT_BYTES)
    with pytest.raises(VaultFactorsNeeded, match="another vault"):
        _open_with(vault, Credentials(passphrase=VAULT_BYTES, key_file=bytes(32)))
    assert other.entries() == {}


def test_key_file_must_live_outside_the_workspace(vault: Vault) -> None:
    with pytest.raises(PolicyError, match="away from the workspace"):
        protection.add_key_file(vault, vault.path.parent / "k.oysterkey", vault.path.parent)


def test_key_file_never_overwrites(vault: Vault, tmp_path: Path) -> None:
    target = tmp_path / "taken.oysterkey"
    target.write_text("keep me")

    with pytest.raises(Exception, match="already exists"):
        protection.add_key_file(vault, target, vault.path.parent)
    assert target.read_text() == "keep me"


def test_env_passphrase_and_key_file_unlock(
    vault: Vault, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_path = tmp_path / "vault.oysterkey"
    protection.add_key_file(vault, key_path, vault.path.parent)
    monkeypatch.setenv(ENV_VAULT_PASSPHRASE, VAULT_PASSPHRASE)
    monkeypatch.setenv(ENV_VAULT_KEY_FILE, str(key_path))

    assert Vault.open(vault.path, SessionPassphrases(None, None)).get("note") == b"hello"


def _enable_totp(vault: Vault) -> tuple[str, list[str]]:
    enrollment = protection.begin_totp("lab")
    now = time.time()
    enabled = protection.enable_totp(
        vault, enrollment.secret, totp_code(enrollment.secret, now), now
    )
    return enrollment.secret, enabled.recovery_codes


def test_totp_code_and_single_use_recovery(vault: Vault) -> None:
    secret, codes = _enable_totp(vault)

    code = totp_code(secret, time.time())
    assert _open_with(vault, Credentials(passphrase=VAULT_BYTES, code=code)).get("note") == b"hello"
    with pytest.raises(VaultFactorsNeeded, match="Enter the 6-digit code"):
        _open_with(vault, Credentials(passphrase=VAULT_BYTES))
    assert _open_with(vault, Credentials(passphrase=VAULT_BYTES, code=codes[0])).entries()
    with pytest.raises(VaultFactorsNeeded, match="Wrong authenticator"):
        _open_with(vault, Credentials(passphrase=VAULT_BYTES, code=codes[0]))


def test_enable_totp_rejects_a_wrong_first_code(vault: Vault) -> None:
    enrollment = protection.begin_totp("lab")

    with pytest.raises(FactorError, match="does not match"):
        protection.enable_totp(vault, enrollment.secret, "000000", time.time())
    assert _header(vault)["version"] == 1


def _strip_totp(vault: Vault) -> None:
    header = _header(vault)
    header.pop("totp")
    (vault.path / VAULT_HEADER_FILE).write_text(json.dumps(header))


def test_removing_the_totp_marker_breaks_unlock(vault: Vault) -> None:
    protection.set_split(vault, TEAM, 2)
    _enable_totp(vault)
    _strip_totp(vault)

    pair = {"alice": SECRETS["alice"], "bob": SECRETS["bob"]}
    with pytest.raises(VaultFactorsNeeded, match="did not unlock"):
        _open_with(vault, Credentials(custodians=pair))


def test_totp_only_header_without_marker_is_corrupt(vault: Vault) -> None:
    _enable_totp(vault)
    _strip_totp(vault)

    with pytest.raises(VaultIntegrityError, match="corrupt"):
        _open_with(vault, Credentials(passphrase=VAULT_BYTES))


def test_disable_totp_needs_a_code(vault: Vault) -> None:
    secret, _ = _enable_totp(vault)

    with pytest.raises(FactorError):
        protection.disable_totp(vault, "123456", time.time())
    protection.disable_totp(vault, totp_code(secret, time.time()), time.time())
    assert _header(vault)["version"] == 1


def test_session_token_skips_factors_until_forgotten(vault: Vault) -> None:
    _, codes = _enable_totp(vault)
    provider = SessionPassphrases(None, None)
    provider.offer(Credentials(passphrase=VAULT_BYTES, code=codes[1]))

    Vault.open(vault.path, provider)
    assert Vault.open(vault.path, provider).get("note") == b"hello"
    provider.forget_all()
    with pytest.raises(VaultFactorsNeeded):
        Vault.open(vault.path, provider)


def test_interactive_prompt_retries_then_fails(vault: Vault) -> None:
    protection.set_split(vault, TEAM, 2)
    problems: list[str] = []

    def ask(policy: UnlockPolicy, problem: str) -> Credentials:
        problems.append(problem)
        return Credentials(custodians={"alice": b"not the right one", "bob": SECRETS["bob"]})

    with pytest.raises(FactorError, match="custodian alice"):
        Vault.open(vault.path, SessionPassphrases(None, None, factors=ask))
    assert problems == [
        "",
        "Wrong passphrase for custodian alice",
        "Wrong passphrase for custodian alice",
    ]


@pytest.mark.parametrize(
    ("team", "threshold", "message"),
    [
        (TEAM[:1], 1, "2 to 16 custodians"),
        (TEAM, 4, "between 2 and 3"),
        ([("a", "long passphrase 1"), ("A", "long passphrase 2")], 2, "different"),
        ([("a", "short"), ("b", "long passphrase 2")], 2, "a: Passphrase"),
    ],
)
def test_custodian_validation(team: list[tuple[str, str]], threshold: int, message: str) -> None:
    with pytest.raises(InputError, match=message):
        protection.check_custodians(team, threshold)
