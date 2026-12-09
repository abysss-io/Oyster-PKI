from __future__ import annotations

import os
import uuid
from pathlib import Path

import pytest

from oyster_pki.domain.constants import ENV_ISSUER_PASSPHRASE
from oyster_pki.domain.errors import InputError, NotFoundError, WrongPassphraseError
from oyster_pki.features.config.config import Presets, WorkspaceConfig, dumps, validate_value
from oyster_pki.features.inventory.store import write_secret
from oyster_pki.features.session.keyring import KernelKeyring
from oyster_pki.features.session.provider import PassphraseNeeded, SessionPassphrases
from tests.conftest import assert_mode


def test_workspace_config_validates_and_persists(tmp_path: Path) -> None:
    config = WorkspaceConfig(tmp_path / "c.toml")

    config.set("country", "de")
    config.set("client_days", "365")
    config.set("organization", 'Acme "Labs" \\ Inc')

    assert WorkspaceConfig(tmp_path / "c.toml").values() == {
        "country": "DE",
        "client_days": 365,
        "organization": 'Acme "Labs" \\ Inc',
    }
    config.unset("country")
    assert config.get("country") is None


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("nope", "x"),
        ("server_key", "rsa-1024"),
        ("client_days", "0"),
        ("client_days", "x"),
        ("crl_url", "file:///x"),
        ("country", "DEU"),
        ("server_issuer", "../x"),
    ],
)
def test_workspace_config_rejects(tmp_path: Path, key: str, value: str) -> None:
    with pytest.raises(InputError):
        WorkspaceConfig(tmp_path / "c.toml").set(key, value)


def test_corrupt_toml(tmp_path: Path) -> None:
    (tmp_path / "c.toml").write_text("= = =")

    with pytest.raises(InputError):
        WorkspaceConfig(tmp_path / "c.toml").values()


def test_presets_crud(tmp_path: Path) -> None:
    presets = Presets(tmp_path / "p.toml")

    presets.save("laptop", {"key": "ec-p384", "days": 365, "p12": "legacy"})
    presets.save("server", {"days": 90})

    assert presets.get("laptop") == {"key": "ec-p384", "days": 365, "p12": "legacy"}
    presets.delete("server")
    assert list(presets.all()) == ["laptop"]
    with pytest.raises(NotFoundError):
        presets.get("server")
    with pytest.raises(NotFoundError):
        presets.delete("server")


def test_presets_reject_bad_input(tmp_path: Path) -> None:
    presets = Presets(tmp_path / "p.toml")

    with pytest.raises(InputError):
        presets.save("x", {"bogus": "1"})
    with pytest.raises(InputError):
        presets.save("x", {})
    with pytest.raises(InputError):
        presets.save("Bad Name", {"days": 1})


def test_dumps_and_validate() -> None:
    assert dumps({"a": 1, "t": {"k": "v"}}) == 'a = 1\n\n[t]\nk = "v"\n'
    assert validate_value("hash", "sha512") == "sha512"


def test_write_secret_mode(tmp_path: Path) -> None:
    path = write_secret(tmp_path / "d" / "s.pem", b"x")

    assert_mode(path, 0o600)
    assert_mode(path.parent, 0o700)


def _check(expected: bytes):  # type: ignore[no-untyped-def]
    return lambda candidate: candidate == expected


def test_provider_order_env_then_prompt(monkeypatch: pytest.MonkeyPatch) -> None:
    prompts: list[str] = []
    provider = SessionPassphrases(None, lambda label: prompts.append(label) or "typed")
    monkeypatch.setenv(ENV_ISSUER_PASSPHRASE, "from-env")

    assert provider.passphrase("ca", "pass", _check(b"from-env")) == b"from-env"
    assert provider.passphrase("other", "pass", _check(b"typed")) == b"typed"
    assert provider.passphrase("other", "pass", _check(b"typed")) == b"typed"
    assert len(prompts) == 1


def test_provider_retries_then_fails() -> None:
    wrong: list[int] = []
    provider = SessionPassphrases(None, lambda _: "nope", lambda: wrong.append(1))

    with pytest.raises(WrongPassphraseError):
        provider.passphrase("ca", "pass", _check(b"right"))
    assert len(wrong) == 3


def test_provider_without_prompt_raises_needed() -> None:
    provider = SessionPassphrases(None, None)

    with pytest.raises(PassphraseNeeded) as info:
        provider.passphrase("ca", "label", _check(b"x"))
    assert info.value.slug == "ca"
    provider.remember("ca", b"x")
    assert provider.passphrase("ca", "label", _check(b"x")) == b"x"


@pytest.mark.skipif(not KernelKeyring(Path("/")).available, reason="kernel keyring unavailable")
def test_kernel_keyring_roundtrip(tmp_path: Path) -> None:
    ring = KernelKeyring(tmp_path / str(uuid.uuid4()))
    slug = f"t-{os.getpid()}"

    assert ring.store(slug, b"s3cret", 30)
    assert ring.load(slug) == b"s3cret"
    assert ring.remove(slug)
    assert ring.load(slug) is None
    assert not ring.remove(slug)
