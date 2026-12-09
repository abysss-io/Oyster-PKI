from __future__ import annotations

import os
import stat
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

import oyster_pki.domain.vault as vault_domain
from oyster_pki.domain.constants import (
    ENV_ISSUER_PASSPHRASE,
    ENV_P12_PASSWORD,
    ENV_PASSPHRASE,
    ENV_STORE,
    ENV_VAULT_PASSPHRASE,
    SCRYPT_MIN_N,
    Profile,
)
from oyster_pki.domain.errors import WrongPassphraseError
from oyster_pki.features.ca.bootstrap import InitOptions, bootstrap
from oyster_pki.features.inventory.workspace import Workspace

# Qt must not need a display in tests; set before pytest-qt creates the QApplication.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

WINDOWS = sys.platform == "win32"
posix_only = pytest.mark.skipif(WINDOWS, reason="POSIX permissions, symlinks or shell tools")

PASSPHRASE = "correct horse battery"
PASS_BYTES = PASSPHRASE.encode()
VAULT_PASSPHRASE = "vault staple battery horse"
VAULT_BYTES = VAULT_PASSPHRASE.encode()


class StaticProvider:
    def __init__(self, passphrase: bytes = PASS_BYTES) -> None:
        self.passphrase_value = passphrase
        self.calls: list[str] = []

    def passphrase(self, slug: str, label: str, check: Callable[[bytes], bool]) -> bytes:
        self.calls.append(slug)
        if not check(self.passphrase_value):
            raise WrongPassphraseError(f"wrong for {slug}")
        return self.passphrase_value


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        ENV_STORE,
        ENV_PASSPHRASE,
        ENV_ISSUER_PASSPHRASE,
        ENV_P12_PASSWORD,
        ENV_VAULT_PASSPHRASE,
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _fast_kdf(monkeypatch: pytest.MonkeyPatch) -> None:
    real = vault_domain.new_kdf

    def cheap() -> vault_domain.KdfParams:
        return real().model_copy(update={"n": SCRYPT_MIN_N})

    monkeypatch.setattr(vault_domain, "new_kdf", cheap)


@pytest.fixture
def provider() -> StaticProvider:
    return StaticProvider()


def make_ws(root: Path, profile: Profile = Profile.CLASSICAL, **kwargs: object) -> Workspace:
    ws = Workspace.create(root)
    opts = InitOptions(organization="Acme", country="DE", profile=profile, **kwargs)  # type: ignore[arg-type]
    bootstrap(ws, opts, PASS_BYTES)
    return ws


@pytest.fixture
def ws(tmp_path: Path) -> Iterator[Workspace]:
    workspace = make_ws(tmp_path / "store", permitted_domains=("acme.lan",))
    yield workspace
    workspace.close()


@pytest.fixture
def ws_both(tmp_path: Path) -> Iterator[Workspace]:
    workspace = make_ws(tmp_path / "both", Profile.BOTH)
    yield workspace
    workspace.close()


def assert_mode(path: Path, mode: int) -> None:
    """Windows has no POSIX modes; access there follows the per-user profile ACL."""
    if not WINDOWS:
        assert stat.S_IMODE(path.stat().st_mode) == mode


@pytest.fixture(autouse=True)
def isolated_qt_settings(tmp_path_factory: pytest.TempPathFactory) -> None:
    try:
        from PySide6.QtCore import QSettings
    except ImportError:
        return
    folder = tmp_path_factory.mktemp("qsettings")
    QSettings.setPath(QSettings.Format.IniFormat, QSettings.Scope.UserScope, str(folder))
