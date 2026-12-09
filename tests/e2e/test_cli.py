from __future__ import annotations

import csv
import io
from pathlib import Path

import pytest

from oyster_pki.cli.app import run
from oyster_pki.domain.constants import (
    ENV_ISSUER_PASSPHRASE,
    ENV_P12_PASSWORD,
    ENV_PASSPHRASE,
    ENV_STORE,
    ENV_VAULT_PASSPHRASE,
    EXIT_ERROR,
    EXIT_EXPIRING,
)
from tests.conftest import PASSPHRASE, VAULT_PASSPHRASE, assert_mode


@pytest.fixture
def store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "store"
    monkeypatch.setenv(ENV_STORE, str(root))
    monkeypatch.setenv(ENV_PASSPHRASE, PASSPHRASE)
    monkeypatch.setenv(ENV_ISSUER_PASSPHRASE, PASSPHRASE)
    monkeypatch.setenv(ENV_VAULT_PASSPHRASE, VAULT_PASSPHRASE)
    monkeypatch.setenv("COLUMNS", "200")
    assert (
        run(
            [
                "-y",
                "init",
                "--org",
                "Acme",
                "--country",
                "DE",
                "--profile",
                "both",
                "--permit-dns",
                "acme.lan",
            ]
        )
        == 0
    )
    return root


def test_happy_path(store: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["-y", "server", "api.acme.lan", "10.0.0.5", "--pq-kex"]) == 0
    assert run(["-y", "client", "alice@acme.lan"]) == 0
    out = capsys.readouterr().out

    assert "workspace default" in out and "inherited from issuer" in out
    assert "Shown once" in out
    assert (store / "exports" / "api-acme-lan" / "fullchain.pem").is_file()
    assert (store / "exports" / "alice-acme-lan" / "alice-acme-lan.p12").is_file()


def test_quantum_safe_choices(store: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["-y", "client", "bob@acme.lan", "--pq"]) == 0
    assert run(["-y", "server", "q.acme.lan", "--key", "ml-dsa-87"]) == 0
    out = capsys.readouterr().out

    assert "acme-pq-client-ca" in out and "ml-dsa-65 PQ" in out
    assert "built into the algorithm" in out
    assert (store / "exports" / "bob-acme-lan" / "bob-acme-lan.key.pem").is_file()


def test_dry_run_writes_nothing(store: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["-y", "server", "--dry-run", "dry.acme.lan"]) == 0

    assert "dry run" in capsys.readouterr().out
    assert not (store / "leaves" / "server" / "dry-acme-lan").exists()


def test_lifecycle_commands(store: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["-y", "client", "carol@acme.lan", "--days", "5"]) == 0
    assert run(["expiry", "--days", "10"]) == EXIT_EXPIRING
    assert run(["-y", "renew", "--expiring", "10d"]) == 0
    assert run(["renew", "carol-acme-lan", "--rekey"]) == 0
    assert run(["verify", "carol-acme-lan"]) == 0
    assert run(["-y", "revoke", "carol-acme-lan", "--reason", "superseded"]) == 0
    assert run(["verify", "carol-acme-lan"]) == EXIT_ERROR
    assert run(["crl", "generate", "acme-client-ca"]) == 0
    assert run(["doctor"]) == 0
    assert run(["list", "--tree"]) == 0
    assert run(["show", "acme-intermediate-ca"]) == 0
    assert run(["audit", "--limit", "3"]) == 0
    out = capsys.readouterr().out
    assert "nameConstraints" in out and "PQ" in out and "revoke" in out


def test_presets_and_defaults(store: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        run(["preset", "save", "laptop", "--key", "ec-p384", "--days", "365", "--p12", "legacy"])
        == 0
    )
    assert run(["defaults", "set", "client_days", "100"]) == 0
    assert run(["-y", "client", "dave@acme.lan", "--preset", "laptop", "--dry-run"]) == 0
    assert run(["defaults", "show"]) == 0
    assert run(["preset", "list"]) == 0
    assert run(["preset", "delete", "laptop"]) == 0
    assert run(["defaults", "unset", "client_days"]) == 0
    out = capsys.readouterr().out
    assert "(preset)" in out and "legacy" in out and "client_days     100" in out


def test_batch_csv(store: Path, tmp_path: Path) -> None:
    sheet = tmp_path / "users.csv"
    sheet.write_text("identity,names,days\nu1@acme.lan,,30\nu2@acme.lan,URI:urn:acme:u2,\n")

    assert run(["-y", "client", "--from", str(sheet)]) == 0

    batch = next((store / "exports").glob("batch-*"))
    rows = list(csv.DictReader((batch / "passwords.csv").open()))
    assert [r["slug"] for r in rows] == ["u1-acme-lan", "u2-acme-lan"]
    assert all(len(r["password"]) == 24 for r in rows)
    assert_mode(batch / "passwords.csv", 0o600)


def test_exports_and_advanced(store: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ENV_P12_PASSWORD, "chosen-password")
    usb = tmp_path / "usb"
    usb.mkdir()
    assert run(["-y", "client", "erin@acme.lan"]) == 0
    assert run(["export", "p12", "erin-acme-lan", "--p12", "legacy"]) == 0
    assert run(["-y", "leaf", "issue-server", "adv.acme.lan"]) == 0
    assert run(["export", "server", "adv-acme-lan"]) == 0
    assert run(["export", "pem", "adv-acme-lan", "--fullchain"]) == 0
    assert run(["export", "der", "adv-acme-lan"]) == 0
    assert run(["export", "ca-bundle", "acme-client-ca"]) == 0
    assert run(["use", "acme-pq-server-ca"]) == 0
    assert (
        run(
            [
                "-y",
                "ca",
                "create-issuing",
                "--name",
                "Lab CA",
                "--issuer",
                "acme-intermediate-ca",
                "--kind",
                "client",
            ]
        )
        == 0
    )
    assert run(["-y", "ca", "offline-export", "acme-root-ca", "--to", str(usb)]) == 0
    assert run(["ca", "offline-import", "acme-root-ca", str(usb / "acme-root-ca.key.pem")]) == 0


def test_errors_are_one_line(store: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["-y", "server", "evil.com"]) == EXIT_ERROR
    assert run(["-y", "server"]) == EXIT_ERROR
    assert run(["show", "nope"]) == EXIT_ERROR
    assert run(["-y", "client", "x@acme.lan", "--days", "0"]) != 0
    assert run(["defaults", "set", "country", "germany"]) == EXIT_ERROR
    err = capsys.readouterr().err
    assert "outside the CA name constraints" in err
    assert "Missing value: pass <names>" in err
    assert "Traceback" not in err


def test_uninitialised_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(ENV_STORE, str(tmp_path / "none"))

    assert run(["list"]) == EXIT_ERROR
    assert "oyster init" in capsys.readouterr().err


def test_wrong_passphrase_noninteractive(
    store: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(ENV_ISSUER_PASSPHRASE, "definitely wrong")

    assert run(["-y", "server", "w.acme.lan"]) == EXIT_ERROR
    assert "Passphrase needed" in capsys.readouterr().err


def test_unlock_and_lock(store: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from oyster_pki.features.session.keyring import KernelKeyring

    if not KernelKeyring(store).available:
        pytest.skip("kernel keyring unavailable")
    assert run(["unlock", "--ttl", "1m"]) == 0
    assert run(["lock"]) == 0
    assert "acme-root-ca" in capsys.readouterr().out


def test_shell_completion_helpers(store: Path) -> None:
    from oyster_pki.cli.complete import complete_ca, complete_leaf, complete_preset, complete_slug

    assert run(["-y", "client", "comp@acme.lan"]) == 0
    assert run(["preset", "save", "phone", "--days", "90"]) == 0

    assert "acme-root-ca" in complete_slug("acme-r")
    assert complete_ca("comp") == []
    assert complete_leaf("comp") == ["comp-acme-lan"]
    assert complete_preset("ph") == ["phone"]


def test_completion_without_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from oyster_pki.cli.complete import complete_preset, complete_slug

    monkeypatch.setenv(ENV_STORE, str(tmp_path / "none"))

    assert complete_slug("") == [] and complete_preset("") == []


def test_algorithms_table(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("COLUMNS", "200")

    assert run(["algorithms"]) == 0

    out = capsys.readouterr().out
    assert "ml-dsa-87" in out and "●●●●●" in out and "legacy" in out


def test_add_hierarchy_keeps_workspace_defaults(store: Path) -> None:
    assert run(["-y", "ca", "add-hierarchy", "Lab", "--permit-dns", "lab.lan"]) == 0
    assert run(["-y", "server", "api.lab.lan", "--issuer", "lab-server-ca"]) == 0
    assert run(["-y", "server", "www.acme.lan"]) == 0

    from oyster_pki.features.inventory.workspace import Workspace

    ws = Workspace.open(store)
    try:
        assert ws.record("api-lab-lan").parent_slug == "lab-server-ca"
        assert ws.record("www-acme-lan").parent_slug == "acme-server-ca"
        assert ws.config.get("organization") == "Acme"
    finally:
        ws.close()


def test_init_seals_root_in_vault(store: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["vault", "status"]) == 0
    out = capsys.readouterr().out

    assert "acme-root-ca" in out and "AES-256-GCM" in out
    assert not (store / "root" / "acme-root-ca" / "key.pem").exists()


def test_vault_file_and_secret_commands(
    store: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    sheet = tmp_path / "passwords.csv"
    sheet.write_text("alice,pw\n")
    monkeypatch.setattr("sys.stdin", io.StringIO("api-token-123\n"))
    assert run(["vault", "put", str(sheet), "--name", "sheets/batch1.csv", "--shred"]) == 0
    assert run(["vault", "put-secret", "api/token"]) == 0
    assert run(["vault", "list"]) == 0
    assert run(["vault", "get", "api/token", "--stdout"]) == 0
    out = capsys.readouterr().out

    assert not sheet.exists() and "sheets/batch1.csv" in out and "api-token-123" in out
    assert run(["vault", "get", "sheets/batch1.csv", "--to", str(tmp_path)]) == 0
    assert (tmp_path / "batch1.csv").read_text() == "alice,pw\n"
    assert run(["vault", "get", "api/token"]) == EXIT_ERROR
    assert run(["-y", "vault", "rm", "api/token"]) == 0
    assert run(["vault", "check"]) == 0


def test_vault_seal_unseal_passwd(store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root_key = store / "root" / "acme-root-ca" / "key.pem"
    assert run(["vault", "unseal", "acme-root-ca"]) == 0
    assert root_key.is_file()
    assert run(["vault", "seal", "--roots"]) == 0
    assert not root_key.exists()
    assert run(["vault", "seal"]) == EXIT_ERROR

    monkeypatch.setattr("oyster_pki.cli.vault_cmds.new_vault_passphrase", lambda _f: b"x" * 16)
    assert run(["vault", "passwd"]) == 0
    assert run(["-y", "server", "after.acme.lan"]) == 0
    assert run(["vault", "list"]) == EXIT_ERROR
    monkeypatch.setenv(ENV_VAULT_PASSPHRASE, "x" * 16)
    assert run(["vault", "list"]) == 0


def test_init_without_vault(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "plain"
    monkeypatch.setenv(ENV_STORE, str(root))
    monkeypatch.setenv(ENV_PASSPHRASE, PASSPHRASE)
    assert run(["-y", "init", "--org", "Plain", "--profile", "classical", "--no-vault"]) == 0
    assert (root / "root" / "plain-root-ca" / "key.pem").is_file()
    assert run(["vault", "status"]) == EXIT_ERROR

    monkeypatch.setenv(ENV_VAULT_PASSPHRASE, "vault passphrase long")
    assert run(["vault", "init", "--no-seal-roots"]) == 0
    assert (root / "root" / "plain-root-ca" / "key.pem").is_file()
    assert run(["vault", "init"]) == EXIT_ERROR


def test_vault_unlock_caches_in_keyring(store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from oyster_pki.features.session.keyring import KernelKeyring

    if not KernelKeyring(store).available:
        pytest.skip("kernel keyring unavailable")
    assert run(["vault", "unlock", "--ttl", "1m"]) == 0
    monkeypatch.delenv(ENV_VAULT_PASSPHRASE)
    assert run(["vault", "list"]) == 0
    assert run(["lock"]) == 0
    assert run(["vault", "list"]) == EXIT_ERROR


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    from oyster_pki import __version__

    assert run(["--version"]) == 0
    assert capsys.readouterr().out.strip() == f"oyster {__version__}"


def test_gui_without_pyside_explains_extra(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import sys

    monkeypatch.setitem(sys.modules, "oyster_pki.gui.app", None)

    assert run(["--store", str(tmp_path), "gui"]) == EXIT_ERROR
    assert "oyster-pki[gui]" in capsys.readouterr().err


def test_default_store_follows_platform(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from oyster_pki.features.inventory import workspace

    monkeypatch.setattr(workspace.sys, "platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    windows = workspace.default_store_path()
    monkeypatch.setattr(workspace.sys, "platform", "linux")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))

    assert windows == tmp_path / "local" / "oyster" / "default"
    assert workspace.default_store_path() == tmp_path / "xdg" / "oyster" / "default"
