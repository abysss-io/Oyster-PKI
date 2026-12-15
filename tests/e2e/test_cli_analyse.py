from __future__ import annotations

import json
from pathlib import Path

import pytest

from oyster_pki.cli.app import run
from oyster_pki.domain.constants import (
    ENV_ISSUER_PASSPHRASE,
    ENV_PASSPHRASE,
    ENV_STORE,
    ENV_VAULT_PASSPHRASE,
    EXIT_ERROR,
)
from tests.conftest import PASSPHRASE, VAULT_PASSPHRASE
from tests.integration.test_analyse import LOOPBACK, tls_server

HOST = "api.acme.lan"


@pytest.fixture
def bundle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "store"
    monkeypatch.setenv(ENV_STORE, str(root))
    monkeypatch.setenv(ENV_PASSPHRASE, PASSPHRASE)
    monkeypatch.setenv(ENV_ISSUER_PASSPHRASE, PASSPHRASE)
    monkeypatch.setenv(ENV_VAULT_PASSPHRASE, VAULT_PASSPHRASE)
    monkeypatch.setenv("COLUMNS", "200")
    assert run(["-y", "init", "--org", "Acme", "--permit-dns", "acme.lan"]) == 0
    assert run(["-y", "server", HOST]) == 0
    return next(root.rglob("fullchain.pem")).parent


def test_analyse_url_text_and_json(bundle: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with tls_server(bundle / "fullchain.pem", bundle / "key.pem") as port:
        code = run(["analyse", "url", f"{LOOPBACK}:{port}", "--sni", HOST, "--no-system", "-d"])
    out = capsys.readouterr().out
    assert code == 0
    assert "LEAF" in out and "ROOT" in out and "Oyster workspace" in out and "SHA-256" in out

    with tls_server(bundle / "fullchain.pem", bundle / "key.pem") as port:
        code = run(["analyse", "url", LOOPBACK, "-p", str(port), "--sni", "evil.lan", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert code == EXIT_ERROR
    assert data["verdict"] == "error" and data["chain"][0]["role"] == "leaf"
    assert "name-mismatch" in {f["code"] for f in data["findings"]}


def test_analyse_file(bundle: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["analyse", "file", str(bundle / "fullchain.pem"), "--host", HOST]) == 0
    assert "Oyster workspace" in capsys.readouterr().out
    assert run(["analyse", "file", str(bundle / "nope.pem")]) == EXIT_ERROR
    assert run(["analyse", "url", "host:99999"]) == EXIT_ERROR


def test_analyse_url_grade_deep_and_json(bundle: Path, capsys: pytest.CaptureFixture[str]) -> None:
    capsys.readouterr()
    with tls_server(bundle / "fullchain.pem", bundle / "key.pem") as port:
        args = ["analyse", "url", f"{LOOPBACK}:{port}", "--sni", HOST, "--no-system"]
        assert run([*args, "--deep", "--no-http"]) == 0
        text = capsys.readouterr().out
        assert run([*args, "--json", "--revocation"]) == 0
    data = json.loads(capsys.readouterr().out)

    assert "Grade A" in text and "Protocols" in text and "Weak group" in text
    assert "Key exchange" in text and "Encryption" in text
    assert data["grade"]["letter"].startswith("A")
    assert data["protocols"]["TLS 1.3"] == "accepted"
    assert {p["part"] for p in data["cipher"]} >= {"Key exchange", "Encryption"}
    assert data["revocation"]["state"] in {"unchecked", "failed"}


def test_analyse_file_with_revocation(bundle: Path, capsys: pytest.CaptureFixture[str]) -> None:
    capsys.readouterr()
    assert run(["analyse", "file", str(bundle / "fullchain.pem"), "--revocation", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)

    assert "grade" not in data
    assert any(f["code"].startswith("revocation") for f in data["findings"])
