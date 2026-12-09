from __future__ import annotations

import shutil
import socket
import ssl
import subprocess
import threading
from pathlib import Path

import pytest

from oyster_pki.domain.constants import CertRole, P12Mode, RevocationReason
from oyster_pki.features.export.bundles import client_bundle, server_bundle
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.leaf.service import LeafRequest, execute_leaf, plan_leaf
from oyster_pki.features.lifecycle.revoke import revoke
from tests.conftest import StaticProvider

OPENSSL = shutil.which("openssl")
P12_PASSWORD = "interop-pass-123"
needs_openssl = pytest.mark.skipif(OPENSSL is None, reason="openssl CLI not installed")


def _openssl(*args: str) -> subprocess.CompletedProcess[str]:
    assert OPENSSL is not None
    return subprocess.run([OPENSSL, *args], capture_output=True, text=True, check=False, timeout=30)


def _openssl_supports_mldsa() -> bool:
    if OPENSSL is None:
        return False
    return "ML-DSA" in _openssl("list", "-signature-algorithms").stdout


def _openssl_has_legacy() -> bool:
    # Some OpenSSL builds (e.g. the Windows runner's) ship without the legacy provider module.
    if OPENSSL is None:
        return False
    return _openssl("list", "-providers", "-provider", "legacy").returncode == 0


def _issue(ws: Workspace, provider: StaticProvider, kind: CertRole, name: str, **flags: str) -> str:
    plan = plan_leaf(ws, LeafRequest(kind, [name], dict(flags)))
    return execute_leaf(ws, plan, provider).record.slug


@needs_openssl
def test_openssl_verifies_chain(ws: Workspace, provider: StaticProvider) -> None:
    server = server_bundle(ws, _issue(ws, provider, CertRole.SERVER, "api.acme.lan"), provider)
    folder = server.folder

    verified = _openssl(
        "verify",
        "-CAfile",
        str(folder / "root-ca.pem"),
        "-untrusted",
        str(folder / "chain.pem"),
        "-purpose",
        "sslserver",
        str(folder / "cert.pem"),
    )
    assert verified.returncode == 0, verified.stderr


@pytest.mark.skipif(not _openssl_has_legacy(), reason="openssl without the legacy provider")
def test_openssl_reads_legacy_p12(ws: Workspace, provider: StaticProvider) -> None:
    client = client_bundle(
        ws,
        _issue(ws, provider, CertRole.CLIENT, "a@acme.lan"),
        provider,
        P12Mode.LEGACY,
        P12_PASSWORD,
    )

    p12 = next(p for p in client.files if p.suffix == ".p12")
    info = _openssl(
        "pkcs12", "-in", str(p12), "-passin", f"pass:{P12_PASSWORD}", "-legacy", "-info", "-noout"
    )
    assert "3-KeyTripleDES" in info.stderr + info.stdout


@pytest.mark.skipif(not _openssl_supports_mldsa(), reason="openssl < 3.5 has no ML-DSA")
def test_openssl_verifies_pq_chain(ws_both: Workspace, provider: StaticProvider) -> None:
    slug = _issue(ws_both, provider, CertRole.SERVER, "pq.acme.lan", key="ml-dsa-65")
    folder = server_bundle(ws_both, slug, provider).folder

    verified = _openssl(
        "verify",
        "-CAfile",
        str(folder / "root-ca.pem"),
        "-untrusted",
        str(folder / "chain.pem"),
        str(folder / "cert.pem"),
    )
    assert verified.returncode == 0, verified.stderr


def _client_files(
    ws: Workspace, provider: StaticProvider, name: str, tmp: Path
) -> tuple[Path, Path]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.serialization import pkcs12

    slug = _issue(ws, provider, CertRole.CLIENT, name)
    bundle = client_bundle(ws, slug, provider, P12Mode.MODERN, P12_PASSWORD)
    loaded = pkcs12.load_pkcs12((bundle.folder / f"{slug}.p12").read_bytes(), P12_PASSWORD.encode())
    assert loaded.key is not None and loaded.cert is not None
    cert, key = tmp / f"{slug}.crt", tmp / f"{slug}.key"
    cert.write_bytes(loaded.cert.certificate.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(
        loaded.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert, key


def _serve_once(context: ssl.SSLContext, sock: socket.socket, result: dict[str, object]) -> None:
    conn, _ = sock.accept()
    try:
        with context.wrap_socket(conn, server_side=True) as tls:
            result["peer"] = tls.getpeercert()
            tls.sendall(b"ok")
    except (ssl.SSLError, OSError) as exc:
        result["error"] = exc


def _handshake(server_dir: Path, client: tuple[Path, Path], crl: Path | None) -> dict[str, object]:
    server_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server_ctx.load_cert_chain(server_dir / "fullchain.pem", server_dir / "key.pem")
    server_ctx.load_verify_locations(server_dir / "client-ca-bundle.pem")
    server_ctx.verify_mode = ssl.CERT_REQUIRED
    if crl is not None:
        server_ctx.load_verify_locations(crl)
        server_ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    result: dict[str, object] = {}
    with socket.create_server(("127.0.0.1", 0)) as sock:
        thread = threading.Thread(target=_serve_once, args=(server_ctx, sock, result))
        thread.start()
        client_ctx = ssl.create_default_context(cafile=str(server_dir / "root-ca.pem"))
        client_ctx.load_cert_chain(*client)
        try:
            with (
                socket.create_connection(sock.getsockname()) as raw,
                client_ctx.wrap_socket(raw, server_hostname="api.acme.lan") as tls,
            ):
                result["reply"] = tls.recv(2)
        except (ssl.SSLError, OSError) as exc:
            result["client_error"] = exc
        thread.join(timeout=10)
    return result


def test_real_mtls_handshake_and_revocation(
    ws: Workspace, provider: StaticProvider, tmp_path: Path
) -> None:
    server_dir = server_bundle(
        ws, _issue(ws, provider, CertRole.SERVER, "api.acme.lan"), provider
    ).folder
    good = _client_files(ws, provider, "good@acme.lan", tmp_path)
    bad = _client_files(ws, provider, "bad@acme.lan", tmp_path)
    _, crl = revoke(ws, "bad-acme-lan", RevocationReason.KEY_COMPROMISE, provider)

    accepted = _handshake(server_dir, good, crl)
    rejected = _handshake(server_dir, bad, crl)

    assert accepted.get("reply") == b"ok", accepted
    assert "error" in rejected, rejected
