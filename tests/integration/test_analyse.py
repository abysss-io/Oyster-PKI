from __future__ import annotations

import socket
import ssl
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12

from oyster_pki.domain.constants import CertRole, P12Mode, Severity, StartTls
from oyster_pki.domain.errors import InputError
from oyster_pki.features.analyse.remote import Target
from oyster_pki.features.analyse.report import WORKSPACE_SOURCE
from oyster_pki.features.analyse.service import analyse_bytes, analyse_file, analyse_remote
from oyster_pki.features.export.bundles import client_bundle, server_bundle
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.leaf.service import LeafRequest, execute_leaf, plan_leaf
from tests.conftest import StaticProvider

HOST = "api.acme.lan"
LOOPBACK = "127.0.0.1"
WEAK_RSA_BITS = 1024


def _issue(ws: Workspace, provider: StaticProvider) -> Path:
    plan = plan_leaf(ws, LeafRequest(CertRole.SERVER, [HOST], {}))
    slug = execute_leaf(ws, plan, provider).record.slug
    return server_bundle(ws, slug, provider).folder


def _serve(
    sock: socket.socket, context: ssl.SSLContext, prelude: Callable[[socket.socket], None]
) -> None:
    while True:
        try:
            conn, _ = sock.accept()
        except OSError:
            return
        try:
            prelude(conn)
            with context.wrap_socket(conn, server_side=True) as tls:
                tls.recv(1)
        except (ssl.SSLError, OSError):
            conn.close()


@contextmanager
def tls_server(
    cert: Path,
    key: Path,
    prelude: Callable[[socket.socket], None] = lambda s: None,
    context: ssl.SSLContext | None = None,
) -> Iterator[int]:
    if context is None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
    with socket.create_server((LOOPBACK, 0)) as sock:
        thread = threading.Thread(target=_serve, args=(sock, context, prelude), daemon=True)
        thread.start()
        yield sock.getsockname()[1]
    thread.join(timeout=5)


def _smtp(conn: socket.socket) -> None:
    reader = conn.makefile("rb")
    conn.sendall(b"220 mail ready\r\n")
    reader.readline()
    conn.sendall(b"250-mail\r\n250 STARTTLS\r\n")
    reader.readline()
    conn.sendall(b"220 go ahead\r\n")


def test_remote_chain_trusted_by_workspace(ws: Workspace, provider: StaticProvider) -> None:
    folder = _issue(ws, provider)
    with tls_server(folder / "fullchain.pem", folder / "key.pem") as port:
        report = analyse_remote(Target(LOOPBACK, port, sni=HOST), ws, use_system=False)

    roles = [n.role for n in report.nodes]
    assert roles[0] == "leaf" and roles[-1] == "root"
    assert report.anchor == WORKSPACE_SOURCE
    assert report.nodes[-1].origin.startswith("from")
    assert report.handshake is not None and report.handshake.full_chain
    assert report.handshake.os_verified
    assert report.verdict != Severity.ERROR
    assert {f.code for f in report.findings} >= {"trusted", "tls", "os-trust"}


def test_remote_name_mismatch_and_untrusted(ws: Workspace, provider: StaticProvider) -> None:
    folder = _issue(ws, provider)
    with tls_server(folder / "cert.pem", folder / "key.pem") as port:
        report = analyse_remote(Target(LOOPBACK, port, sni="other.example"), None, use_system=False)

    codes = {f.code for f in report.findings}
    assert {"name-mismatch", "untrusted", "os-trust"} <= codes
    assert report.verdict == Severity.ERROR
    assert not report.trusted


def test_remote_starttls_smtp(ws: Workspace, provider: StaticProvider) -> None:
    folder = _issue(ws, provider)
    with tls_server(folder / "fullchain.pem", folder / "key.pem", _smtp) as port:
        target = Target(LOOPBACK, port, sni=HOST, starttls=StartTls.SMTP)
        report = analyse_remote(target, ws, use_system=False)
    assert report.trusted and len(report.nodes) >= 2


def test_remote_connection_refused() -> None:
    with socket.create_server((LOOPBACK, 0)) as sock:
        port = sock.getsockname()[1]
    with pytest.raises(InputError, match="Cannot connect"):
        analyse_remote(Target(LOOPBACK, port, timeout=2), None, use_system=False)


def test_file_chain_key_match_and_mismatch(ws: Workspace, provider: StaticProvider) -> None:
    folder = _issue(ws, provider)
    combined = (folder / "fullchain.pem").read_bytes() + (folder / "key.pem").read_bytes()
    report, csr = analyse_bytes(combined, "bundle.pem", ws, HOST)
    assert csr is None and report.trusted
    assert "key-match" in {f.code for f in report.findings}

    other = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    report, _ = analyse_bytes((folder / "cert.pem").read_bytes() + other, "x.pem", ws)
    assert "key-mismatch" in {f.code for f in report.findings}


def test_file_p12_der_and_csr(ws: Workspace, provider: StaticProvider, tmp_path: Path) -> None:
    folder = _issue(ws, provider)
    certs = x509.load_pem_x509_certificates((folder / "fullchain.pem").read_bytes())
    key = serialization.load_pem_private_key((folder / "key.pem").read_bytes(), None)
    blob = pkcs12.serialize_key_and_certificates(
        b"p12", key, certs[0], certs[1:], serialization.BestAvailableEncryption(b"pw-123")  # type: ignore[arg-type]
    )
    with pytest.raises(InputError):
        analyse_bytes(blob, "a.p12", ws, password="wrong")
    report, _ = analyse_bytes(blob, "a.p12", ws, password="pw-123")
    assert report.notes == ["PKCS#12 bundle"] and report.trusted

    der = tmp_path / "leaf.der"
    der.write_bytes(certs[0].public_bytes(serialization.Encoding.DER))
    report, _ = analyse_file(der, ws)
    assert report.nodes[0].role == "leaf"

    request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, HOST)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
        .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
    )
    report, info = analyse_bytes(request.public_bytes(serialization.Encoding.PEM), "r.csr", None)
    assert info is not None and info.signature_ok and info.sans == (HOST,)
    assert report.nodes == []


def test_file_rejects_garbage(tmp_path: Path) -> None:
    with pytest.raises(InputError):
        analyse_bytes(b"not a certificate", "junk", None)
    with pytest.raises(InputError, match="Cannot read"):
        analyse_file(tmp_path / "missing.pem", None)


def _weak_server_files(tmp_path: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(65537, WEAK_RSA_BITS)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "weak.lan")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(5)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("weak.lan")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "weak.pem", tmp_path / "weak.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


@pytest.mark.filterwarnings("ignore:ssl.TLSVersion.TLSv1 is deprecated:DeprecationWarning")
def test_remote_reports_weak_key_and_old_tls(tmp_path: Path) -> None:
    cert, key = _weak_server_files(tmp_path)
    try:
        legacy = _legacy_context(cert, key)
    except ssl.SSLError:
        pytest.skip("this OpenSSL cannot serve TLS 1.0")
    with tls_server(cert, key, context=legacy) as port:
        try:
            report = analyse_remote(Target(LOOPBACK, port, sni="weak.lan"), None, use_system=False)
        except InputError:
            pytest.skip("this OpenSSL refuses TLS 1.0 even for inspection")
    codes = {f.code for f in report.findings}
    assert {"weak-key", "old-tls", "untrusted", "self-signed"} <= codes


def _legacy_context(cert: Path, key: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.set_ciphers("ALL:@SECLEVEL=0")
    context.minimum_version = ssl.TLSVersion.TLSv1
    context.maximum_version = ssl.TLSVersion.TLSv1
    context.load_cert_chain(cert, key)
    return context


def test_file_bundles_in_any_order(ws: Workspace, provider: StaticProvider) -> None:
    folder = _issue(ws, provider)
    certs = x509.load_pem_x509_certificates((folder / "fullchain.pem").read_bytes())
    root = x509.load_pem_x509_certificate((folder / "root-ca.pem").read_bytes())
    reversed_p7b = pkcs7.serialize_certificates(
        [root, *reversed(certs)], serialization.Encoding.DER
    )
    report, _ = analyse_bytes(reversed_p7b, "chain.p7b", ws, HOST)
    assert report.nodes[0].role == "leaf" and report.nodes[0].info.common_name == HOST
    assert report.verdict != Severity.ERROR
    assert not {"order", "root-sent"} & {f.code for f in report.findings}

    report, _ = analyse_bytes((folder / "root-ca.pem").read_bytes(), "root.pem", ws)
    assert report.verdict == Severity.OK and [n.role for n in report.nodes] == ["root"]


def test_file_client_p12_uses_client_rules(ws: Workspace, provider: StaticProvider) -> None:
    plan = plan_leaf(ws, LeafRequest(CertRole.CLIENT, ["alice@acme.lan"], {}))
    slug = execute_leaf(ws, plan, provider).record.slug
    bundle = client_bundle(ws, slug, provider, P12Mode.MODERN, "p12-pass-123")
    p12 = next(f for f in bundle.files if f.suffix == ".p12")
    report, _ = analyse_bytes(p12.read_bytes(), p12.name, ws, password="p12-pass-123")
    codes = {f.code for f in report.findings}
    assert "key-match" in codes and not {"eku", "no-san", "root-sent"} & codes
    assert report.verdict != Severity.ERROR


def test_malformed_certificate_is_an_input_error() -> None:
    with pytest.raises(InputError):
        analyse_bytes(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "x", None)
