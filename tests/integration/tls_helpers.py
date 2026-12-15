from __future__ import annotations

import socket
import ssl
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

LOOPBACK = "127.0.0.1"
RSA_BITS = 2048
ONE_YEAR = timedelta(days=365)
JOIN_SECONDS = 5
Handler = Callable[[ssl.SSLSocket], None]


def wait_for_close(tls: ssl.SSLSocket) -> None:
    tls.recv(1)


def rsa_self_signed(folder: Path, name: str = "localhost") -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + ONE_YEAR)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = folder / "rsa.pem", folder / "rsa.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def server_context(cert: Path, key: Path, ciphers: str = "", top: str = "") -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    if ciphers:
        context.set_ciphers(ciphers)
    if top:
        context.maximum_version = getattr(ssl.TLSVersion, top)
    return context


def _serve(sock: socket.socket, context: ssl.SSLContext, handler: Handler) -> None:
    while True:
        try:
            conn, _ = sock.accept()
        except OSError:
            return
        try:
            conn.settimeout(JOIN_SECONDS)
            with context.wrap_socket(conn, server_side=True) as tls:
                handler(tls)
        except (ssl.SSLError, OSError):
            conn.close()


@contextmanager
def serve_tls(context: ssl.SSLContext, handler: Handler = wait_for_close) -> Iterator[int]:
    """Accepts any number of connections until the block ends (probes connect many times)."""
    with socket.create_server((LOOPBACK, 0)) as sock:
        thread = threading.Thread(target=_serve, args=(sock, context, handler), daemon=True)
        thread.start()
        yield sock.getsockname()[1]
    thread.join(timeout=JOIN_SECONDS)


def http_handler(headers: str) -> Handler:
    def answer(tls: ssl.SSLSocket) -> None:
        if tls.recv(4096):
            tls.sendall(f"HTTP/1.1 200 OK\r\n{headers}Content-Length: 0\r\n\r\n".encode())

    return answer
