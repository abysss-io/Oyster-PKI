from __future__ import annotations

import socket
import struct
from collections.abc import Callable

from oyster_pki.domain.constants import ANALYSE_READ_BYTES, STARTTLS_MAX_LINES, StartTls
from oyster_pki.domain.errors import InputError

# PostgreSQL SSLRequest: length 8, magic code 80877103 (protocol docs, "SSL Session Encryption").
_PG_SSL_REQUEST = struct.pack("!II", 8, 80877103)
_PG_ACCEPT = b"S"
_EHLO_NAME = "oyster.invalid"


def _read_line(sock: socket.socket) -> str:
    data = b""
    while not data.endswith(b"\n"):
        chunk = sock.recv(1)
        if not chunk:
            break
        data += chunk
        if len(data) > ANALYSE_READ_BYTES:
            break
    return data.decode("ascii", "replace").rstrip("\r\n")


def _smtp_reply(sock: socket.socket) -> str:
    line = _read_line(sock)
    for _ in range(STARTTLS_MAX_LINES):
        if not (len(line) > 3 and line[3] == "-"):
            return line
        line = _read_line(sock)
    raise InputError("The server's reply is too long")


def _expect(reply: str, prefixes: tuple[str, ...], what: str) -> None:
    if not reply.startswith(prefixes):
        raise InputError(f"The server refused {what}: {reply[:120] or 'no answer'}")


def _smtp(sock: socket.socket) -> None:
    _expect(_smtp_reply(sock), ("220",), "the SMTP greeting")
    sock.sendall(f"EHLO {_EHLO_NAME}\r\n".encode())
    _expect(_smtp_reply(sock), ("250",), "EHLO")
    sock.sendall(b"STARTTLS\r\n")
    _expect(_smtp_reply(sock), ("220",), "STARTTLS")


def _imap(sock: socket.socket) -> None:
    _expect(_read_line(sock), ("* OK",), "the IMAP greeting")
    sock.sendall(b"a1 STARTTLS\r\n")
    reply = _read_line(sock)
    for _ in range(STARTTLS_MAX_LINES):
        if not reply.startswith("*"):
            break
        reply = _read_line(sock)
    _expect(reply, ("a1 OK",), "STARTTLS")


def _pop3(sock: socket.socket) -> None:
    _expect(_read_line(sock), ("+OK",), "the POP3 greeting")
    sock.sendall(b"STLS\r\n")
    _expect(_read_line(sock), ("+OK",), "STLS")


def _ftp(sock: socket.socket) -> None:
    _expect(_smtp_reply(sock), ("220",), "the FTP greeting")
    sock.sendall(b"AUTH TLS\r\n")
    _expect(_smtp_reply(sock), ("234",), "AUTH TLS")


def _postgres(sock: socket.socket) -> None:
    sock.sendall(_PG_SSL_REQUEST)
    if sock.recv(1) != _PG_ACCEPT:
        raise InputError("The PostgreSQL server does not accept TLS")


_DIALOGS: dict[StartTls, Callable[[socket.socket], None]] = {
    StartTls.SMTP: _smtp,
    StartTls.IMAP: _imap,
    StartTls.POP3: _pop3,
    StartTls.FTP: _ftp,
    StartTls.POSTGRES: _postgres,
}


def negotiate(sock: socket.socket, protocol: StartTls) -> None:
    """Speak the plain-text prelude that switches the connection to TLS."""
    dialog = _DIALOGS.get(protocol)
    if dialog is not None:
        dialog(sock)
