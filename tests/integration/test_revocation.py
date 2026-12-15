from __future__ import annotations

import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from oyster_pki.domain.errors import InputError
from oyster_pki.domain.tls_constants import RevocationState
from oyster_pki.features.analyse.fetch import fetch_url
from oyster_pki.features.analyse.revocation import check_crl, check_ocsp, check_revocation

LOOPBACK = "127.0.0.1"
HOUR = timedelta(hours=1)
NOW = datetime.now(timezone.utc)


def _name(text: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


def _cert(
    subject: str,
    key: ec.EllipticCurvePrivateKey,
    issuer: tuple[str, ec.EllipticCurvePrivateKey],
    ca: bool = False,
    eku: list[x509.ObjectIdentifier] | None = None,
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer[0]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - HOUR)
        .not_valid_after(NOW + 24 * HOUR)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    return builder.sign(issuer[1], hashes.SHA256())


@dataclass
class Pki:
    ca_key: ec.EllipticCurvePrivateKey = field(
        default_factory=lambda: ec.generate_private_key(ec.SECP256R1())
    )
    leaf_key: ec.EllipticCurvePrivateKey = field(
        default_factory=lambda: ec.generate_private_key(ec.SECP256R1())
    )
    status: ocsp.OCSPCertStatus = ocsp.OCSPCertStatus.GOOD
    signer: str = "ca"
    revoked_in_crl: bool = False
    crl_next: timedelta = HOUR

    def __post_init__(self) -> None:
        self.ca = _cert("Test CA", self.ca_key, ("Test CA", self.ca_key), ca=True)
        self.leaf = _cert("leaf", self.leaf_key, ("Test CA", self.ca_key))

    def _responder(
        self,
    ) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate, list[x509.Certificate]]:
        if self.signer == "ca":
            return self.ca_key, self.ca, []
        key = ec.generate_private_key(ec.SECP256R1())
        if self.signer == "stranger":
            return key, _cert("stranger", key, ("stranger", key)), []
        eku = [ExtendedKeyUsageOID.OCSP_SIGNING]
        delegate = _cert("responder", key, ("Test CA", self.ca_key), eku=eku)
        return key, delegate, [delegate]

    def ocsp_der(self) -> bytes:
        key, responder, included = self._responder()
        revoked = self.status == ocsp.OCSPCertStatus.REVOKED
        builder = (
            ocsp.OCSPResponseBuilder()
            .add_response(
                cert=self.leaf,
                issuer=self.ca,
                algorithm=hashes.SHA1(),  # noqa: S303
                cert_status=self.status,
                this_update=NOW - HOUR,
                next_update=NOW + HOUR,
                revocation_time=NOW - HOUR if revoked else None,
                revocation_reason=x509.ReasonFlags.key_compromise if revoked else None,
            )
            .responder_id(ocsp.OCSPResponderEncoding.HASH, responder)
        )
        if included:
            builder = builder.certificates(included)
        return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    def crl_der(self) -> bytes:
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(self.ca.subject)
            .last_update(NOW - 2 * HOUR)
            .next_update(NOW + self.crl_next)
        )
        if self.revoked_in_crl:
            entry = x509.RevokedCertificateBuilder().serial_number(self.leaf.serial_number)
            builder = builder.add_revoked_certificate(entry.revocation_date(NOW - HOUR).build())
        return builder.sign(self.ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


@pytest.fixture
def pki() -> Pki:
    return Pki()


@pytest.fixture
def base(pki: Pki) -> Iterator[str]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers["Content-Length"]))
            self._send(b"junk" if self.path == "/garbage" else pki.ocsp_der())

        def do_GET(self) -> None:
            self._send(b"x" * 100_000 if self.path == "/huge" else pki.crl_der())

        def _send(self, body: bytes) -> None:
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            return

    server = ThreadingHTTPServer((LOOPBACK, 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://{LOOPBACK}:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def test_ocsp_good(pki: Pki, base: str) -> None:
    assert check_ocsp(base, pki.leaf, pki.ca, NOW).state == RevocationState.GOOD


def test_ocsp_revoked(pki: Pki, base: str) -> None:
    pki.status = ocsp.OCSPCertStatus.REVOKED
    result = check_ocsp(base, pki.leaf, pki.ca, NOW)
    assert result.state == RevocationState.REVOKED
    assert "key_compromise" in result.detail


def test_ocsp_delegated_responder_is_accepted(pki: Pki, base: str) -> None:
    pki.signer = "delegate"
    assert check_ocsp(base, pki.leaf, pki.ca, NOW).state == RevocationState.GOOD


def test_ocsp_signed_by_a_stranger_is_unverified(pki: Pki, base: str) -> None:
    pki.signer = "stranger"
    assert check_ocsp(base, pki.leaf, pki.ca, NOW).state == RevocationState.UNVERIFIED


def test_ocsp_stale_answer_is_unverified(pki: Pki, base: str) -> None:
    later = NOW + 3 * HOUR
    assert check_ocsp(base, pki.leaf, pki.ca, later).state == RevocationState.UNVERIFIED


def test_crl_good_revoked_and_stale(pki: Pki, base: str) -> None:
    assert check_crl(f"{base}/crl", pki.leaf, pki.ca, NOW).state == RevocationState.GOOD
    pki.revoked_in_crl = True
    assert check_crl(f"{base}/crl", pki.leaf, pki.ca, NOW).state == RevocationState.REVOKED
    pki.crl_next = -HOUR
    assert check_crl(f"{base}/crl", pki.leaf, pki.ca, NOW).state == RevocationState.UNVERIFIED


def test_unverified_ocsp_falls_back_to_the_crl(pki: Pki, base: str) -> None:
    pki.signer = "stranger"
    result = check_revocation(pki.leaf, pki.ca, ((base,), (f"{base}/crl",)), NOW)
    assert (result.state, result.method) == (RevocationState.GOOD, "CRL")


def test_no_urls_is_unchecked(pki: Pki) -> None:
    assert check_revocation(pki.leaf, pki.ca, ((), ()), NOW).state == RevocationState.UNCHECKED


def test_unreachable_responder_fails(pki: Pki) -> None:
    result = check_revocation(pki.leaf, pki.ca, ((f"http://{LOOPBACK}:1",), ()), NOW)
    assert result.state == RevocationState.FAILED


def test_only_unverified_answers_keep_their_state(pki: Pki, base: str) -> None:
    pki.signer = "stranger"
    result = check_revocation(pki.leaf, pki.ca, ((base,), ()), NOW)
    assert result.state == RevocationState.UNVERIFIED


def test_fetch_limits_size(base: str) -> None:
    with pytest.raises(InputError, match="more than"):
        fetch_url(f"{base}/huge", 1000, 5)


def test_non_ocsp_answer_is_an_error(pki: Pki, base: str) -> None:
    with pytest.raises(InputError, match="OCSP"):
        check_ocsp(f"{base}/garbage", pki.leaf, pki.ca, NOW)
