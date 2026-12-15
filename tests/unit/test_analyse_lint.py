from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from oyster_pki.domain.constants import Severity, StartTls
from oyster_pki.domain.errors import InputError
from oyster_pki.domain.inspect import CertInfo, inspect
from oyster_pki.domain.lint import (
    SERVER_AUTH,
    lint_ca,
    lint_crypto,
    lint_leaf,
    lint_tls,
    lint_validity,
    matches_host,
    worst,
)
from oyster_pki.features.analyse.remote import parse_target

NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)


def _cert(days: int = 90, rsa_bits: int = 0, sans: tuple[str, ...] = ("a.example",)) -> CertInfo:
    key = (
        rsa.generate_private_key(65537, rsa_bits)
        if rsa_bits
        else ec.generate_private_key(ec.SECP256R1())
    )
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "a")])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=days))
    )
    if sans:
        names = [x509.DNSName(s) for s in sans]
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return inspect(builder.sign(key, hashes.SHA256()))


def test_inspect_reads_fields() -> None:
    info = _cert()
    assert info.key == "EC secp256r1" and info.self_signed and info.sans == ("a.example",)
    assert info.signature == "ecdsa-with-SHA256" and info.serial == "7"


def test_validity_levels() -> None:
    info = _cert(days=10)
    assert lint_validity(info, NOW)[0].code == "expiring"
    assert lint_validity(info, NOW + timedelta(days=20))[0].code == "expired"
    assert lint_validity(info, NOW - timedelta(days=5))[0].code == "not-yet-valid"
    assert lint_validity(_cert(days=200), NOW) == []


def test_weak_rsa_and_ca_rules() -> None:
    weak = _cert(rsa_bits=1024)
    assert lint_crypto(weak)[0].code == "weak-key"
    assert lint_ca(weak)[0].code == "not-a-ca"
    ca = replace(weak, is_ca=True, key_cert_sign=False)
    assert lint_ca(ca)[0].code == "no-cert-sign"


def test_leaf_rules() -> None:
    codes = {f.code for f in lint_leaf(_cert(days=500, sans=()), "b.example", SERVER_AUTH, True)}
    assert {"no-san", "name-mismatch", "long-lived", "self-signed"} <= codes
    usage = replace(_cert(), eku=("clientAuth",))
    assert "eku" in {f.code for f in lint_leaf(usage, None, SERVER_AUTH, False)}


@pytest.mark.parametrize(
    ("sans", "host", "expected"),
    [
        (("*.example.com",), "www.example.com", True),
        (("*.example.com",), "a.b.example.com", False),
        (("*.com",), "example.com", False),
        (("Example.COM.",), "example.com", True),
        (("10.0.0.1",), "10.0.0.1", True),
        (("10.0.0.1",), "[::1]", False),
        (("user@example.com",), "example.com", False),
    ],
)
def test_matches_host(sans: tuple[str, ...], host: str, expected: bool) -> None:
    assert matches_host(sans, host) is expected


def test_tls_and_worst() -> None:
    assert lint_tls("TLSv1", "x")[0].severity == Severity.ERROR
    assert worst(lint_tls("TLSv1.3", "TLS_AES_128_GCM_SHA256")) == Severity.OK


@pytest.mark.parametrize(
    ("text", "starttls", "host", "port"),
    [
        ("example.com", StartTls.NONE, "example.com", 443),
        ("https://user@example.com:8443/path", StartTls.NONE, "example.com", 8443),
        ("[2001:db8::1]:993", StartTls.NONE, "2001:db8::1", 993),
        ("2001:db8::1", StartTls.NONE, "2001:db8::1", 443),
        ("mail.example.com", StartTls.SMTP, "mail.example.com", 587),
    ],
)
def test_parse_target(text: str, starttls: StartTls, host: str, port: int) -> None:
    target = parse_target(text, None, starttls)
    assert (target.host, target.port) == (host, port)


@pytest.mark.parametrize("text", ["", "host:99999", "host:abc"])
def test_parse_target_rejects(text: str) -> None:
    with pytest.raises(InputError):
        parse_target(text, None, StartTls.NONE)
