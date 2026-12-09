from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

from oyster_pki.domain.builder import Issuer, build_certificate, new_serial, validity_window
from oyster_pki.domain.constants import SERIAL_BITS, CertRole, KeyAlgo
from oyster_pki.domain.errors import PolicyError
from oyster_pki.domain.hierarchy import check_parent, constraint_sets
from oyster_pki.domain.keys import generate_key
from oyster_pki.domain.models import CertSpec, SubjectSpec
from oyster_pki.domain.renewal import original_days, renew_certificate
from oyster_pki.domain.sans import classify


def _root(algo: KeyAlgo = KeyAlgo.EC_P256, days: int = 3650, path_len: int = 2) -> Issuer:
    key = generate_key(algo)
    spec = CertSpec(
        role=CertRole.ROOT,
        subject=SubjectSpec(common_name="Root"),
        key_algo=algo,
        days=days,
        path_len=path_len,
        permitted_domains=("acme.lan",),
    )
    return Issuer(build_certificate(spec, key.public_key(), Issuer(None, key)).certificate, key)


def _ext(cert: x509.Certificate, cls: type[x509.ExtensionType]) -> x509.ExtensionType:
    return cert.extensions.get_extension_for_class(cls).value  # type: ignore[type-var]


def test_root_is_self_signed_ca() -> None:
    root = _root()
    assert root.certificate is not None

    root.certificate.verify_directly_issued_by(root.certificate)
    bc = _ext(root.certificate, x509.BasicConstraints)
    assert isinstance(bc, x509.BasicConstraints) and bc.ca and bc.path_length == 2
    ku = _ext(root.certificate, x509.KeyUsage)
    assert isinstance(ku, x509.KeyUsage) and ku.key_cert_sign and ku.crl_sign
    assert isinstance(_ext(root.certificate, x509.NameConstraints), x509.NameConstraints)


@pytest.mark.parametrize("algo", [KeyAlgo.RSA_2048, KeyAlgo.ML_DSA_44, KeyAlgo.ED448])
def test_server_leaf_extensions(algo: KeyAlgo) -> None:
    root = _root()
    key = generate_key(algo)
    spec = CertSpec(
        role=CertRole.SERVER,
        subject=SubjectSpec(common_name="a.acme.lan"),
        sans=classify(["a.acme.lan", "10.0.0.1"]),
        key_algo=algo,
        days=30,
        crl_url="http://crl.acme.lan/x.crl",
    )

    cert = build_certificate(spec, key.public_key(), root).certificate

    assert root.certificate is not None
    cert.verify_directly_issued_by(root.certificate)
    eku = _ext(cert, x509.ExtendedKeyUsage)
    assert isinstance(eku, x509.ExtendedKeyUsage) and ExtendedKeyUsageOID.SERVER_AUTH in eku
    ku = _ext(cert, x509.KeyUsage)
    assert isinstance(ku, x509.KeyUsage)
    assert ku.key_encipherment == (algo == KeyAlgo.RSA_2048)
    assert isinstance(_ext(cert, x509.CRLDistributionPoints), x509.CRLDistributionPoints)


def test_validity_capped_to_issuer() -> None:
    root = _root(days=10)
    key = generate_key(KeyAlgo.EC_P256)
    spec = CertSpec(
        role=CertRole.CLIENT,
        subject=SubjectSpec(common_name="bob"),
        key_algo=KeyAlgo.EC_P256,
        days=365,
    )

    result = build_certificate(spec, key.public_key(), root)

    assert root.certificate is not None
    assert result.certificate.not_valid_after_utc == root.certificate.not_valid_after_utc
    assert any("capped" in w for w in result.warnings)


def test_validity_window_without_issuer() -> None:
    now = datetime(2030, 1, 1, tzinfo=timezone.utc)

    start, end, warning = validity_window(10, None, now)

    assert start < now and end - start >= timedelta(days=10)
    assert warning is None


def test_serials_are_positive_and_fixed_length() -> None:
    serials = {new_serial() for _ in range(50)}

    assert len(serials) == 50
    assert all(s.bit_length() == SERIAL_BITS for s in serials)


def test_check_parent_rules() -> None:
    root = _root(path_len=0)
    assert root.certificate is not None

    with pytest.raises(PolicyError):
        check_parent(CertRole.SERVER, root.certificate, CertRole.CLIENT, None)
    with pytest.raises(PolicyError, match="cannot issue client"):
        check_parent(CertRole.ISSUING_SERVER, root.certificate, CertRole.CLIENT, None)
    with pytest.raises(PolicyError, match="path length 0"):
        check_parent(CertRole.ROOT, root.certificate, CertRole.INTERMEDIATE, 0)
    check_parent(CertRole.ROOT, root.certificate, CertRole.SERVER, None)


def test_child_path_len_must_shrink() -> None:
    root = _root(path_len=1)
    assert root.certificate is not None

    with pytest.raises(PolicyError, match="below"):
        check_parent(CertRole.ROOT, root.certificate, CertRole.INTERMEDIATE, 1)
    check_parent(CertRole.ROOT, root.certificate, CertRole.INTERMEDIATE, 0)


def test_constraint_sets() -> None:
    root = _root()
    assert root.certificate is not None

    assert constraint_sets([root.certificate]) == [("acme.lan",)]


def test_renewal_keeps_extensions_and_changes_serial() -> None:
    root = _root()
    assert root.certificate is not None
    key = generate_key(KeyAlgo.EC_P256)
    spec = CertSpec(
        role=CertRole.SERVER,
        subject=SubjectSpec(common_name="a.lan"),
        sans=classify(["a.lan"]),
        key_algo=KeyAlgo.EC_P256,
        days=90,
    )
    old = build_certificate(spec, key.public_key(), root).certificate

    new, cap = renew_certificate(old, key.public_key(), root, None)

    assert new.serial_number != old.serial_number
    assert new.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ) == old.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    assert original_days(new) == original_days(old)
    assert cap is None
    new.verify_directly_issued_by(root.certificate)
