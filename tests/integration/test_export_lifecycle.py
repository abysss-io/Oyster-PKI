from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12

from oyster_pki.domain.constants import (
    CertRole,
    CertStatus,
    KeyAlgo,
    KeyProtection,
    P12Mode,
    RevocationReason,
)
from oyster_pki.domain.errors import KeyUnavailableError, PolicyError, WrongPassphraseError
from oyster_pki.domain.keys import load_private_key
from oyster_pki.features.ca.service import offline_export
from oyster_pki.features.export.bundles import (
    ca_bundle,
    client_bundle,
    export_der,
    export_pem,
    server_bundle,
)
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.issuance import IssueOutcome
from oyster_pki.features.leaf.service import LeafRequest, execute_leaf, plan_leaf
from oyster_pki.features.lifecycle.doctor import doctor
from oyster_pki.features.lifecycle.renew import expiring, renew, renew_expiring
from oyster_pki.features.lifecycle.revoke import generate_crl, revoke
from oyster_pki.features.lifecycle.verify import verify
from tests.conftest import StaticProvider, assert_mode


def _leaf(
    ws: Workspace, provider: StaticProvider, kind: CertRole, name: str, **flags: str
) -> IssueOutcome:
    return execute_leaf(ws, plan_leaf(ws, LeafRequest(kind, [name], dict(flags))), provider)


@pytest.mark.parametrize("mode", list(P12Mode))
def test_client_p12_loads_with_password(
    ws: Workspace, provider: StaticProvider, mode: P12Mode
) -> None:
    outcome = _leaf(ws, provider, CertRole.CLIENT, f"{mode.value}@acme.lan")

    result = client_bundle(ws, outcome.record.slug, provider, mode, "bundle-pass-123")

    p12 = next(p for p in result.files if p.suffix == ".p12")
    assert_mode(p12, 0o600)
    loaded = pkcs12.load_pkcs12(p12.read_bytes(), b"bundle-pass-123")
    assert loaded.cert is not None and loaded.cert.certificate == outcome.certificate
    assert len(loaded.additional_certs) == 3
    with pytest.raises(ValueError):
        pkcs12.load_pkcs12(p12.read_bytes(), b"wrong")


def test_pq_client_falls_back_to_encrypted_pem(ws: Workspace, provider: StaticProvider) -> None:
    outcome = _leaf(ws, provider, CertRole.CLIENT, "pq@acme.lan", key=KeyAlgo.ML_DSA_44.value)

    result = client_bundle(ws, outcome.record.slug, provider, P12Mode.MODERN, "bundle-pass-123")

    key_file = result.folder / f"{outcome.record.slug}.key.pem"
    assert load_private_key(key_file.read_bytes(), b"bundle-pass-123")
    assert any("PKCS#12" in note for note in result.notes)
    assert "OpenSSL 3.5" in (result.folder / "INSTALL.md").read_text()


def test_server_bundle_contents(ws: Workspace, provider: StaticProvider) -> None:
    outcome = _leaf(ws, provider, CertRole.SERVER, "api.acme.lan")

    result = server_bundle(ws, outcome.record.slug, provider, pq_kex=True)

    names = {p.name for p in result.files}
    assert {
        "fullchain.pem",
        "chain.pem",
        "key.pem",
        "root-ca.pem",
        "client-ca-bundle.pem",
        "INSTALL.md",
    } <= names
    full = x509.load_pem_x509_certificates((result.folder / "fullchain.pem").read_bytes())
    assert [c.subject for c in full] == [c.subject for c in ws.chain(outcome.record.slug)[:-1]]
    guide = (result.folder / "INSTALL.md").read_text()
    assert "X25519MLKEM768" in guide and "ssl_verify_client" in guide
    assert_mode(result.folder / "key.pem", 0o600)


def test_server_bundle_encrypted_key(ws: Workspace, provider: StaticProvider) -> None:
    outcome = _leaf(ws, provider, CertRole.SERVER, "enc.acme.lan")

    result = server_bundle(ws, outcome.record.slug, provider, key_passphrase=b"export-pass")

    with pytest.raises(WrongPassphraseError):
        load_private_key((result.folder / "key.pem").read_bytes(), None)


def test_misc_exports(ws: Workspace, provider: StaticProvider) -> None:
    slug = _leaf(ws, provider, CertRole.SERVER, "x.acme.lan").record.slug

    assert len(x509.load_pem_x509_certificates(export_pem(ws, slug, True).read_bytes())) == 3
    assert x509.load_der_x509_certificate(export_der(ws, slug).read_bytes())
    assert len(x509.load_pem_x509_certificates(ca_bundle(ws, "acme-client-ca").read_bytes())) == 3
    with pytest.raises(PolicyError):
        ca_bundle(ws, slug)
    with pytest.raises(PolicyError):
        client_bundle(ws, slug, provider, P12Mode.MODERN, "x" * 12)


def test_revoke_and_crl(ws: Workspace, provider: StaticProvider) -> None:
    outcome = _leaf(ws, provider, CertRole.CLIENT, "lost@acme.lan")

    record, crl_path = revoke(ws, outcome.record.slug, RevocationReason.KEY_COMPROMISE, provider)

    assert record.status == CertStatus.REVOKED and crl_path is not None
    crl = x509.load_pem_x509_crl(crl_path.read_bytes())
    assert crl.is_signature_valid(ws.cert("acme-client-ca").public_key())  # type: ignore[arg-type]
    entry = crl.get_revoked_certificate_by_serial_number(outcome.certificate.serial_number)
    assert entry is not None
    assert (
        entry.extensions.get_extension_for_class(x509.CRLReason).value.reason
        == x509.ReasonFlags.key_compromise
    )
    assert not verify(ws, record.slug).ok
    with pytest.raises(PolicyError):
        revoke(ws, record.slug, RevocationReason.UNSPECIFIED, provider)
    with pytest.raises(PolicyError):
        revoke(ws, "acme-root-ca", RevocationReason.UNSPECIFIED, provider)


def test_crl_numbers_increase_and_pq_crl(ws_both: Workspace, provider: StaticProvider) -> None:
    first = x509.load_pem_x509_crl(
        generate_crl(ws_both, "acme-pq-client-ca", provider).read_bytes()
    )
    second = x509.load_pem_x509_crl(
        generate_crl(ws_both, "acme-pq-client-ca", provider).read_bytes()
    )

    numbers = [
        c.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
        for c in (first, second)
    ]
    assert numbers == [1, 2]
    assert second.is_signature_valid(ws_both.cert("acme-pq-client-ca").public_key())  # type: ignore[arg-type]


def test_renew_same_key_and_rekey(ws: Workspace, provider: StaticProvider) -> None:
    outcome = _leaf(ws, provider, CertRole.SERVER, "renew.acme.lan")
    slug = outcome.record.slug

    same = renew(ws, slug, provider)
    rekeyed = renew(ws, slug, provider, rekey=True)

    assert same.certificate.public_key() == outcome.certificate.public_key()
    assert rekeyed.certificate.public_key() != outcome.certificate.public_key()
    assert verify(ws, slug).ok
    assert len(list((ws.root / "archive" / slug).iterdir())) == 2


def test_renew_ca_and_root_rekey(ws: Workspace, provider: StaticProvider) -> None:
    child = _leaf(ws, provider, CertRole.SERVER, "child.acme.lan")

    renew(ws, "acme-server-ca", provider)
    assert verify(ws, child.record.slug).ok
    root = renew(ws, "acme-root-ca", provider, rekey=True)

    assert any("rekeyed" in w for w in root.warnings)
    root.certificate.verify_directly_issued_by(root.certificate)
    assert not verify(ws, "acme-intermediate-ca").ok


def test_renew_guards(ws: Workspace, provider: StaticProvider, tmp_path: object) -> None:
    usb = ws.root / "usb"
    usb.mkdir()
    offline_export(ws, "acme-root-ca", usb)

    with pytest.raises(KeyUnavailableError):
        renew(ws, "acme-intermediate-ca", provider)
    with pytest.raises(PolicyError):
        renew(ws, "acme-root-ca", provider, rekey=True)


def test_expiring_and_bulk_renew(ws: Workspace, provider: StaticProvider) -> None:
    _leaf(ws, provider, CertRole.CLIENT, "soon@acme.lan", days="5")

    due = expiring(ws, 10)
    renewed = renew_expiring(ws, 10, provider)

    assert [r.slug for r in due] == ["soon-acme-lan"]
    assert [o.record.slug for o in renewed] == ["soon-acme-lan"]
    assert verify(ws, "soon-acme-lan", datetime.now(timezone.utc) + timedelta(days=2)).ok


def test_verify_detects_expiry(ws: Workspace) -> None:
    report = verify(ws, "acme-server-ca", datetime.now(timezone.utc) + timedelta(days=4000))

    assert not report.ok and any("not valid" in p for p in report.problems)


def test_doctor_detects_and_fixes(ws: Workspace, provider: StaticProvider) -> None:
    outcome = _leaf(ws, provider, CertRole.SERVER, "doc.acme.lan")
    folder = ws.store.cert_dir(CertRole.SERVER, outcome.record.slug)
    assert doctor(ws).ok

    (folder / "key.pem").unlink()
    assert any("key file missing" in p for p in doctor(ws).problems)

    with ws.db.transaction() as conn:
        conn.execute("DELETE FROM certificates WHERE slug = ?", (outcome.record.slug,))
    assert any("not in the index" in p for p in doctor(ws).problems)
    fixed = doctor(ws, fix=True)
    assert fixed.fixed == [f"{outcome.record.slug}: re-indexed from folder"]
    assert ws.record(outcome.record.slug).parent_slug == "acme-server-ca"


def test_audit_log_is_append_only(ws: Workspace) -> None:
    assert ws.db.audit_log(100)
    with pytest.raises(sqlite3.DatabaseError, match="append-only"), ws.db.transaction() as conn:
        conn.execute("DELETE FROM audit")


def test_wrong_issuer_passphrase(ws: Workspace) -> None:
    plan = plan_leaf(ws, LeafRequest(CertRole.SERVER, ["w.acme.lan"]))

    with pytest.raises(WrongPassphraseError):
        execute_leaf(ws, plan, StaticProvider(b"wrong passphrase!!"))
    assert ws.db.find("w-acme-lan") is None


def test_key_protection_issuer_uses_issuer_passphrase(
    ws: Workspace, provider: StaticProvider
) -> None:
    outcome = _leaf(ws, provider, CertRole.CLIENT, "kp@acme.lan")

    assert outcome.record.key_protection == KeyProtection.ISSUER
    provider.calls.clear()
    client_bundle(ws, outcome.record.slug, provider, P12Mode.MODERN, "bundle-pass-123")
    assert provider.calls == ["acme-client-ca"]
