from __future__ import annotations

from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from pydantic import ValidationError

from oyster_pki.domain.constants import (
    INTRINSIC_HASH_TEXT,
    CertRole,
    KeyAlgo,
    KeyProtection,
    Profile,
    Source,
)
from oyster_pki.domain.errors import (
    AlreadyExistsError,
    InputError,
    NotInitializedError,
    PolicyError,
)
from oyster_pki.features.ca.service import (
    CAOptions,
    create_ca,
    offline_export,
    offline_import,
    use_issuer,
)
from oyster_pki.features.inventory.store import write_secret
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.leaf.service import LeafRequest, csr_request, execute_leaf, plan_leaf
from tests.conftest import PASS_BYTES, StaticProvider, assert_mode, make_ws, posix_only


def test_bootstrap_classical_layout(ws: Workspace) -> None:
    roles = [(r.slug, r.role) for r in ws.db.all()]

    assert roles == [
        ("acme-root-ca", CertRole.ROOT),
        ("acme-intermediate-ca", CertRole.INTERMEDIATE),
        ("acme-server-ca", CertRole.ISSUING_SERVER),
        ("acme-client-ca", CertRole.ISSUING_CLIENT),
    ]
    assert ws.config.get("server_issuer") == "acme-server-ca"
    key_file = ws.store.key_path(CertRole.ROOT, "acme-root-ca")
    assert_mode(key_file, 0o600)
    assert b"ENCRYPTED" in key_file.read_bytes()


def test_bootstrap_both_profiles(ws_both: Workspace) -> None:
    algos = {r.slug: r.key_algo for r in ws_both.db.all()}

    assert algos["acme-pq-root-ca"] == KeyAlgo.ML_DSA_87.value
    assert algos["acme-pq-server-ca"] == KeyAlgo.ML_DSA_65.value
    assert algos["acme-root-ca"] == KeyAlgo.EC_P384.value


def test_bootstrap_pq_sets_leaf_defaults(tmp_path: Path) -> None:
    ws = make_ws(tmp_path / "pq", Profile.PQ)
    plan = plan_leaf(ws, LeafRequest(CertRole.CLIENT, ["bob@acme.lan"]))

    assert plan.spec.key_algo == KeyAlgo.ML_DSA_65
    assert plan.settings["hash"].text() == INTRINSIC_HASH_TEXT
    ws.close()


def test_bootstrap_without_intermediate_constrains_issuers(tmp_path: Path) -> None:
    ws = make_ws(tmp_path / "flat", intermediate=False, permitted_domains=("acme.lan",))
    server_ca = ws.cert("acme-server-ca")

    assert server_ca.extensions.get_extension_for_class(x509.NameConstraints)
    assert [r.parent_slug for r in ws.db.all()][1:] == ["acme-root-ca", "acme-root-ca"]
    ws.close()


def test_workspace_guards(tmp_path: Path, ws: Workspace) -> None:
    with pytest.raises(NotInitializedError):
        Workspace.open(tmp_path / "missing")
    with pytest.raises(AlreadyExistsError):
        Workspace.create(ws.root)


def test_plan_sources_and_inheritance(ws: Workspace) -> None:
    ws.presets.save("short", {"days": 30})

    plan = plan_leaf(
        ws,
        LeafRequest(
            CertRole.SERVER, ["api.acme.lan", "10.0.0.5"], {"key": "ec-p384"}, preset="short"
        ),
    )

    assert plan.settings["key"].source == Source.FLAG
    assert plan.settings["days"].source == Source.PRESET
    assert plan.settings["hash"].source == Source.ROLE
    assert plan.settings["organization"].source == Source.INHERITED
    assert plan.settings["issuer"].source == Source.WORKSPACE
    assert plan.slug == "api-acme-lan"
    assert plan.spec.subject.organization == "Acme"


def test_issue_server_and_client(ws: Workspace, provider: StaticProvider) -> None:
    server = execute_leaf(
        ws, plan_leaf(ws, LeafRequest(CertRole.SERVER, ["api.acme.lan"])), provider
    )
    client = execute_leaf(
        ws, plan_leaf(ws, LeafRequest(CertRole.CLIENT, ["alice@acme.lan"])), provider
    )

    assert server.record.key_protection == KeyProtection.ISSUER
    assert client.record.parent_slug == "acme-client-ca"
    san = client.certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    assert san.value.get_values_for_type(x509.RFC822Name) == ["alice@acme.lan"]
    with pytest.raises(AlreadyExistsError):
        execute_leaf(ws, plan_leaf(ws, LeafRequest(CertRole.SERVER, ["api.acme.lan"])), provider)


def test_unencrypted_leaf_key(ws: Workspace, provider: StaticProvider) -> None:
    plan = plan_leaf(ws, LeafRequest(CertRole.SERVER, ["raw.acme.lan"], encrypt_key=False))

    outcome = execute_leaf(ws, plan, provider)

    assert outcome.record.key_protection == KeyProtection.NONE
    assert b"ENCRYPTED" not in ws.store.key_path(CertRole.SERVER, plan.slug).read_bytes()


def test_name_constraints_enforced(ws: Workspace) -> None:
    with pytest.raises(PolicyError, match=r"evil\.com"):
        plan_leaf(ws, LeafRequest(CertRole.SERVER, ["evil.com"]))


def test_issuer_selection(ws_both: Workspace) -> None:
    pq = plan_leaf(ws_both, LeafRequest(CertRole.SERVER, ["a.lan"], {"key": "ml-dsa-65"}))
    classic = plan_leaf(ws_both, LeafRequest(CertRole.SERVER, ["a.lan"]))

    assert pq.issuer == "acme-pq-server-ca" and pq.settings["issuer"].source == Source.AUTO
    assert classic.issuer == "acme-server-ca"
    ws_both.config.unset("server_issuer")
    with pytest.raises(InputError, match="Several"):
        plan_leaf(ws_both, LeafRequest(CertRole.SERVER, ["a.lan"]))
    use_issuer(ws_both, "acme-pq-server-ca")
    assert plan_leaf(ws_both, LeafRequest(CertRole.SERVER, ["a.lan"])).issuer == "acme-pq-server-ca"


def test_plan_input_errors(ws: Workspace) -> None:
    with pytest.raises(InputError):
        plan_leaf(ws, LeafRequest(CertRole.SERVER, []))
    with pytest.raises(InputError):
        plan_leaf(ws, LeafRequest(CertRole.ROOT, ["x"]))
    with pytest.raises(PolicyError):
        use_issuer(ws, "acme-root-ca")


def _csr(names: list[str]) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    san = x509.SubjectAlternativeName([x509.DNSName(n) for n in names])
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
        .add_extension(san, critical=False)
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM)


def test_sign_csr(ws: Workspace, provider: StaticProvider) -> None:
    request = csr_request(_csr(["ext.acme.lan", "alt.acme.lan"]), CertRole.SERVER, {}, None, None)

    outcome = execute_leaf(ws, plan_leaf(ws, request), provider)

    assert outcome.record.key_protection == KeyProtection.EXTERNAL
    assert not ws.store.key_path(CertRole.SERVER, "ext-acme-lan").exists()
    with pytest.raises(InputError):
        csr_request(b"garbage", CertRole.SERVER, {}, None, None)


def test_create_ca_manual(ws: Workspace, provider: StaticProvider) -> None:
    opts = CAOptions(
        name="Lab Server CA",
        role=CertRole.ISSUING_SERVER,
        parent="acme-intermediate-ca",
        key=KeyAlgo.ML_DSA_65,
    )

    outcome = create_ca(ws, opts, PASS_BYTES, provider)

    assert outcome.record.parent_slug == "acme-intermediate-ca"
    with pytest.raises(InputError):
        create_ca(
            ws, CAOptions(name="x", role=CertRole.ROOT, parent="acme-root-ca"), PASS_BYTES, provider
        )
    with pytest.raises(InputError):
        create_ca(ws, CAOptions(name="x", role=CertRole.INTERMEDIATE), PASS_BYTES, provider)
    with pytest.raises(PolicyError, match="path length 0"):
        create_ca(
            ws,
            CAOptions(name="y", role=CertRole.ISSUING_CLIENT, parent="acme-server-ca"),
            PASS_BYTES,
            provider,
        )


def test_offline_root_roundtrip(ws: Workspace, provider: StaticProvider, tmp_path: Path) -> None:
    usb = tmp_path / "usb"
    usb.mkdir()

    exported = offline_export(ws, "acme-root-ca", usb)

    assert ws.record("acme-root-ca").key_protection == KeyProtection.OFFLINE
    assert not ws.store.key_path(CertRole.ROOT, "acme-root-ca").exists()
    with pytest.raises(PolicyError):
        offline_import(ws, "acme-intermediate-ca", exported, PASS_BYTES)
    offline_import(ws, "acme-root-ca", exported, PASS_BYTES)
    assert ws.record("acme-root-ca").key_protection == KeyProtection.OWN


def test_security_guards(ws: Workspace, provider: StaticProvider, tmp_path: Path) -> None:
    from datetime import datetime, timedelta, timezone

    from oyster_pki.domain.errors import OysterError

    with pytest.raises(InputError):
        ws.config.set("organization", 'x"\nserver_issuer = "evil')
    ws.config.set("organization", 'Acme "Q" \\ Ltd')
    assert ws.config.get("organization") == 'Acme "Q" \\ Ltd'
    with pytest.raises(ValidationError, match="control characters"):
        plan_leaf(ws, LeafRequest(CertRole.CLIENT, ["bob\x00"]))
    past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds")
    with ws.db.transaction() as conn:
        conn.execute("UPDATE certificates SET not_after = ? WHERE slug = 'acme-client-ca'", (past,))
    with pytest.raises(PolicyError, match="expired"):
        execute_leaf(ws, plan_leaf(ws, LeafRequest(CertRole.CLIENT, ["late@acme.lan"])), provider)
    with ws.db.transaction() as conn:
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute(
            "UPDATE certificates SET parent_slug = 'acme-server-ca' WHERE slug = 'acme-root-ca'"
        )
    with pytest.raises(OysterError, match="loop"):
        ws.chain("acme-server-ca")


@posix_only
def test_key_writes_refuse_symlinks(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.write_text("keep")
    (tmp_path / "link").symlink_to(target)

    with pytest.raises(OSError):
        write_secret(tmp_path / "link", b"secret")
    assert target.read_text() == "keep"
