from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12

from oyster_pki.domain.constants import (
    LEAF_ROLES,
    PQ_ALGOS,
    CertRole,
    KeyAlgo,
    KeyProtection,
    P12Mode,
)
from oyster_pki.domain.errors import PolicyError
from oyster_pki.domain.keys import PrivateKey, private_key_pem
from oyster_pki.features.export.install_guide import client_guide, server_guide
from oyster_pki.features.inventory.db import CertRecord
from oyster_pki.features.inventory.store import cert_pem, write_public, write_secret
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.issuance import PassphraseProvider, unlock_key

P12_MODERN_KDF_ROUNDS = 200_000
P12_LEGACY_KDF_ROUNDS = 2048


@dataclass
class ExportResult:
    folder: Path
    files: list[Path] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    password: str | None = None


def _pems(certs: list[x509.Certificate]) -> bytes:
    return b"".join(cert_pem(c) for c in certs)


def ca_bundle(ws: Workspace, ca_slug: str, target: Path | None = None) -> Path:
    record = ws.record(ca_slug)
    if record.role in LEAF_ROLES:
        raise PolicyError(f"{ca_slug!r} is not a CA")
    path = target or ws.store.export_dir(ca_slug) / "ca-bundle.pem"
    return write_public(path, _pems(ws.chain(ca_slug)))


def export_pem(ws: Workspace, slug: str, fullchain: bool) -> Path:
    chain = ws.chain(slug)
    name = "fullchain.pem" if fullchain else "cert.pem"
    path = ws.store.export_dir(slug) / name
    return write_public(path, _pems(chain[:-1] if fullchain and len(chain) > 1 else chain[:1]))


def export_der(ws: Workspace, slug: str) -> Path:
    der = ws.cert(slug).public_bytes(serialization.Encoding.DER)
    return write_public(ws.store.export_dir(slug) / "cert.der", der)


def _write_chain_files(ws: Workspace, slug: str, result: ExportResult) -> None:
    chain = ws.chain(slug)
    files = {
        "cert.pem": [chain[0]],
        "chain.pem": chain[1:-1],
        "fullchain.pem": chain[:-1],
        "root-ca.pem": chain[-1:],
    }
    for name, certs in files.items():
        if certs:
            result.files.append(write_public(result.folder / name, _pems(certs)))


def server_bundle(
    ws: Workspace,
    slug: str,
    provider: PassphraseProvider,
    key_passphrase: bytes | None = None,
    pq_kex: bool = False,
) -> ExportResult:
    record = _leaf(ws, slug, CertRole.SERVER)
    result = ExportResult(ws.store.export_dir(slug))
    _write_chain_files(ws, slug, result)
    if record.key_protection != KeyProtection.EXTERNAL:
        key, _ = unlock_key(ws, record, provider)
        key_path = result.folder / "key.pem"
        result.files.append(write_secret(key_path, private_key_pem(key, key_passphrase)))
        if key_passphrase is None:
            result.notes.append("key.pem is unencrypted (mode 0600) so the server can load it.")
    client_ca = _client_ca(ws, record.key_algo)
    if client_ca:
        bundle = ca_bundle(ws, client_ca, result.folder / "client-ca-bundle.pem")
        result.files.append(bundle)
    guide = server_guide(record.common_name, slug, _slug_of_root(ws, slug), bool(client_ca), pq_kex)
    result.files.append(write_public(result.folder / "INSTALL.md", guide.encode()))
    ws.db.audit("export-server", slug, str(result.folder))
    return result


def _client_ca(ws: Workspace, key_algo: str) -> str | None:
    default = ws.config.get("client_issuer")
    candidates = ws.db.by_role(CertRole.ISSUING_CLIENT)
    pq = KeyAlgo(key_algo) in PQ_ALGOS
    matching = [c.slug for c in candidates if (KeyAlgo(c.key_algo) in PQ_ALGOS) == pq]
    if default in matching:
        return str(default)
    return matching[0] if matching else None


def _slug_of_root(ws: Workspace, slug: str) -> str:
    return ws.chain_records(slug)[-1].slug


def client_bundle(
    ws: Workspace, slug: str, provider: PassphraseProvider, mode: P12Mode, password: str
) -> ExportResult:
    record = _leaf(ws, slug, CertRole.CLIENT)
    if record.key_protection == KeyProtection.EXTERNAL:
        raise PolicyError("Key was supplied by CSR; only the certificate can be exported")
    key, _ = unlock_key(ws, record, provider)
    result = ExportResult(ws.store.export_dir(slug), password=password)
    chain = ws.chain(slug)
    root = _slug_of_root(ws, slug)
    pq = KeyAlgo(record.key_algo) in PQ_ALGOS
    if pq:
        _pq_files(result, slug, key, chain, password)
        bundle = f"{slug}.key.pem"
    else:
        bundle = f"{slug}.p12"
        data = _p12(record.common_name, key, chain, mode, password)
        result.files.append(write_secret(result.folder / bundle, data))
    result.files.append(write_public(result.folder / "root-ca.pem", cert_pem(chain[-1])))
    guide = client_guide(record.common_name, slug, root, bundle, pq)
    result.files.append(write_public(result.folder / "INSTALL.md", guide.encode()))
    ws.db.audit("export-client", slug, f"{'pem' if pq else mode.value} {result.folder}")
    return result


def _pq_files(
    result: ExportResult, slug: str, key: PrivateKey, chain: list[x509.Certificate], password: str
) -> None:
    result.notes.append(
        "ML-DSA keys cannot go into PKCS#12; exported an encrypted PEM key + fullchain instead."
    )
    key_path = result.folder / f"{slug}.key.pem"
    result.files.append(write_secret(key_path, private_key_pem(key, password.encode())))
    result.files.append(write_public(result.folder / "fullchain.pem", _pems(chain[:-1])))


def _p12(
    name: str, key: PrivateKey, chain: list[x509.Certificate], mode: P12Mode, password: str
) -> bytes:
    return pkcs12.serialize_key_and_certificates(
        name.encode(),
        key,  # type: ignore[arg-type]
        chain[0],
        chain[1:],
        p12_encryption(mode, password.encode()),
    )


def p12_encryption(mode: P12Mode, password: bytes) -> serialization.KeySerializationEncryption:
    builder = serialization.PrivateFormat.PKCS12.encryption_builder()
    if mode == P12Mode.LEGACY:
        builder = (
            builder.kdf_rounds(P12_LEGACY_KDF_ROUNDS)
            .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
            .hmac_hash(hashes.SHA1())  # noqa: S303 - legacy PKCS#12 importers need it
        )
    else:
        builder = (
            builder.kdf_rounds(P12_MODERN_KDF_ROUNDS)
            .key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC)
            .hmac_hash(hashes.SHA256())
        )
    return builder.build(password)


def _leaf(ws: Workspace, slug: str, role: CertRole) -> CertRecord:
    record = ws.record(slug)
    if record.role != role:
        raise PolicyError(f"{slug!r} is a {record.role.value} certificate, not {role.value}")
    return record
