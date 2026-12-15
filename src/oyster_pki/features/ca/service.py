from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from pathlib import Path

from oyster_pki.domain.constants import (
    PQ_ALGOS,
    CertRole,
    HashAlgo,
    KeyAlgo,
    KeyProtection,
)
from oyster_pki.domain.errors import InputError, KeyUnavailableError, PolicyError
from oyster_pki.domain.hierarchy import child_path_len, path_limit
from oyster_pki.domain.keys import generate_key, load_private_key, same_public_key
from oyster_pki.domain.models import CertSpec, SubjectSpec
from oyster_pki.domain.profiles import role_defaults
from oyster_pki.domain.util import slugify
from oyster_pki.features.inventory.store import shred, write_secret
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.issuance import (
    IssueOutcome,
    IssueRequest,
    PassphraseProvider,
    issue,
    unlock_ca,
)
from oyster_pki.features.vault.ca_keys import ca_key_entry, open_key_vault

ISSUING_ROLES = (CertRole.ISSUING_SERVER, CertRole.ISSUING_CLIENT)
_DEFAULT_ISSUER_KEY = {
    CertRole.ISSUING_SERVER: "server_issuer",
    CertRole.ISSUING_CLIENT: "client_issuer",
}


@dataclass(frozen=True)
class CAOptions:
    name: str
    role: CertRole
    parent: str | None = None
    slug: str | None = None
    key: KeyAlgo | None = None
    hash: HashAlgo | None = None
    days: int | None = None
    path_len: int | None = None
    permitted_domains: tuple[str, ...] = ()
    subject: dict[str, str] = field(default_factory=dict)
    crl_url: str | None = None


def _pq_parent(ws: Workspace, parent: str | None) -> bool:
    return parent is not None and KeyAlgo(ws.record(parent).key_algo) in PQ_ALGOS


def ca_spec(ws: Workspace, opts: CAOptions) -> CertSpec:
    defaults = role_defaults(opts.role, pq=_pq_parent(ws, opts.parent))
    subject = {**_subject_defaults(ws), **opts.subject}
    path_len = opts.path_len
    if path_len is None:
        limit = path_limit(ws.cert(opts.parent)) if opts.parent else None
        path_len = child_path_len(defaults.path_len, limit)
    return CertSpec(
        role=opts.role,
        subject=SubjectSpec(common_name=opts.name, **subject),
        key_algo=opts.key or defaults.key,
        hash_algo=opts.hash or defaults.hash,
        days=opts.days or defaults.days,
        path_len=path_len,
        permitted_domains=opts.permitted_domains,
        crl_url=opts.crl_url or _str(ws.config.get("crl_url")),
    )


def _subject_defaults(ws: Workspace) -> dict[str, str]:
    keys = ("organization", "org_unit", "country", "state", "locality")
    return {k: str(v) for k in keys if (v := ws.config.get(k))}


def _str(value: object) -> str | None:
    return str(value) if value else None


def create_ca(
    ws: Workspace, opts: CAOptions, passphrase: bytes, provider: PassphraseProvider
) -> IssueOutcome:
    if opts.role == CertRole.ROOT and opts.parent:
        raise InputError("A root CA has no issuer")
    if opts.role != CertRole.ROOT and not opts.parent:
        raise InputError(f"A {opts.role.value} CA needs --issuer")
    spec = ca_spec(ws, opts)
    parent = unlock_ca(ws, opts.parent, provider) if opts.parent else None
    request = IssueRequest(
        slug=opts.slug or slugify(opts.name),
        spec=spec,
        parent_slug=opts.parent,
        protection=KeyProtection.OWN,
        key=generate_key(spec.key_algo),
        own_passphrase=passphrase,
    )
    outcome = issue(ws, request, parent)
    _maybe_default_issuer(ws, outcome)
    return outcome


def _maybe_default_issuer(ws: Workspace, outcome: IssueOutcome) -> None:
    key = _DEFAULT_ISSUER_KEY.get(outcome.record.role)
    if key and not ws.config.get(key):
        ws.config.set(key, outcome.record.slug)


def use_issuer(ws: Workspace, slug: str) -> str:
    record = ws.record(slug)
    key = _DEFAULT_ISSUER_KEY.get(record.role)
    if key is None:
        raise PolicyError("Only server- or client-issuing CAs can be the default issuer")
    ws.config.set(key, slug)
    ws.db.audit("use", slug, key)
    return key


def offline_export(
    ws: Workspace, slug: str, target: Path, provider: PassphraseProvider | None = None
) -> Path:
    """Move a CA key from the store or the vault to removable media."""
    record = ws.record(slug)
    vaulted = record.key_protection == KeyProtection.VAULT
    if not vaulted and record.key_protection != KeyProtection.OWN:
        raise KeyUnavailableError(f"Key of {slug!r} is not held in the store")
    if vaulted and provider is None:
        raise KeyUnavailableError(f"Key of {slug!r} is sealed in the vault; unlock it first")
    vault = open_key_vault(ws, slug, provider) if vaulted and provider else None
    source = ws.store.key_path(record.role, slug)
    pem = vault.get(ca_key_entry(slug)) if vault else source.read_bytes()
    destination = _copy_out(ws, record.role, slug, target, pem)
    if vault:
        vault.remove(ca_key_entry(slug))
    else:
        shred(source)
    ws.db.set_key_protection(slug, KeyProtection.OFFLINE)
    ws.db.set_key_vault(slug, None)
    ws.db.audit("offline-export", slug, str(destination))
    return destination


def _copy_out(ws: Workspace, role: CertRole, slug: str, target: Path, pem: bytes) -> Path:
    destination = target / f"{slug}.key.pem"
    if destination.exists():
        raise InputError(f"{destination} already exists")
    write_secret(destination, pem)
    if destination.read_bytes() != pem:
        raise PolicyError("Copy verification failed; key left where it was")
    shutil.copy2(ws.store.cert_dir(role, slug) / "cert.pem", target / f"{slug}.cert.pem")
    return destination


def offline_import(ws: Workspace, slug: str, key_file: Path, passphrase: bytes) -> None:
    record = ws.record(slug)
    if record.key_protection != KeyProtection.OFFLINE:
        raise PolicyError(f"Key of {slug!r} is not offline")
    pem = key_file.read_bytes()
    key = load_private_key(pem, passphrase)
    if not same_public_key(key.public_key(), ws.cert(slug).public_key()):
        raise PolicyError("Key does not match the certificate")
    write_secret(ws.store.key_path(record.role, slug), pem)
    ws.db.set_key_protection(slug, KeyProtection.OWN)
    ws.db.audit("offline-import", slug, str(key_file))
