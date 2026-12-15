from __future__ import annotations

from datetime import datetime, timezone

from cryptography import x509

from oyster_pki.domain.algorithms import KEY_RATINGS, compact
from oyster_pki.domain.constants import KeyAlgo
from oyster_pki.domain.factors import UnlockPolicy
from oyster_pki.domain.sans import from_extension
from oyster_pki.features.inventory.db import CertRecord
from oyster_pki.features.inventory.notes import get_note
from oyster_pki.features.inventory.workspace import Workspace

_ROLE_TEXT = {
    "root": "Root CA: trust anchor installed on devices",
    "intermediate": "Intermediate CA: signs issuing CAs",
    "issuing-server": "Server issuing CA: signs server certificates",
    "issuing-client": "Client issuing CA: signs client certificates",
    "server": "Server certificate (TLS serverAuth)",
    "client": "Client certificate (mTLS clientAuth)",
}


def detail(ws: Workspace, slug: str, default_issuer: bool) -> str:
    record, cert = ws.record(slug), ws.cert(slug)
    chain = " ← ".join(r.slug for r in ws.chain_records(slug)[1:]) or "(self-signed)"
    mark = "   ● default issuer" if default_issuer else ""
    lines = [
        f"name        {record.slug}{mark}",
        f"role        {_ROLE_TEXT.get(record.role.value, record.role.value)}",
        f"subject     {cert.subject.rfc4514_string()}",
        f"issued by   {chain}",
        f"key         {record.key_algo}",
        f"            {compact(KEY_RATINGS[KeyAlgo(record.key_algo)])}",
        f"names       {_sans(cert)}",
        f"valid       {record.not_before[:10]} → {record.not_after[:10]}  ({_left(record)})",
        f"status      {record.status.value}",
        f"key file    {record.key_protection.value}",
        f"serial      {record.serial}",
        f"sha256      {record.fingerprint}",
    ]
    return "\n".join(lines + _exported(ws, slug) + note_lines(get_note(ws.db, slug)))


def note_lines(note: str) -> list[str]:
    rows = note.splitlines()
    return [f"note        {rows[0]}", *(f"            {row}" for row in rows[1:])] if rows else []


def _exported(ws: Workspace, slug: str) -> list[str]:
    folder = ws.store.export_dir(slug)
    return [f"exported    {folder}"] if folder.is_dir() else []


def _sans(cert: x509.Certificate) -> str:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return "-"
    return from_extension(ext.value).describe()


def _left(record: CertRecord) -> str:
    days = (record.expires - datetime.now(timezone.utc)).days
    return f"{days} days left" if days >= 0 else f"expired {-days} days ago"


def protection_lines(policy: UnlockPolicy) -> list[tuple[str, str]]:
    if policy.split:
        total = len(policy.custodians)
        unlock = f"{policy.threshold} of {total} custodians ({', '.join(policy.custodians)})"
    else:
        unlock = "single passphrase"
    return [
        ("unlock", unlock),
        ("key file", "required" if policy.key_file_id else "off"),
        ("2FA code", "authenticator app required" if policy.totp else "off"),
    ]
