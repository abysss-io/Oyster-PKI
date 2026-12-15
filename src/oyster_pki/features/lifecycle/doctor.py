from __future__ import annotations

from dataclasses import dataclass, field

from oyster_pki.domain.constants import CERT_FILE, KEY_FILE, CertRole, KeyProtection
from oyster_pki.domain.errors import OysterError
from oyster_pki.features.inventory.db import CertRecord
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.issuance import fingerprint, make_record
from oyster_pki.features.vault.ca_keys import has_vault

_KEY_EXPECTED = (KeyProtection.OWN, KeyProtection.ISSUER, KeyProtection.NONE)


@dataclass
class DoctorReport:
    problems: list[str] = field(default_factory=list)
    fixed: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def doctor(ws: Workspace, fix: bool = False) -> DoctorReport:
    report = DoctorReport()
    known = set()
    for record in ws.db.all():
        known.add(record.slug)
        folder = ws.store.cert_dir(record.role, record.slug)
        if not (folder / CERT_FILE).is_file():
            report.problems.append(f"{record.slug}: certificate file missing ({folder})")
            continue
        if fingerprint(ws.cert(record.slug)) != record.fingerprint:
            report.problems.append(f"{record.slug}: certificate file does not match the index")
        _check_key(ws, record, report)
    for role, slug in ws.store.folders():
        if slug not in known:
            _orphan(ws, role, slug, fix, report)
    return report


def _check_key(ws: Workspace, record: CertRecord, report: DoctorReport) -> None:
    key_file = ws.store.cert_dir(record.role, record.slug) / KEY_FILE
    if record.key_protection in _KEY_EXPECTED and not key_file.is_file():
        report.problems.append(f"{record.slug}: private key file missing")
    if record.key_protection == KeyProtection.VAULT:
        if not has_vault(ws, ws.db.key_vault(record.slug)):
            report.problems.append(f"{record.slug}: key is sealed in a vault that does not exist")
        if key_file.is_file():
            report.problems.append(f"{record.slug}: sealed in the vault but a key file remains")


def _orphan(ws: Workspace, role: CertRole, slug: str, fix: bool, report: DoctorReport) -> None:
    if not fix:
        report.problems.append(f"{slug}: folder not in the index (run doctor --fix)")
        return
    try:
        meta = ws.store.load_meta(role, slug)
        real_role = CertRole(str(meta.get("role", role.value)))
        cert = ws.store.load_cert(real_role, slug)
        parent = meta.get("parent")
        protection = KeyProtection(str(meta.get("key_protection", KeyProtection.OWN.value)))
        record = make_record(slug, str(parent) if parent else None, real_role, cert, protection)
        ws.db.insert(record)
        ws.db.audit("doctor-reindex", slug)
        report.fixed.append(f"{slug}: re-indexed from folder")
    except (OysterError, ValueError, OSError) as exc:
        report.problems.append(f"{slug}: cannot re-index ({exc})")
