from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from oyster_pki.domain.constants import VaultEntryKind
from oyster_pki.domain.errors import InputError
from oyster_pki.domain.journal import JournalEvent
from oyster_pki.domain.passwords import GeneratorOptions, Strength, estimate, generate
from oyster_pki.domain.records import OtpSpec, Record, otp_now
from oyster_pki.domain.vault import Revision, VaultEntry, check_entry_name
from oyster_pki.features.inventory.store import write_secret
from oyster_pki.features.vault import records
from oyster_pki.features.vault.container import Vault


@dataclass(frozen=True)
class RecordForm:
    name: str
    values: dict[str, object]
    original: str | None = None


class VaultRecords:
    """KeePassXC-style record use cases of the controller (on the selected vault)."""

    def _vault(self) -> Vault:
        raise NotImplementedError

    def record(self, name: str) -> Record:
        return records.load_record(self._vault(), name)

    def save_record(self, name: str, record: Record, original: str | None = None) -> VaultEntry:
        return records.save_as(self._vault(), name, record, original)

    @staticmethod
    def check_record(form: RecordForm) -> Record:
        check_entry_name(form.name.strip(), VaultEntryKind.RECORD)
        return records.build_record(form.values)

    def save_record_form(self, form: RecordForm) -> VaultEntry:
        record = self.check_record(form)
        return self.save_record(form.name.strip(), record, form.original)

    def attach_file(self, name: str, source: Path) -> Record:
        if source.is_symlink() or not source.is_file():
            raise InputError(f"{source} is not a regular file")
        return records.attach(self._vault(), name, source.name, source.read_bytes())

    def detach_file(self, name: str, file_name: str) -> Record:
        return records.detach(self._vault(), name, file_name)

    def save_attachment(self, name: str, file_name: str, target: Path) -> Path:
        destination = target / Path(file_name).name if target.is_dir() else target
        return write_secret(destination, records.attachment_data(self._vault(), name, file_name))

    def record_revisions(self, name: str) -> tuple[Revision, ...]:
        return records.revisions(self._vault(), name)

    def record_revision(self, name: str, position: int) -> Record:
        return records.revision_record(self._vault(), name, position)

    def restore_record(self, name: str, position: int) -> Record:
        return records.restore(self._vault(), name, position)

    def search_vault(self, query: str) -> list[str]:
        return records.search(self._vault().entries(), query)

    def expired_records(self) -> list[str]:
        return records.expired(self._vault().entries(), date.today())

    def vault_journal(self) -> list[JournalEvent]:
        return list(reversed(self._vault().journal().events))

    def record_otp(self, name: str) -> tuple[str, int]:
        spec = self.record(name).otp
        if spec is None:
            raise InputError(f"{name} has no one-time password set up")
        return otp_now(spec, time.time())

    @staticmethod
    def match_entries(entries: dict[str, VaultEntry], query: str) -> list[str]:
        return records.search(entries, query)

    @staticmethod
    def otp_for(spec: OtpSpec, at: float) -> tuple[str, int]:
        return otp_now(spec, at)

    @staticmethod
    def generate_password(options: GeneratorOptions) -> str:
        return generate(options)

    @staticmethod
    def password_strength(password: str) -> Strength:
        return estimate(password)
