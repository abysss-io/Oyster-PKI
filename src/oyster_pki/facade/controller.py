from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from oyster_pki.domain.constants import (
    CA_ROLES,
    DB_FILE,
    DEFAULT_EXPIRY_WINDOW_DAYS,
    DEFAULT_PASSWORD_LENGTH,
    CertRole,
    CertStatus,
    P12Mode,
    RevocationReason,
)
from oyster_pki.domain.util import check_new_passphrase, check_p12_password, generate_password
from oyster_pki.facade import describe
from oyster_pki.facade.analyse_actions import AnalyseActions
from oyster_pki.facade.ca_actions import CAActions
from oyster_pki.facade.note_actions import NoteActions
from oyster_pki.facade.vault_actions import VaultActions
from oyster_pki.facade.vault_records import VaultRecords
from oyster_pki.facade.vault_security import VaultSecurity
from oyster_pki.features.ca.bootstrap import InitOptions, bootstrap
from oyster_pki.features.ca.service import use_issuer
from oyster_pki.features.config.config import Value
from oyster_pki.features.export.bundles import (
    ExportResult,
    ca_bundle,
    client_bundle,
    server_bundle,
)
from oyster_pki.features.inventory.db import CertRecord
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.issuance import unlock_ca
from oyster_pki.features.leaf.service import LeafPlan, LeafRequest, execute_leaf, plan_leaf
from oyster_pki.features.lifecycle.renew import expiring, renew
from oyster_pki.features.lifecycle.revoke import revoke
from oyster_pki.features.lifecycle.verify import VerifyReport, verify
from oyster_pki.features.session.keyring import KernelKeyring
from oyster_pki.features.session.provider import SessionPassphrases
from oyster_pki.features.session.unlock import lock
from oyster_pki.features.vault.container import Vault

DEFAULT_ISSUER_KEYS = {CertRole.SERVER: "server_issuer", CertRole.CLIENT: "client_issuer"}
_ISSUING_ROLE = {CertRole.SERVER: CertRole.ISSUING_SERVER, CertRole.CLIENT: CertRole.ISSUING_CLIENT}


@dataclass(frozen=True)
class IssueForm:
    kind: CertRole
    names: list[str]
    flags: dict[str, Value | None]
    preset: str | None
    pq_kex: bool
    password: str | None = None


@dataclass(frozen=True)
class IssueResult:
    plan: LeafPlan
    export: ExportResult


@dataclass(frozen=True)
class Stats:
    total: int
    cas: int
    expiring: int
    revoked: int


class Controller(CAActions, VaultActions, VaultRecords, VaultSecurity, AnalyseActions, NoteActions):
    """Use-case facade shared by the TUI and the GUI; screens never touch the domain directly."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.keyring = KernelKeyring(root)
        self.passphrases = SessionPassphrases(self.keyring, prompt=None)
        self.ws: Workspace | None = None
        self.open_vaults: dict[str, Vault] = {}

    def open(self) -> bool:
        if self.ws is None and (self.root / DB_FILE).is_file():
            self.ws = Workspace.open(self.root)
        return self.ws is not None

    def close(self) -> None:
        if self.ws is not None:
            self.ws.close()

    @property
    def workspace(self) -> Workspace:
        if self.ws is None:
            raise RuntimeError("workspace not open")
        return self.ws

    def initialize(self, opts: InitOptions, passphrase: str, vault_passphrase: str = "") -> int:
        secret = check_new_passphrase(passphrase)
        check_new_passphrase(vault_passphrase or passphrase)
        ws = Workspace.create(self.root)
        outcomes = bootstrap(ws, opts, secret)
        self.ws = ws
        for outcome in outcomes:
            self.passphrases.remember(outcome.record.slug, secret)
        self.create_vault(vault_passphrase or passphrase)
        return len(outcomes)

    def lock(self) -> list[str]:
        self.passphrases.forget_all()
        self.open_vaults.clear()
        return lock(self.workspace, self.keyring)

    def records(self) -> list[CertRecord]:
        return self.workspace.db.all()

    def stats(self) -> Stats:
        records = self.records()
        return Stats(
            total=len(records),
            cas=sum(r.role in CA_ROLES for r in records),
            expiring=len(self.expiring(DEFAULT_EXPIRY_WINDOW_DAYS)),
            revoked=sum(r.status == CertStatus.REVOKED for r in records),
        )

    def presets(self) -> list[str]:
        return list(self.workspace.presets.all())

    def default_issuer(self, kind: CertRole) -> str | None:
        value = self.workspace.config.get(DEFAULT_ISSUER_KEYS[kind])
        return str(value) if value else None

    def issuer_choices(self, kind: CertRole) -> list[tuple[str, str]]:
        default = self.default_issuer(kind)
        records = self.workspace.db.by_role(_ISSUING_ROLE[kind])
        active = [r for r in records if r.status == CertStatus.ACTIVE]
        return [(self._lineage(r.slug, r.slug == default), r.slug) for r in active]

    def _lineage(self, slug: str, default: bool) -> str:
        chain = [r.slug for r in self.workspace.chain_records(slug)]
        mark = " ● default" if default else ""
        return f"{chain[0]}{mark}  ({' ← '.join(chain[1:])})"

    def plan(self, form: IssueForm) -> LeafPlan:
        request = LeafRequest(form.kind, form.names, form.flags, form.preset)
        return plan_leaf(self.workspace, request)

    def issue(self, form: IssueForm) -> IssueResult:
        chosen = check_p12_password(form.password) if form.password else None
        plan = self.plan(form)
        ws = self.workspace
        unlock_ca(ws, plan.issuer, self.passphrases)
        execute_leaf(ws, plan, self.passphrases)
        if form.kind == CertRole.SERVER:
            return IssueResult(
                plan, server_bundle(ws, plan.slug, self.passphrases, None, form.pq_kex)
            )
        password = chosen or generate_password(DEFAULT_PASSWORD_LENGTH)
        result = client_bundle(ws, plan.slug, self.passphrases, plan.p12_mode, password)
        if chosen:
            result.password = None
        return IssueResult(plan, result)

    def export(self, slug: str) -> ExportResult:
        ws = self.workspace
        record = ws.record(slug)
        if record.role == CertRole.SERVER:
            return server_bundle(ws, slug, self.passphrases)
        if record.role != CertRole.CLIENT:
            path = ca_bundle(ws, slug)
            return ExportResult(path.parent, [path], ["Install as a trust anchor on clients."])
        mode = P12Mode(str(ws.config.get("p12") or P12Mode.MODERN.value))
        return client_bundle(ws, slug, self.passphrases, mode, generate_password())

    def export_folder(self, slug: str) -> Path:
        return self.workspace.store.export_dir(slug)

    def detail(self, slug: str) -> str:
        default = slug in {self.default_issuer(k) for k in DEFAULT_ISSUER_KEYS}
        return describe.detail(self.workspace, slug, default)

    def use_default(self, slug: str) -> str:
        return use_issuer(self.workspace, slug)

    def renew(self, slug: str) -> CertRecord:
        return renew(self.workspace, slug, self.passphrases).record

    def revoke(self, slug: str, reason: RevocationReason) -> CertRecord:
        return revoke(self.workspace, slug, reason, self.passphrases)[0]

    def verify(self, slug: str) -> VerifyReport:
        return verify(self.workspace, slug)

    def expiring(self, days: int) -> list[CertRecord]:
        return expiring(self.workspace, days)
