from __future__ import annotations

from dataclasses import dataclass

from oyster_pki.domain.constants import CertRole, CertStatus, HashAlgo, KeyAlgo, Profile
from oyster_pki.domain.errors import InputError
from oyster_pki.domain.hierarchy import can_issue_ca, path_limit
from oyster_pki.domain.util import check_new_passphrase
from oyster_pki.features.ca.bootstrap import add_hierarchy
from oyster_pki.features.ca.service import CAOptions, create_ca
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.issuance import IssueOutcome, unlock_ca
from oyster_pki.features.session.provider import SessionPassphrases

HIERARCHY = "hierarchy"
CA_KINDS = (
    (HIERARCHY, "Complete hierarchy (root → intermediate → server CA + client CA)"),
    (CertRole.ROOT.value, "Root CA only"),
    (CertRole.INTERMEDIATE.value, "Intermediate CA"),
    (CertRole.ISSUING_SERVER.value, "Server issuing CA"),
    (CertRole.ISSUING_CLIENT.value, "Client issuing CA"),
)
_PARENT_ROLES = (CertRole.ROOT, CertRole.INTERMEDIATE)


@dataclass(frozen=True)
class CAForm:
    kind: str
    name: str
    passphrase: str
    parent: str | None = None
    profile: Profile = Profile.CLASSICAL
    domains: tuple[str, ...] = ()
    key: KeyAlgo | None = None
    hash: HashAlgo | None = None
    days: int | None = None
    path_len: int | None = None


class CAActions:
    """CA-management use cases of the controller."""

    passphrases: SessionPassphrases

    @property
    def workspace(self) -> Workspace:
        raise NotImplementedError

    def parent_choices(self, kind: str) -> list[tuple[str, str]]:
        if kind in (HIERARCHY, CertRole.ROOT.value):
            return []
        ws = self.workspace
        role = CertRole(kind)
        candidates = [r for r in ws.db.all() if r.role in _PARENT_ROLES]
        usable = [
            r
            for r in candidates
            if r.status == CertStatus.ACTIVE and can_issue_ca(role, path_limit(ws.cert(r.slug)))
        ]
        return [(f"{r.slug}  ({r.role.value}, {r.key_algo})", r.slug) for r in usable]

    def create_ca(self, form: CAForm) -> list[IssueOutcome]:
        if not form.name.strip():
            raise InputError("Name is required")
        secret = self._ca_passphrase(form)
        if form.kind == HIERARCHY:
            outcomes = add_hierarchy(self.workspace, form.name, form.profile, secret, form.domains)
        else:
            outcomes = [create_ca(self.workspace, _options(form), secret, self.passphrases)]
        for outcome in outcomes:
            self.passphrases.remember(outcome.record.slug, secret)
        return outcomes

    def _ca_passphrase(self, form: CAForm) -> bytes:
        if form.passphrase:
            return check_new_passphrase(form.passphrase)
        if form.parent is None or form.kind == HIERARCHY:
            raise InputError("A new root needs its own passphrase (or use Generate)")
        parent = unlock_ca(self.workspace, form.parent, self.passphrases)
        if parent.passphrase is None:
            raise InputError(f"{form.parent} has no passphrase to reuse; enter one")
        return parent.passphrase


def _options(form: CAForm) -> CAOptions:
    role = CertRole(form.kind)
    if role != CertRole.ROOT and not form.parent:
        raise InputError("Choose the parent CA")
    return CAOptions(
        name=form.name.strip(),
        role=role,
        parent=form.parent if role != CertRole.ROOT else None,
        key=form.key,
        hash=form.hash,
        days=form.days,
        path_len=form.path_len,
        permitted_domains=form.domains,
    )
