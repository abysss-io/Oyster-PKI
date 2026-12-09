from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from oyster_pki.domain.constants import CertRole, KeyAlgo, Profile
from oyster_pki.domain.errors import InputError
from oyster_pki.domain.profiles import families, role_defaults
from oyster_pki.features.ca.service import CAOptions, create_ca
from oyster_pki.features.config.config import Value
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.issuance import IssueOutcome

_NAMES = {
    CertRole.ROOT: "Root CA",
    CertRole.INTERMEDIATE: "Intermediate CA",
    CertRole.ISSUING_SERVER: "Server CA",
    CertRole.ISSUING_CLIENT: "Client CA",
}
_NO_INTERMEDIATE_ROOT_PATH_LEN = 1


@dataclass(frozen=True)
class InitOptions:
    organization: str
    country: str | None = None
    org_unit: str | None = None
    profile: Profile = Profile.CLASSICAL
    permitted_domains: tuple[str, ...] = ()
    intermediate: bool = True
    crl_url: str | None = None
    root_key: KeyAlgo | None = None
    issuing_key: KeyAlgo | None = None


class _Provider:
    def __init__(self, passphrase: bytes) -> None:
        self._passphrase = passphrase

    def passphrase(self, slug: str, label: str, check: Callable[[bytes], bool]) -> bytes:
        if not check(self._passphrase):
            raise InputError(f"Bootstrap passphrase does not unlock {slug}")
        return self._passphrase


def bootstrap(
    ws: Workspace, opts: InitOptions, passphrase: bytes, root_passphrase: bytes | None = None
) -> list[IssueOutcome]:
    if not opts.organization.strip():
        raise InputError("Organization is required")
    ws.config.update(_workspace_values(opts))
    outcomes: list[IssueOutcome] = []
    for pq in families(opts.profile):
        outcomes += _hierarchy(ws, opts, pq, passphrase, root_passphrase or passphrase)
    return outcomes


def add_hierarchy(
    ws: Workspace,
    name: str,
    profile: Profile,
    passphrase: bytes,
    permitted_domains: tuple[str, ...] = (),
) -> list[IssueOutcome]:
    """Another root → intermediate → issuing CAs chain, keeping the workspace defaults."""
    if not name.strip():
        raise InputError("A name for the new hierarchy is required")
    opts = InitOptions(name.strip(), profile=profile, permitted_domains=permitted_domains)
    outcomes: list[IssueOutcome] = []
    for pq in families(profile):
        outcomes += _hierarchy(ws, opts, pq, passphrase, passphrase)
    return outcomes


def _workspace_values(opts: InitOptions) -> dict[str, Value]:
    values: dict[str, Value] = {"organization": opts.organization, "profile": opts.profile.value}
    optional = {"country": opts.country, "org_unit": opts.org_unit, "crl_url": opts.crl_url}
    values.update({k: v for k, v in optional.items() if v})
    if opts.profile == Profile.PQ:
        values["server_key"] = role_defaults(CertRole.SERVER, pq=True).key.value
        values["client_key"] = role_defaults(CertRole.CLIENT, pq=True).key.value
    return values


def _hierarchy(
    ws: Workspace, opts: InitOptions, pq: bool, passphrase: bytes, root_passphrase: bytes
) -> list[IssueOutcome]:
    prefix = f"{opts.organization} PQ " if pq else f"{opts.organization} "
    root = _root(ws, opts, prefix, pq, root_passphrase)
    provider = _Provider(root_passphrase)
    outcomes = [root]
    parent = root.record.slug
    if opts.intermediate:
        mid = create_ca(
            ws, _opts(opts, CertRole.INTERMEDIATE, prefix, parent, pq), passphrase, provider
        )
        outcomes.append(mid)
        parent, provider = mid.record.slug, _Provider(passphrase)
    for role in (CertRole.ISSUING_SERVER, CertRole.ISSUING_CLIENT):
        outcomes.append(create_ca(ws, _opts(opts, role, prefix, parent, pq), passphrase, provider))
    return outcomes


def _root(
    ws: Workspace, opts: InitOptions, prefix: str, pq: bool, passphrase: bytes
) -> IssueOutcome:
    root_opts = _opts(opts, CertRole.ROOT, prefix, None, pq)
    if not opts.intermediate:
        root_opts = CAOptions(**{**root_opts.__dict__, "path_len": _NO_INTERMEDIATE_ROOT_PATH_LEN})
    return create_ca(ws, root_opts, passphrase, _Provider(passphrase))


def _opts(
    opts: InitOptions, role: CertRole, prefix: str, parent: str | None, pq: bool
) -> CAOptions:
    defaults = role_defaults(role, pq)
    override = opts.root_key if role in (CertRole.ROOT, CertRole.INTERMEDIATE) else opts.issuing_key
    return CAOptions(
        name=prefix + _NAMES[role],
        role=role,
        parent=parent,
        key=override if override and not pq else defaults.key,
        permitted_domains=opts.permitted_domains if _constrained(opts, role) else (),
    )


def _constrained(opts: InitOptions, role: CertRole) -> bool:
    if opts.intermediate:
        return role == CertRole.INTERMEDIATE
    return role in (CertRole.ISSUING_SERVER, CertRole.ISSUING_CLIENT)
