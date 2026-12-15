from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from oyster_pki.cli import render
from oyster_pki.cli.complete import complete_ca
from oyster_pki.cli.context import (
    ask,
    confirm,
    console,
    existing_passphrase,
    interactive,
    new_passphrase,
    new_vault_passphrase,
    open_ws,
    provider,
    require,
    state,
)
from oyster_pki.domain.constants import (
    DEFAULT_VAULT,
    PQ_LABEL,
    CertRole,
    HashAlgo,
    KeyAlgo,
    Profile,
)
from oyster_pki.domain.errors import InputError
from oyster_pki.domain.vault_names import check_vault_name
from oyster_pki.features.ca.bootstrap import InitOptions, add_hierarchy, bootstrap
from oyster_pki.features.ca.service import CAOptions, create_ca, offline_export, offline_import
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.issuance import IssueOutcome
from oyster_pki.features.vault.ca_keys import (
    create_workspace_vault,
    has_vault,
    open_vault,
    seal_ca,
    seal_roots,
)

ca_app = typer.Typer(help="Create and manage CAs (advanced; `oyster init` does it all at once).")

KeyOpt = Annotated[
    KeyAlgo | None, typer.Option("--key", help=f"Key algorithm. ml-dsa-* = {PQ_LABEL}.")
]
HashOpt = Annotated[
    HashAlgo | None, typer.Option("--hash", help="Signature hash (ignored for Ed*/ML-DSA).")
]
DaysOpt = Annotated[
    int | None,
    typer.Option("--days", min=1, help="Validity in days (default: recommended for the role)."),
]
SealOpt = Annotated[
    str,
    typer.Option("--seal-into", help="Vault that receives new root keys (oyster vaults list)."),
]
DomainOpt = Annotated[
    list[str] | None, typer.Option("--permit-dns", help="Name constraint domain (repeatable).")
]


def init(
    organization: Annotated[str | None, typer.Option("--org", help="Organization name.")] = None,
    country: Annotated[str | None, typer.Option(help="2-letter country code.")] = None,
    profile: Annotated[
        Profile | None, typer.Option(help=f"classical | pq ({PQ_LABEL}) | both.")
    ] = None,
    permit_dns: DomainOpt = None,
    no_intermediate: Annotated[
        bool, typer.Option("--no-intermediate", help="Root signs issuing CAs directly.")
    ] = False,
    crl_url: Annotated[
        str | None, typer.Option(help="CRL distribution URL embedded in certs.")
    ] = None,
    root_key: KeyOpt = None,
    separate_root_passphrase: Annotated[
        bool, typer.Option(help="Ask a distinct passphrase for the root.")
    ] = False,
    vault: Annotated[
        bool, typer.Option("--vault/--no-vault", help="Seal root keys in an encrypted vault.")
    ] = True,
) -> None:
    """Create a workspace and the whole CA hierarchy in one guided step."""
    org = require(organization, "--org", "Organization name")
    country = country if country is not None else ask("Country code (2 letters, optional)", None)
    chosen = profile or _ask_profile()
    domains = tuple(permit_dns or _ask_domains())
    opts = InitOptions(org, country, None, chosen, domains, not no_intermediate, crl_url, root_key)
    passphrase = new_passphrase("CA passphrase (min 12 chars)")
    root_pass = new_passphrase("root CA passphrase") if separate_root_passphrase else None
    vault_pass = new_vault_passphrase(passphrase) if vault else None
    ws = Workspace.create(state.root)
    try:
        with console.status("Generating keys and certificates…"):
            outcomes = bootstrap(ws, opts, passphrase, root_pass)
            sealed = create_workspace_vault(ws, vault_pass)[1] if vault_pass else []
        _show(outcomes, sealed)
        console.print(
            f"\nWorkspace ready at [bold]{state.root}[/]. Next: [bold]oyster server <name>[/] "
            "or [bold]oyster client <identity>[/]."
        )
    finally:
        ws.close()


def _show(outcomes: list[IssueOutcome], sealed: list[str]) -> None:
    for outcome in outcomes:
        render.outcome(outcome)
    render.warn(dict.fromkeys(w for o in outcomes for w in o.warnings))
    if sealed:
        console.print(f"[green]✓[/] root key(s) sealed in the encrypted vault: {', '.join(sealed)}")


def _seal_new_roots(
    ws: Workspace, outcomes: list[IssueOutcome], vault: str = DEFAULT_VAULT
) -> list[str]:
    roots = [o.record.slug for o in outcomes if o.record.role == CertRole.ROOT]
    if not roots or not has_vault(ws, check_vault_name(vault)):
        return []
    return seal_roots(ws, open_vault(ws, provider(), vault), roots)


def _ask_profile() -> Profile:
    if not interactive():
        return Profile.CLASSICAL
    console.print(f"Profiles: classical (ECDSA, works everywhere) · pq ({PQ_LABEL}) · both")
    answer = typer.prompt("Profile", default=Profile.CLASSICAL.value)
    try:
        return Profile(answer)
    except ValueError as exc:
        raise InputError("Profile must be classical, pq or both") from exc


def _ask_domains() -> list[str]:
    answer = ask("Restrict certificates to a domain, e.g. acme.lan (optional)", None)
    return [d.strip() for d in answer.split(",") if d.strip()] if answer else []


def _create(
    role: CertRole,
    name: str,
    issuer: str | None,
    key: KeyAlgo | None,
    hash_: HashAlgo | None,
    days: int | None,
    path_len: int | None,
    permit_dns: list[str] | None,
    slug: str | None,
    seal_into: str = DEFAULT_VAULT,
) -> None:
    ws = open_ws()
    try:
        opts = CAOptions(
            name=name,
            role=role,
            parent=issuer,
            slug=slug,
            key=key,
            hash=hash_,
            days=days,
            path_len=path_len,
            permitted_domains=tuple(permit_dns or ()),
        )
        if not confirm(f"Create {role.value} CA '{name}'?"):
            raise typer.Exit(1)
        outcome = create_ca(ws, opts, new_passphrase(f"passphrase for {name}"), provider())
        _show([outcome], _seal_new_roots(ws, [outcome], seal_into))
    finally:
        ws.close()


@ca_app.command("add-hierarchy")
def add_hierarchy_cmd(
    name: Annotated[str, typer.Argument(help="Prefix, e.g. 'Lab' → Lab Root CA, Lab Server CA…")],
    profile: Annotated[
        Profile, typer.Option(help=f"classical | pq ({PQ_LABEL}) | both.")
    ] = Profile.CLASSICAL,
    permit_dns: DomainOpt = None,
    seal_into: SealOpt = DEFAULT_VAULT,
) -> None:
    """Add another root → intermediate → server/client CA chain to this workspace."""
    ws = open_ws()
    try:
        passphrase = new_passphrase(f"passphrase for the {name} CAs")
        with console.status("Generating keys and certificates…"):
            outcomes = add_hierarchy(ws, name, profile, passphrase, tuple(permit_dns or ()))
        _show(outcomes, _seal_new_roots(ws, outcomes, seal_into))
        console.print(
            "Use [bold]--issuer <slug>[/] or [bold]oyster use <slug>[/] to issue from it."
        )
    finally:
        ws.close()


@ca_app.command("create-root")
def create_root(
    name: Annotated[str, typer.Option("--name")],
    key: KeyOpt = None,
    hash_: HashOpt = None,
    days: DaysOpt = None,
    path_len: Annotated[int | None, typer.Option(min=0)] = None,
    slug: Annotated[str | None, typer.Option()] = None,
    seal_into: SealOpt = DEFAULT_VAULT,
) -> None:
    """Create a self-signed root CA (its key is sealed in a vault when one exists)."""
    _create(CertRole.ROOT, name, None, key, hash_, days, path_len, None, slug, seal_into)


@ca_app.command("create-intermediate")
def create_intermediate(
    name: Annotated[str, typer.Option("--name")],
    issuer: Annotated[str, typer.Option("--issuer", autocompletion=complete_ca)],
    key: KeyOpt = None,
    hash_: HashOpt = None,
    days: DaysOpt = None,
    path_len: Annotated[int | None, typer.Option(min=0)] = None,
    permit_dns: DomainOpt = None,
    slug: Annotated[str | None, typer.Option()] = None,
) -> None:
    """Create an intermediate CA, optionally name-constrained."""
    _create(CertRole.INTERMEDIATE, name, issuer, key, hash_, days, path_len, permit_dns, slug)


@ca_app.command("create-issuing")
def create_issuing(
    name: Annotated[str, typer.Option("--name")],
    issuer: Annotated[str, typer.Option("--issuer", autocompletion=complete_ca)],
    kind: Annotated[str, typer.Option("--kind", help="server | client")],
    key: KeyOpt = None,
    hash_: HashOpt = None,
    days: DaysOpt = None,
    permit_dns: DomainOpt = None,
    slug: Annotated[str | None, typer.Option()] = None,
) -> None:
    """Create a server- or client-issuing CA (path length 0, EKU-scoped)."""
    roles = {"server": CertRole.ISSUING_SERVER, "client": CertRole.ISSUING_CLIENT}
    if kind not in roles:
        raise InputError("--kind must be server or client")
    _create(roles[kind], name, issuer, key, hash_, days, None, permit_dns, slug)


@ca_app.command("offline-export")
def offline_export_cmd(
    slug: Annotated[str, typer.Argument(autocompletion=complete_ca)],
    to: Annotated[Path, typer.Option("--to", exists=True, file_okay=False)],
) -> None:
    """Move a CA private key (from the store or the vault) to removable media."""
    ws = open_ws()
    try:
        question = f"Move the private key of {slug} to {to} and delete it from this machine?"
        if not confirm(question):
            raise typer.Exit(1)
        console.print(f"[green]✓[/] key moved to {offline_export(ws, slug, to, provider())}")
    finally:
        ws.close()


@ca_app.command("offline-import")
def offline_import_cmd(
    slug: Annotated[str, typer.Argument(autocompletion=complete_ca)],
    key_file: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    seal_into: SealOpt = DEFAULT_VAULT,
) -> None:
    """Bring an offline CA key back into the store (e.g. to sign a new intermediate)."""
    ws = open_ws()
    try:
        offline_import(ws, slug, key_file, existing_passphrase(f"passphrase for {slug}"))
        console.print(f"[green]✓[/] key of {slug} restored")
        if has_vault(ws, check_vault_name(seal_into)):
            seal_ca(ws, open_vault(ws, provider(), seal_into), slug)
            console.print(f"[green]✓[/] key of {slug} sealed in vault {seal_into}")
    finally:
        ws.close()
