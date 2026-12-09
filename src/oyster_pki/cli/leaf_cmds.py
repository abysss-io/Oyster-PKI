from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Annotated

import typer

from oyster_pki.cli import render
from oyster_pki.cli.batch import issue_batch
from oyster_pki.cli.complete import complete_ca, complete_preset
from oyster_pki.cli.context import confirm, console, open_ws, p12_password, provider, require
from oyster_pki.domain.constants import (
    DEFAULT_PASSWORD_LENGTH,
    PQ_LABEL,
    CertRole,
    HashAlgo,
    KeyAlgo,
    P12Mode,
)
from oyster_pki.features.config.config import Value
from oyster_pki.features.export.bundles import client_bundle, server_bundle
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.issuance import IssueOutcome
from oyster_pki.features.leaf.service import (
    LeafPlan,
    LeafRequest,
    execute_leaf,
    plan_leaf,
)

NamesArg = Annotated[
    list[str] | None,
    typer.Argument(help="First name = common name; DNS/IP/email/URI auto-detected."),
]
KeyOpt = Annotated[
    KeyAlgo | None, typer.Option("--key", help=f"Key algorithm; ml-dsa-* = {PQ_LABEL}.")
]
PqOpt = Annotated[bool, typer.Option("--pq", help=f"Shortcut for --key ml-dsa-65 ({PQ_LABEL}).")]
HashOpt = Annotated[HashAlgo | None, typer.Option("--hash")]
DaysOpt = Annotated[int | None, typer.Option("--days", min=1)]
IssuerOpt = Annotated[
    str | None,
    typer.Option(
        "--issuer", autocompletion=complete_ca, help="Issuing CA (auto-selected when omitted)."
    ),
]
PresetOpt = Annotated[str | None, typer.Option("--preset", autocompletion=complete_preset)]
SlugOpt = Annotated[
    str | None, typer.Option("--slug", help="Identifier (default: derived from the name).")
]
OrgOpt = Annotated[str | None, typer.Option("--org")]
OuOpt = Annotated[str | None, typer.Option("--ou")]
CountryOpt = Annotated[str | None, typer.Option("--country")]
LocalityOpt = Annotated[str | None, typer.Option("--locality")]
NoEncryptOpt = Annotated[
    bool, typer.Option("--no-encrypt-key", help="Store the leaf key unencrypted.")
]
DryRunOpt = Annotated[bool, typer.Option("--dry-run", help="Show the resolved settings and stop.")]
P12Opt = Annotated[
    P12Mode | None,
    typer.Option("--p12", help="modern (AES-256, recommended) | legacy (3DES, old devices)."),
]


@dataclass(frozen=True)
class CommonFlags:
    key: KeyAlgo | None = None
    pq: bool = False
    hash: HashAlgo | None = None
    days: int | None = None
    issuer: str | None = None
    org: str | None = None
    ou: str | None = None
    country: str | None = None
    locality: str | None = None
    p12: P12Mode | None = None

    def as_flags(self) -> dict[str, Value | None]:
        key = self.key or (KeyAlgo.ML_DSA_65 if self.pq else None)
        return {
            "key": key.value if key else None,
            "hash": self.hash.value if self.hash else None,
            "days": self.days,
            "issuer": self.issuer,
            "organization": self.org,
            "org_unit": self.ou,
            "country": self.country,
            "locality": self.locality,
            "p12": self.p12.value if self.p12 else None,
        }


def issue_leaf(
    ws: Workspace, request: LeafRequest, dry_run: bool
) -> tuple[LeafPlan, IssueOutcome | None]:
    plan = plan_leaf(ws, request)
    render.plan_summary(plan, show_p12=request.kind == CertRole.CLIENT)
    if dry_run:
        console.print("[dim]dry run: nothing written[/]")
        return plan, None
    if not confirm("Proceed?"):
        raise typer.Exit(1)
    outcome = execute_leaf(ws, plan, provider())
    render.outcome(outcome)
    render.warn(w for w in outcome.warnings if w not in plan.warnings)
    return plan, outcome


def names_or_prompt(names: list[str] | None, question: str) -> list[str]:
    if names:
        return names
    return require(None, "<names>", question).split()


def server(
    names: NamesArg = None,
    key: KeyOpt = None,
    pq: PqOpt = False,
    hash_: HashOpt = None,
    days: DaysOpt = None,
    issuer: IssuerOpt = None,
    preset: PresetOpt = None,
    slug: SlugOpt = None,
    org: OrgOpt = None,
    ou: OuOpt = None,
    country: CountryOpt = None,
    locality: LocalityOpt = None,
    no_encrypt_key: NoEncryptOpt = False,
    dry_run: DryRunOpt = False,
    pq_kex: Annotated[
        bool, typer.Option("--pq-kex", help="Add hybrid X25519MLKEM768 config to INSTALL.md.")
    ] = False,
    encrypt_export: Annotated[
        bool, typer.Option("--encrypt-export", help="Encrypt the exported key.pem.")
    ] = False,
) -> None:
    """Issue a server certificate and write a ready-to-deploy folder."""
    flags = CommonFlags(key, pq, hash_, days, issuer, org, ou, country, locality)
    ws = open_ws()
    try:
        request = LeafRequest(
            CertRole.SERVER,
            names_or_prompt(names, "Server names (space-separated DNS/IP)"),
            flags.as_flags(),
            preset,
            slug,
            not no_encrypt_key,
        )
        _, outcome = issue_leaf(ws, request, dry_run)
        if outcome is None:
            return
        export_pass = _export_passphrase() if encrypt_export else None
        result = server_bundle(ws, outcome.record.slug, provider(), export_pass, pq_kex)
        render.export_result(result, show_password=False)
    finally:
        ws.close()


def _export_passphrase() -> bytes:
    from oyster_pki.cli.context import new_passphrase

    return new_passphrase("passphrase for the exported key.pem")


def client(
    identity: NamesArg = None,
    key: KeyOpt = None,
    pq: PqOpt = False,
    hash_: HashOpt = None,
    days: DaysOpt = None,
    issuer: IssuerOpt = None,
    preset: PresetOpt = None,
    slug: SlugOpt = None,
    org: OrgOpt = None,
    ou: OuOpt = None,
    country: CountryOpt = None,
    locality: LocalityOpt = None,
    p12: P12Opt = None,
    no_encrypt_key: NoEncryptOpt = False,
    dry_run: DryRunOpt = False,
    password_prompt: Annotated[
        bool, typer.Option("--password-prompt", help="Choose the bundle password.")
    ] = False,
    password_length: Annotated[int, typer.Option(min=12, max=128)] = DEFAULT_PASSWORD_LENGTH,
    from_csv: Annotated[
        Path | None, typer.Option("--from", exists=True, dir_okay=False, help="Batch CSV.")
    ] = None,
) -> None:
    """Issue an mTLS client certificate and export a password-protected bundle."""
    flags = CommonFlags(key, pq, hash_, days, issuer, org, ou, country, locality, p12)
    ws = open_ws()
    try:
        if from_csv is not None:
            issue_batch(ws, from_csv, flags.as_flags(), preset, password_length, dry_run)
            return
        request = LeafRequest(
            CertRole.CLIENT,
            names_or_prompt(identity, "Client identity (e.g. alice@acme.lan)"),
            flags.as_flags(),
            preset,
            slug,
            not no_encrypt_key,
        )
        _issue_and_bundle(ws, request, dry_run, password_prompt, password_length)
    finally:
        ws.close()


def _issue_and_bundle(
    ws: Workspace, request: LeafRequest, dry_run: bool, password_prompt: bool, password_length: int
) -> None:
    plan, outcome = issue_leaf(ws, request, dry_run)
    if outcome is None:
        return
    password, generated = p12_password(password_prompt, password_length)
    result = client_bundle(ws, outcome.record.slug, provider(), plan.p12_mode, password)
    render.export_result(result, show_password=generated)
