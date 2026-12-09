from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from oyster_pki.cli.context import open_ws
from oyster_pki.cli.leaf_cmds import (
    CommonFlags,
    DaysOpt,
    DryRunOpt,
    HashOpt,
    IssuerOpt,
    KeyOpt,
    NamesArg,
    NoEncryptOpt,
    PqOpt,
    PresetOpt,
    SlugOpt,
    issue_leaf,
    names_or_prompt,
)
from oyster_pki.domain.constants import CertRole
from oyster_pki.domain.errors import InputError
from oyster_pki.features.leaf.service import LeafRequest, csr_request

leaf_app = typer.Typer(help="Issue leaf certificates without exporting (advanced).")


@leaf_app.command("issue-server")
def issue_server(
    names: NamesArg = None,
    key: KeyOpt = None,
    pq: PqOpt = False,
    hash_: HashOpt = None,
    days: DaysOpt = None,
    issuer: IssuerOpt = None,
    preset: PresetOpt = None,
    slug: SlugOpt = None,
    no_encrypt_key: NoEncryptOpt = False,
    dry_run: DryRunOpt = False,
) -> None:
    """Issue a server certificate (no export)."""
    _issue_only(
        CertRole.SERVER,
        names,
        CommonFlags(key, pq, hash_, days, issuer),
        preset,
        slug,
        no_encrypt_key,
        dry_run,
    )


@leaf_app.command("issue-client")
def issue_client(
    identity: NamesArg = None,
    key: KeyOpt = None,
    pq: PqOpt = False,
    hash_: HashOpt = None,
    days: DaysOpt = None,
    issuer: IssuerOpt = None,
    preset: PresetOpt = None,
    slug: SlugOpt = None,
    no_encrypt_key: NoEncryptOpt = False,
    dry_run: DryRunOpt = False,
) -> None:
    """Issue a client certificate (no export)."""
    _issue_only(
        CertRole.CLIENT,
        identity,
        CommonFlags(key, pq, hash_, days, issuer),
        preset,
        slug,
        no_encrypt_key,
        dry_run,
    )


def _issue_only(
    kind: CertRole,
    names: list[str] | None,
    flags: CommonFlags,
    preset: str | None,
    slug: str | None,
    no_encrypt_key: bool,
    dry_run: bool,
) -> None:
    ws = open_ws()
    try:
        request = LeafRequest(
            kind,
            names_or_prompt(names, "Names"),
            flags.as_flags(),
            preset,
            slug,
            not no_encrypt_key,
        )
        issue_leaf(ws, request, dry_run)
    finally:
        ws.close()


@leaf_app.command("sign-csr")
def sign_csr(
    csr: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    kind: Annotated[str, typer.Option("--kind", help="server | client")] = "server",
    days: DaysOpt = None,
    hash_: HashOpt = None,
    issuer: IssuerOpt = None,
    preset: PresetOpt = None,
    slug: SlugOpt = None,
    dry_run: DryRunOpt = False,
) -> None:
    """Sign an externally generated CSR (the private key never touches this tool)."""
    roles = {"server": CertRole.SERVER, "client": CertRole.CLIENT}
    if kind not in roles:
        raise InputError("--kind must be server or client")
    ws = open_ws()
    try:
        flags = CommonFlags(hash=hash_, days=days, issuer=issuer).as_flags()
        issue_leaf(ws, csr_request(csr.read_bytes(), roles[kind], flags, preset, slug), dry_run)
    finally:
        ws.close()
