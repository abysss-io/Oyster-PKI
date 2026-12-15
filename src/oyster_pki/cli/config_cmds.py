from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from oyster_pki.cli import render
from oyster_pki.cli.complete import complete_ca, complete_leaf, complete_preset
from oyster_pki.cli.context import (
    console,
    existing_passphrase,
    keyring,
    open_ws,
    p12_password,
    provider,
)
from oyster_pki.domain.constants import (
    DEFAULT_PASSWORD_LENGTH,
    DEFAULT_UNLOCK_TTL_SECONDS,
    HashAlgo,
    KeyAlgo,
    KeyProtection,
    P12Mode,
)
from oyster_pki.domain.util import parse_ttl_seconds
from oyster_pki.features.ca.service import use_issuer
from oyster_pki.features.config.config import WORKSPACE_KEYS, Value
from oyster_pki.features.export.bundles import (
    ca_bundle,
    client_bundle,
    export_der,
    export_pem,
    server_bundle,
)
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.session.unlock import lock, unlock
from oyster_pki.features.vault.container import Vault
from oyster_pki.features.vault.registry import vault_dir

preset_app = typer.Typer(help="Named option sets: save once, reuse with --preset.")
defaults_app = typer.Typer(help="Workspace defaults (asked once by init).")
export_app = typer.Typer(help="Export certificates in other formats.")


def unlock_cmd(
    ttl: Annotated[
        str, typer.Option("--ttl", help="e.g. 15m, 1h")
    ] = f"{DEFAULT_UNLOCK_TTL_SECONDS}",
    ca: Annotated[str | None, typer.Option("--ca", autocompletion=complete_ca)] = None,
) -> None:
    """Type the CA (and vault) passphrase once; later commands reuse it until the TTL expires."""
    ws = open_ws()
    try:
        seconds = parse_ttl_seconds(ttl)
        passphrase = existing_passphrase("CA passphrase")
        vaults = _unlock_vaults(ws, seconds)
        unlocked = unlock(ws, keyring(), passphrase, seconds, ca, vaults)
        if not unlocked:
            console.print("[red]The passphrase did not unlock any CA.[/]")
            raise typer.Exit(1)
        console.print(f"[green]✓[/] unlocked for {seconds // 60} min: {', '.join(unlocked)}")
    finally:
        ws.close()


def _unlock_vaults(ws: Workspace, seconds: int) -> dict[str, Vault]:
    names = {ws.db.key_vault(r.slug) for r in ws.cas() if r.key_protection == KeyProtection.VAULT}
    vaults: dict[str, Vault] = {}
    for name in sorted(names):
        vault, secret = Vault.open_session(vault_dir(ws.root, name), provider(), name)
        keyring().store(vault.slot, secret, seconds)
        vaults[name] = vault
    return vaults


def lock_cmd() -> None:
    """Forget cached passphrases now."""
    ws = open_ws()
    try:
        console.print(f"[green]✓[/] locked {', '.join(lock(ws, keyring())) or '(nothing cached)'}")
    finally:
        ws.close()


def use_cmd(ca: Annotated[str, typer.Argument(autocompletion=complete_ca)]) -> None:
    """Make a server- or client-issuing CA the default issuer."""
    ws = open_ws()
    try:
        console.print(f"[green]✓[/] {use_issuer(ws, ca)} = {ca}")
    finally:
        ws.close()


@preset_app.command("save")
def preset_save(
    name: str,
    key: Annotated[KeyAlgo | None, typer.Option("--key")] = None,
    hash_: Annotated[HashAlgo | None, typer.Option("--hash")] = None,
    days: Annotated[int | None, typer.Option("--days", min=1)] = None,
    p12: Annotated[P12Mode | None, typer.Option("--p12")] = None,
    issuer: Annotated[str | None, typer.Option("--issuer", autocompletion=complete_ca)] = None,
    org: Annotated[str | None, typer.Option("--org")] = None,
    ou: Annotated[str | None, typer.Option("--ou")] = None,
    country: Annotated[str | None, typer.Option("--country")] = None,
) -> None:
    """Save a preset, e.g. `oyster preset save laptop --key ec-p256 --days 365 --p12 legacy`."""
    raw: dict[str, Value | None] = {
        "key": key.value if key else None,
        "hash": hash_.value if hash_ else None,
        "days": days,
        "p12": p12.value if p12 else None,
        "issuer": issuer,
        "organization": org,
        "org_unit": ou,
        "country": country,
    }
    ws = open_ws()
    try:
        saved = ws.presets.save(name, {k: v for k, v in raw.items() if v is not None})
        console.print(f"[green]✓[/] preset {name}: {saved}")
    finally:
        ws.close()


@preset_app.command("list")
def preset_list() -> None:
    """List presets."""
    ws = open_ws()
    try:
        for name, values in ws.presets.all().items():
            console.print(f"[bold]{name}[/]  {values}")
    finally:
        ws.close()


@preset_app.command("delete")
def preset_delete(name: Annotated[str, typer.Argument(autocompletion=complete_preset)]) -> None:
    """Delete a preset."""
    ws = open_ws()
    try:
        ws.presets.delete(name)
        console.print(f"[green]✓[/] deleted {name}")
    finally:
        ws.close()


@defaults_app.command("show")
def defaults_show() -> None:
    """Show workspace defaults."""
    ws = open_ws()
    try:
        values = ws.config.values()
        for key in WORKSPACE_KEYS:
            console.print(f"{key:<15} {values.get(key, '[dim]-[/]')}")
    finally:
        ws.close()


@defaults_app.command("set")
def defaults_set(key: str, value: str) -> None:
    """Set a workspace default, e.g. `oyster defaults set client_days 365`."""
    ws = open_ws()
    try:
        console.print(f"[green]✓[/] {key} = {ws.config.set(key, value)}")
    finally:
        ws.close()


@defaults_app.command("unset")
def defaults_unset(key: str) -> None:
    """Remove a workspace default."""
    ws = open_ws()
    try:
        ws.config.unset(key)
        console.print(f"[green]✓[/] {key} removed")
    finally:
        ws.close()


@export_app.command("pem")
def export_pem_cmd(
    slug: str, fullchain: Annotated[bool, typer.Option("--fullchain")] = False
) -> None:
    """Export the certificate (or full chain) as PEM."""
    ws = open_ws()
    try:
        console.print(f"[green]✓[/] {export_pem(ws, slug, fullchain)}")
    finally:
        ws.close()


@export_app.command("der")
def export_der_cmd(slug: str) -> None:
    """Export the certificate as DER."""
    ws = open_ws()
    try:
        console.print(f"[green]✓[/] {export_der(ws, slug)}")
    finally:
        ws.close()


@export_app.command("ca-bundle")
def export_bundle_cmd(
    ca: Annotated[str, typer.Argument(autocompletion=complete_ca)],
    out: Annotated[Path | None, typer.Option("--out")] = None,
) -> None:
    """Export a CA chain bundle (for ssl_client_certificate or trust stores)."""
    ws = open_ws()
    try:
        console.print(f"[green]✓[/] {ca_bundle(ws, ca, out)}")
    finally:
        ws.close()


@export_app.command("p12")
def export_p12_cmd(
    slug: Annotated[str, typer.Argument(autocompletion=complete_leaf)],
    p12: Annotated[P12Mode, typer.Option("--p12")] = P12Mode.MODERN,
    password_prompt: Annotated[bool, typer.Option("--password-prompt")] = False,
) -> None:
    """Re-export a client bundle with a new password."""
    ws = open_ws()
    try:
        password, generated = p12_password(password_prompt, DEFAULT_PASSWORD_LENGTH)
        render.export_result(client_bundle(ws, slug, provider(), p12, password), generated)
    finally:
        ws.close()


@export_app.command("server")
def export_server_cmd(
    slug: Annotated[str, typer.Argument(autocompletion=complete_leaf)],
    pq_kex: Annotated[bool, typer.Option("--pq-kex")] = False,
) -> None:
    """Re-export a server deploy folder."""
    ws = open_ws()
    try:
        render.export_result(server_bundle(ws, slug, provider(), None, pq_kex), False)
    finally:
        ws.close()
