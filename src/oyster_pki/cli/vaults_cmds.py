from __future__ import annotations

from typing import Annotated

import typer
from rich.table import Table

from oyster_pki.cli.context import (
    confirm,
    console,
    keyring,
    new_vault_passphrase,
    open_ws,
    provider,
)
from oyster_pki.domain.constants import KeyProtection
from oyster_pki.domain.errors import NotFoundError
from oyster_pki.domain.vault_names import check_vault_name
from oyster_pki.facade.describe import protection_lines
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.vault.registry import (
    create_vault,
    destroy_vault,
    open_vault_named,
    vault_info,
    vault_names,
)

vaults_app = typer.Typer(
    help="Several vaults per workspace, each with its own passphrase and unlock factors."
)


def _sealed(ws: Workspace, name: str) -> list[str]:
    return [
        r.slug
        for r in ws.cas()
        if r.key_protection == KeyProtection.VAULT and ws.db.key_vault(r.slug) == name
    ]


@vaults_app.command("list")
def list_cmd() -> None:
    """List the vaults of this workspace (no passphrase needed)."""
    ws = open_ws()
    try:
        table = Table("vault", "created", "unlock", "key file", "2FA", "sealed CA keys")
        for name in vault_names(ws.root):
            info = vault_info(ws.root, name)
            lines = dict(protection_lines(info.policy))
            sealed = ", ".join(_sealed(ws, name)) or "-"
            table.add_row(
                name,
                info.created_at[:10],
                lines["unlock"],
                lines["key file"],
                lines["2FA code"],
                sealed,
            )
        console.print(table)
    finally:
        ws.close()


@vaults_app.command("create")
def create_cmd(name: Annotated[str, typer.Argument(help="Vault name: a-z, 0-9 and '-'.")]) -> None:
    """Create a new, independent vault (e.g. one per root CA, or one for passwords)."""
    ws = open_ws()
    try:
        vault = create_vault(ws.root, check_vault_name(name), new_vault_passphrase(None))
        ws.db.audit("vault-init", None, str(vault.path))
        console.print(f"[green]✓[/] vault {name} created at {vault.path}")
        console.print(f"  Use it with: oyster vault --vault {name} …")
    finally:
        ws.close()


@vaults_app.command("delete")
def delete_cmd(name: str) -> None:
    """Shred a vault and everything in it (it must hold no CA keys)."""
    ws = open_ws()
    try:
        if name not in vault_names(ws.root):
            raise NotFoundError(f"No vault named {name!r}")
        if not confirm(f"Shred vault {name} and every entry in it? This cannot be undone."):
            raise typer.Exit(1)
        vault = open_vault_named(ws.root, name, provider())
        destroy_vault(vault)
        keyring().remove(vault.slot)
        ws.db.audit("vault-delete", None, name)
        console.print(f"[green]✓[/] vault {name} shredded")
    finally:
        ws.close()
