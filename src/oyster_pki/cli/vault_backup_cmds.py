from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.markup import escape

from oyster_pki.cli.context import console, open_ws, state
from oyster_pki.domain.vault_backup import BACKUP_AUDIT_ACTION, RESTORE_AUDIT_ACTION
from oyster_pki.features.vault.backup import BackupInfo, backup_vault, read_backup, restore_vault

_BYTES_PER_KIB = 1024


def _describe(info: BackupInfo) -> str:
    manifest = info.manifest
    files = len(manifest.files)
    size = info.size // _BYTES_PER_KIB
    name = escape(manifest.vault)
    return f"vault {name}, {files} encrypted files, {size} KiB, {manifest.created_at}"


def backup_cmd(
    dest: Annotated[Path, typer.Argument(help="Folder (a dated file is created) or a .tar file.")],
) -> None:
    """Copy the vault, still encrypted, into one file; no passphrase needed."""
    ws = open_ws()
    try:
        info = backup_vault(ws.root, state.vault, dest)
        ws.db.audit(BACKUP_AUDIT_ACTION, None, state.vault)
        console.print(f"[green]✓[/] {escape(str(info.path))}", soft_wrap=True)
        console.print(f"  {_describe(info)}")
        console.print("  It opens only with this vault's passphrase and unlock factors.")
    finally:
        ws.close()


def verify_backup_cmd(path: Path) -> None:
    """Check a vault backup's layout and checksums without restoring it."""
    info = read_backup(path)
    console.print(f"[green]✓[/] intact: {_describe(info)}")


def restore_cmd(
    path: Path,
    name: Annotated[
        str | None, typer.Option("--as", help="Restore under another vault name.")
    ] = None,
) -> None:
    """Restore a vault backup as a new vault (never overwrites an existing one)."""
    ws = open_ws()
    try:
        info = restore_vault(ws.root, path, name)
        target = name or info.manifest.vault
        ws.db.audit(RESTORE_AUDIT_ACTION, None, target)
        console.print(
            f"[green]✓[/] vault {escape(target)} restored from {escape(str(path))}", soft_wrap=True
        )
        console.print(f"  Check it with: oyster vault -V {escape(target)} check")
    finally:
        ws.close()
