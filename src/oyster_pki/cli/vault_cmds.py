from __future__ import annotations

import getpass
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.table import Table

from oyster_pki.cli import vault_protect_cmds
from oyster_pki.cli.complete import complete_ca
from oyster_pki.cli.context import (
    confirm,
    console,
    keyring,
    new_vault_passphrase,
    open_ws,
    provider,
)
from oyster_pki.domain.constants import (
    DEFAULT_UNLOCK_TTL_SECONDS,
    VAULT_SLOT,
    KeyProtection,
)
from oyster_pki.domain.errors import InputError, UnsupportedError, VaultIntegrityError
from oyster_pki.domain.util import parse_ttl_seconds
from oyster_pki.domain.vault_protect import policy_of
from oyster_pki.facade.describe import protection_lines
from oyster_pki.features.vault.ca_keys import (
    create_workspace_vault,
    open_vault,
    seal_ca,
    seal_roots,
    unseal_ca,
)
from oyster_pki.features.vault.container import Vault, vault_path
from oyster_pki.features.vault.files import extract, put_file, put_secret, remove_entry
from oyster_pki.features.vault.protection import set_passphrase

vault_app = typer.Typer(
    help="Encrypted vault for root CA keys, bundles, password sheets and other secrets."
)


@vault_app.command("init")
def init_cmd(
    seal_root: Annotated[
        bool, typer.Option("--seal-roots/--no-seal-roots", help="Seal root CA keys right away.")
    ] = True,
) -> None:
    """Create the workspace vault (oyster init already does this)."""
    ws = open_ws()
    try:
        vault, sealed = create_workspace_vault(ws, new_vault_passphrase(None), seal_root)
        console.print(f"[green]✓[/] vault created at {vault.path}")
        _report_sealed(sealed)
    finally:
        ws.close()


@vault_app.command("status")
def status_cmd() -> None:
    """Show where the vault is and which CA keys are sealed (no passphrase needed)."""
    ws = open_ws()
    try:
        path = vault_path(ws.root)
        if not Vault.exists(path):
            console.print("No vault yet. Create one with [bold]oyster vault init[/].")
            raise typer.Exit(1)
        header = Vault.read_header(path)
        console.print(f"vault      {path}\ncreated    {header.created_at}")
        console.print("cipher     AES-256-GCM · key wrap scrypt (+ HKDF-SHA256 with factors)")
        for caption, value in protection_lines(policy_of(header)):
            console.print(f"{caption:<10} {value}")
        sealed = [r.slug for r in ws.cas() if r.key_protection == KeyProtection.VAULT]
        console.print(f"sealed CAs {', '.join(sealed) or '(none)'}")
    finally:
        ws.close()


@vault_app.command("list")
def list_cmd() -> None:
    """List vault entries."""
    ws = open_ws()
    try:
        table = Table("name", "kind", "size", "added", "origin")
        for name, entry in sorted(open_vault(ws, provider()).entries().items()):
            origin = entry.origin or ""
            table.add_row(name, entry.kind.value, str(entry.size), entry.created_at[:10], origin)
        console.print(table)
    finally:
        ws.close()


@vault_app.command("put")
def put_cmd(
    source: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    name: Annotated[
        str | None, typer.Option("--name", help="Entry name (default: file name).")
    ] = None,
    wipe: Annotated[
        bool, typer.Option("--shred", help="Overwrite and delete the original after sealing.")
    ] = False,
) -> None:
    """Encrypt a file into the vault (e.g. a .p12 bundle or passwords.csv)."""
    ws = open_ws()
    try:
        entry_name, entry = put_file(open_vault(ws, provider()), source, name, wipe)
        ws.db.audit("vault-put", None, entry_name)
        removed = " · original shredded" if wipe else ""
        console.print(f"[green]✓[/] sealed {entry_name} ({entry.size} bytes){removed}")
    finally:
        ws.close()


@vault_app.command("put-secret")
def put_secret_cmd(name: str) -> None:
    """Store a text secret (prompted, or read from stdin when piped)."""
    secret = _read_secret()
    ws = open_ws()
    try:
        put_secret(open_vault(ws, provider()), name, secret)
        ws.db.audit("vault-put", None, name)
        console.print(f"[green]✓[/] sealed secret {name}")
    finally:
        ws.close()


def _read_secret() -> str:
    if not sys.stdin.isatty():
        return sys.stdin.read().rstrip("\n")
    first = getpass.getpass("Secret: ")
    if getpass.getpass("Repeat secret: ") != first:
        raise InputError("Secrets do not match")
    return first


@vault_app.command("get")
def get_cmd(
    name: str,
    to: Annotated[Path | None, typer.Option("--to", help="File or directory (mode 0600).")] = None,
    stdout: Annotated[bool, typer.Option("--stdout", help="Write to stdout instead.")] = False,
    force: Annotated[bool, typer.Option("--force", help="Overwrite an existing file.")] = False,
) -> None:
    """Decrypt an entry to a 0600 file (or stdout for piping)."""
    if stdout == (to is not None):
        raise InputError("Choose exactly one of --to PATH or --stdout")
    ws = open_ws()
    try:
        vault = open_vault(ws, provider())
        if to is not None:
            console.print(f"[green]✓[/] wrote {extract(vault, name, to.expanduser(), force)}")
        else:
            sys.stdout.buffer.write(vault.get(name))
            sys.stdout.buffer.flush()
        ws.db.audit("vault-get", None, name)
    finally:
        ws.close()


@vault_app.command("rm")
def rm_cmd(name: str) -> None:
    """Delete an entry (its ciphertext is overwritten)."""
    ws = open_ws()
    try:
        if not confirm(f"Delete {name} from the vault?"):
            raise typer.Exit(1)
        remove_entry(open_vault(ws, provider()), name)
        ws.db.audit("vault-rm", None, name)
        console.print(f"[green]✓[/] removed {name}")
    finally:
        ws.close()


@vault_app.command("seal")
def seal_cmd(
    slugs: Annotated[list[str] | None, typer.Argument(autocompletion=complete_ca)] = None,
    roots: Annotated[bool, typer.Option("--roots", help="Seal every root CA key.")] = False,
) -> None:
    """Move CA private keys from the store into the vault."""
    if bool(slugs) == roots:
        raise InputError("Name the CAs to seal, or pass --roots")
    ws = open_ws()
    try:
        vault = open_vault(ws, provider())
        if roots:
            _report_sealed(seal_roots(ws, vault))
            return
        for slug in slugs or []:
            seal_ca(ws, vault, slug)
        _report_sealed(slugs or [])
    finally:
        ws.close()


@vault_app.command("unseal")
def unseal_cmd(slug: Annotated[str, typer.Argument(autocompletion=complete_ca)]) -> None:
    """Restore a sealed CA key to the store as an encrypted key.pem."""
    ws = open_ws()
    try:
        path = unseal_ca(ws, open_vault(ws, provider()), slug)
        console.print(f"[green]✓[/] key of {slug} restored to {path}")
    finally:
        ws.close()


@vault_app.command("passwd")
def passwd_cmd() -> None:
    """Set a new single vault passphrase (also ends a custodian split; key file and code stay)."""
    ws = open_ws()
    try:
        vault = open_vault(ws, provider())
        set_passphrase(vault, new_vault_passphrase(None).decode())
        keyring().remove(VAULT_SLOT)
        ws.db.audit("vault-passwd", None, str(vault.path))
        console.print("[green]✓[/] vault passphrase changed")
    finally:
        ws.close()


@vault_app.command("check")
def check_cmd() -> None:
    """Decrypt and checksum every entry; report tampering or missing objects."""
    ws = open_ws()
    try:
        vault = open_vault(ws, provider())
        problems = vault.check()
        for problem in problems:
            console.print(f"[red]✗[/] {problem}")
        if problems:
            raise VaultIntegrityError(f"{len(problems)} vault problem(s)")
        console.print(f"[green]✓[/] {len(vault.entries())} entries intact")
    finally:
        ws.close()


@vault_app.command("unlock")
def unlock_cmd(
    ttl: Annotated[str, typer.Option("--ttl", help="e.g. 15m, 1h")] = (
        f"{DEFAULT_UNLOCK_TTL_SECONDS}"
    ),
) -> None:
    """Unlock the vault once (all its factors) and cache the session until the TTL expires."""
    ws = open_ws()
    try:
        ring = keyring()
        if not ring.available:
            raise UnsupportedError("Kernel keyring unavailable; use OYSTER_VAULT_PASSPHRASE")
        seconds = parse_ttl_seconds(ttl)
        _, secret = Vault.open_session(vault_path(ws.root), provider())
        ring.store(VAULT_SLOT, secret, seconds)
        ws.db.audit("vault-unlock", None, f"ttl={seconds}s")
        console.print(f"[green]✓[/] vault unlocked for {seconds // 60} min (oyster lock to forget)")
    finally:
        ws.close()


def _report_sealed(slugs: list[str]) -> None:
    if slugs:
        console.print(f"[green]✓[/] sealed in the vault: {', '.join(slugs)}")


vault_app.command("split")(vault_protect_cmds.split_cmd)
vault_app.add_typer(vault_protect_cmds.key_file_app, name="key-file")
vault_app.add_typer(vault_protect_cmds.totp_app, name="totp")
