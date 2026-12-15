from __future__ import annotations

import getpass
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Annotated

import typer

from oyster_pki.cli.context import console, keyring, open_ws, provider, state
from oyster_pki.domain.constants import MIN_PASSPHRASE_LENGTH
from oyster_pki.domain.errors import InputError
from oyster_pki.features.vault import protection
from oyster_pki.features.vault.ca_keys import open_vault
from oyster_pki.features.vault.container import Vault

key_file_app = typer.Typer(help="Require a key file (something you have) to unlock the vault.")
totp_app = typer.Typer(help="Require a code from an authenticator app to unlock the vault.")


def _require_terminal(what: str) -> None:
    if not sys.stdin.isatty():
        raise InputError(f"{what} needs an interactive terminal")


def _change(action: str, detail: str, change: Callable[[Vault], object]) -> None:
    ws = open_ws()
    try:
        vault = open_vault(ws, provider(), state.vault)
        change(vault)
        keyring().remove(vault.slot)
        provider().forget(vault.slot)
        ws.db.audit(action, None, f"{vault.name}: {detail}")
    finally:
        ws.close()


def _custodian_passphrase(name: str) -> str:
    first = getpass.getpass(f"New passphrase for {name} (min {MIN_PASSPHRASE_LENGTH}): ")
    if getpass.getpass(f"Repeat passphrase for {name}: ") != first:
        raise InputError(f"Passphrases for {name} do not match")
    return first


def split_cmd(
    custodian: Annotated[
        list[str], typer.Option("--custodian", "-c", help="Custodian name (repeat, 2-16).")
    ],
    threshold: Annotated[
        int, typer.Option("--threshold", "-t", help="How many custodians must unlock together.")
    ],
) -> None:
    """Split the vault passphrase: any THRESHOLD of the custodians unlock it together."""
    _require_terminal("Splitting the vault passphrase")
    pairs = [(name, _custodian_passphrase(name)) for name in custodian]
    protection.check_custodians(pairs, threshold)
    detail = f"{threshold} of {len(pairs)} custodians"
    _change("vault-split", detail, lambda vault: protection.set_split(vault, pairs, threshold))
    console.print(f"[green]✓[/] vault now needs {detail}: {', '.join(custodian)}")


@key_file_app.command("add")
def key_file_add(
    target: Annotated[Path, typer.Argument(help="New key file, e.g. /media/usb/oyster.oysterkey")],
) -> None:
    """Create a key file and require it from now on (keep it off this machine)."""
    root = state.root
    destination = target.expanduser()
    _change(
        "vault-key-file",
        "added",
        lambda vault: protection.add_key_file(vault, destination, root),
    )
    console.print(
        f"[green]✓[/] key file written to {destination}; back it up, it cannot be rebuilt"
    )
    console.print("  Set OYSTER_VAULT_KEY_FILE to its path to skip the prompt.")


@key_file_app.command("remove")
def key_file_remove() -> None:
    """Stop requiring the key file."""
    _change("vault-key-file", "removed", protection.remove_key_file)
    console.print("[green]✓[/] the vault no longer needs a key file")


@totp_app.command("enable")
def totp_enable() -> None:
    """Pair an authenticator app (TOTP) and print one-time recovery codes."""
    _require_terminal("Pairing an authenticator")
    enrollment = protection.begin_totp(f"{state.root.name}/{state.vault}")
    console.print("Add this key to your authenticator app (time-based, 6 digits, 30 s):")
    console.print(f"  [bold]{enrollment.secret}[/]\n  {enrollment.uri}")
    code = typer.prompt("Code shown by the app")
    codes: list[str] = []

    def change(vault: Vault) -> None:
        codes.extend(
            protection.enable_totp(vault, enrollment.secret, code, time.time()).recovery_codes
        )

    _change("vault-totp", "enabled", change)
    console.print("[green]✓[/] authenticator required. Recovery codes (each works once):")
    for item in codes:
        console.print(f"  {item}")


@totp_app.command("disable")
def totp_disable() -> None:
    """Stop requiring an authenticator code (asks for a current code)."""
    code = typer.prompt("Authenticator or recovery code")
    _change(
        "vault-totp",
        "disabled",
        lambda vault: protection.disable_totp(vault, code, time.time()),
    )
    console.print("[green]✓[/] the vault no longer needs an authenticator code")
