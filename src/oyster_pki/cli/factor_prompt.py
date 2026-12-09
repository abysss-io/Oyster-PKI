from __future__ import annotations

import getpass
import os
from pathlib import Path

import typer

from oyster_pki.domain.constants import ENV_VAULT_KEY_FILE
from oyster_pki.domain.factors import Credentials, UnlockPolicy
from oyster_pki.features.vault.protection import read_key_file


def ask_factors(policy: UnlockPolicy, problem: str) -> Credentials | None:
    if problem:
        typer.secho(problem, fg=typer.colors.RED, err=True)
    passphrase = None if policy.split else getpass.getpass("Enter vault passphrase: ").encode()
    return Credentials(
        passphrase=passphrase,
        custodians=_custodians(policy) if policy.split else {},
        key_file=_key_file() if policy.key_file_id else None,
        code=typer.prompt("Authenticator or recovery code") if policy.totp else None,
    )


def _custodians(policy: UnlockPolicy) -> dict[str, bytes]:
    names = ", ".join(policy.custodians)
    typer.echo(f"{policy.threshold} of these custodians unlock the vault: {names}")
    collected: dict[str, bytes] = {}
    while len(collected) < policy.threshold:
        name = typer.prompt(f"Custodian {len(collected) + 1} of {policy.threshold}").strip()
        if name.casefold() not in {c.casefold() for c in policy.custodians}:
            typer.secho(f"Unknown custodian {name!r}", fg=typer.colors.RED, err=True)
            continue
        collected[name] = getpass.getpass(f"Passphrase of {name}: ").encode()
    return collected


def _key_file() -> bytes:
    configured = os.environ.get(ENV_VAULT_KEY_FILE)
    path = configured or typer.prompt("Path to the vault key file")
    return read_key_file(Path(path).expanduser())
