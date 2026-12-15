from __future__ import annotations

import getpass
import os
import sys
from dataclasses import dataclass
from pathlib import Path

import typer
from rich.console import Console

from oyster_pki.cli.factor_prompt import ask_factors
from oyster_pki.domain.constants import (
    DEFAULT_VAULT,
    ENV_ISSUER_PASSPHRASE,
    ENV_P12_PASSWORD,
    ENV_PASSPHRASE,
    ENV_VAULT_PASSPHRASE,
)
from oyster_pki.domain.errors import InputError
from oyster_pki.domain.util import check_new_passphrase, check_p12_password, generate_password
from oyster_pki.features.inventory.workspace import Workspace, default_store_path
from oyster_pki.features.session.keyring import KernelKeyring
from oyster_pki.features.session.provider import SessionPassphrases

console = Console(highlight=False)
err_console = Console(stderr=True, highlight=False, soft_wrap=True)


@dataclass
class State:
    store: Path | None = None
    assume_yes: bool = False
    passphrases: SessionPassphrases | None = None
    vault: str = DEFAULT_VAULT

    @property
    def root(self) -> Path:
        return self.store or default_store_path()


state = State()


def interactive() -> bool:
    return not state.assume_yes and sys.stdin.isatty()


def open_ws() -> Workspace:
    return Workspace.open(state.root)


def keyring() -> KernelKeyring:
    return KernelKeyring(state.root)


def provider() -> SessionPassphrases:
    if state.passphrases is None:
        tty = sys.stdin.isatty()
        state.passphrases = SessionPassphrases(
            keyring(),
            _getpass if tty else None,
            lambda: err_console.print("[red]Wrong passphrase[/]"),
            ask_factors if tty else None,
        )
    return state.passphrases


def _getpass(label: str) -> str:
    return getpass.getpass(label)


def require(value: str | None, flag: str, question: str) -> str:
    if value:
        return value
    if interactive():
        answer: str = typer.prompt(question)
        return answer
    raise InputError(f"Missing value: pass {flag}")


def ask(question: str, default: str | None) -> str | None:
    if not interactive():
        return default
    answer: str = typer.prompt(question, default=default or "", show_default=bool(default))
    return answer or None


def confirm(question: str) -> bool:
    if not interactive():
        return True
    return bool(typer.confirm(question, default=True))


def new_passphrase(label: str) -> bytes:
    env = os.environ.get(ENV_PASSPHRASE)
    if env:
        return check_new_passphrase(env)
    if not sys.stdin.isatty():
        raise InputError(f"Set {ENV_PASSPHRASE} to provide the {label} non-interactively")
    first = getpass.getpass(f"New {label}: ")
    check_new_passphrase(first)
    if getpass.getpass(f"Repeat {label}: ") != first:
        raise InputError("Passphrases do not match")
    return first.encode()


def new_vault_passphrase(fallback: bytes | None) -> bytes:
    """Env var, then a prompt; Enter (or no terminal) reuses `fallback` when given."""
    env = os.environ.get(ENV_VAULT_PASSPHRASE)
    if env:
        return check_new_passphrase(env)
    if not sys.stdin.isatty():
        if fallback is None:
            raise InputError(f"Set {ENV_VAULT_PASSPHRASE} to create the vault non-interactively")
        return fallback
    hint = " (Enter = same as CA passphrase)" if fallback else ""
    first = getpass.getpass(f"New vault passphrase{hint}: ")
    if not first and fallback:
        return fallback
    check_new_passphrase(first)
    if getpass.getpass("Repeat vault passphrase: ") != first:
        raise InputError("Passphrases do not match")
    return first.encode()


def existing_passphrase(label: str, env_name: str = ENV_ISSUER_PASSPHRASE) -> bytes:
    env = os.environ.get(env_name)
    if env:
        return env.encode()
    if not sys.stdin.isatty():
        raise InputError(f"Set {env_name} to provide the {label} non-interactively")
    return getpass.getpass(f"Enter {label}: ").encode()


def p12_password(prompt_user: bool, length: int) -> tuple[str, bool]:
    env = os.environ.get(ENV_P12_PASSWORD)
    if env:
        return env, False
    if prompt_user:
        if not sys.stdin.isatty():
            raise InputError(f"Set {ENV_P12_PASSWORD} to provide the bundle password")
        first = check_p12_password(getpass.getpass("Bundle password: "))
        if getpass.getpass("Repeat bundle password: ") != first:
            raise InputError("Passwords do not match")
        return first, False
    return generate_password(length), True
