from __future__ import annotations

from datetime import date
from typing import Annotated

import typer
from rich.markup import escape
from rich.table import Table

from oyster_pki.cli.context import console, err_console, open_ws, provider, state
from oyster_pki.domain.constants import DEFAULT_PASSWORD_LENGTH
from oyster_pki.domain.passwords import GeneratorOptions, estimate, generate
from oyster_pki.features.vault import records
from oyster_pki.features.vault.ca_keys import open_vault

JOURNAL_DEFAULT_LIMIT = 50


def search_cmd(
    query: Annotated[str, typer.Argument(help="Words matched in name, username, URL and tags.")],
) -> None:
    """Find entries; every word must match."""
    ws = open_ws()
    try:
        entries = open_vault(ws, provider(), state.vault).entries()
        table = Table("name", "kind", "username", "url", "tags")
        for name in records.search(entries, query):
            entry = entries[name]
            info = entry.info
            row = (info.username, info.url, ", ".join(info.tags)) if info else ("", "", "")
            table.add_row(escape(name), entry.kind.value, *(escape(v) for v in row))
        console.print(table)
    finally:
        ws.close()


def log_cmd(
    limit: Annotated[int, typer.Option("--limit", "-n", min=1)] = JOURNAL_DEFAULT_LIMIT,
) -> None:
    """Show the vault's encrypted change journal (newest first)."""
    ws = open_ws()
    try:
        events = open_vault(ws, provider(), state.vault).journal().events
        table = Table("when", "action", "entry", "detail")
        for event in list(reversed(events))[:limit]:
            table.add_row(event.at, event.action.value, escape(event.entry), escape(event.detail))
        console.print(table)
    finally:
        ws.close()


def generate_cmd(
    length: Annotated[int, typer.Option("--length", "-l")] = DEFAULT_PASSWORD_LENGTH,
    no_symbols: Annotated[bool, typer.Option("--no-symbols")] = False,
    no_digits: Annotated[bool, typer.Option("--no-digits")] = False,
    allow_ambiguous: Annotated[
        bool, typer.Option("--allow-ambiguous", help="Allow look-alikes such as l, 1, O, 0.")
    ] = False,
) -> None:
    """Generate a strong random password (nothing is stored)."""
    options = GeneratorOptions(
        length=length,
        digits=not no_digits,
        symbols=not no_symbols,
        avoid_ambiguous=not allow_ambiguous,
    )
    password = generate(options)
    strength = estimate(password)
    typer.echo(password)
    err_console.print(f"[dim]{strength.bits:.0f} bits · {strength.level.value}[/]")


def expired_cmd() -> None:
    """List records whose expiry date has passed."""
    ws = open_ws()
    try:
        entries = open_vault(ws, provider(), state.vault).entries()
        names = records.expired(entries, date.today())
        for name in names:
            console.print(escape(name))
        if not names:
            console.print("no expired records")
    finally:
        ws.close()
