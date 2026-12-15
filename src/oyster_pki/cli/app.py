from __future__ import annotations

import io
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.markup import escape

from oyster_pki import __version__, brand
from oyster_pki.cli import (
    analyse_cmds,
    ca_cmds,
    config_cmds,
    info_cmds,
    leaf_advanced,
    leaf_cmds,
    lifecycle_cmds,
    note_cmds,
    vault_cmds,
    vaults_cmds,
)
from oyster_pki.cli.context import err_console, state
from oyster_pki.domain.constants import ENV_STORE, EXIT_ERROR
from oyster_pki.domain.errors import OysterError, UnsupportedError

app = typer.Typer(
    name="oyster",
    help=f"{brand.NAME}: {brand.TAGLINE}.\n\n{brand.SUMMARY}\n\n{brand.BYLINE}",
    no_args_is_help=True,
    rich_markup_mode="rich",
)


@app.callback()
def _root(
    store: Annotated[
        Path | None, typer.Option("--store", envvar=ENV_STORE, help="Workspace directory.")
    ] = None,
    yes: Annotated[
        bool, typer.Option("--yes", "-y", help="Never prompt; accept defaults.")
    ] = False,
    _show_version: Annotated[
        bool,
        typer.Option("--version", callback=_version, is_eager=True, help="Show the version."),
    ] = False,
) -> None:
    state.store = store.expanduser() if store else None
    state.assume_yes = yes


def _tui() -> None:
    """Open the interactive terminal UI."""
    from oyster_pki.tui.app import run_tui

    run_tui(state.root)


def _gui() -> None:
    """Open the desktop app (needs the gui extra: pip install 'oyster-pki[gui]')."""
    try:
        from oyster_pki.gui.app import run_gui
    except ImportError as exc:
        raise UnsupportedError(
            "The desktop app needs PySide6: pip install 'oyster-pki[gui]' (or use oyster tui)"
        ) from exc
    raise typer.Exit(run_gui(state.root))


def _version(value: bool) -> None:
    if value:
        typer.echo(f"oyster {__version__}")
        raise typer.Exit()


_EVERYDAY = "Everyday"
_MANAGE = "Manage"
_ADVANCED = "Advanced"

app.command("init", rich_help_panel=_EVERYDAY)(ca_cmds.init)
app.command("server", rich_help_panel=_EVERYDAY)(leaf_cmds.server)
app.command("client", rich_help_panel=_EVERYDAY)(leaf_cmds.client)
app.command("list", rich_help_panel=_EVERYDAY)(lifecycle_cmds.list_cmd)
app.command("expiry", rich_help_panel=_EVERYDAY)(lifecycle_cmds.expiry)
app.command("renew", rich_help_panel=_EVERYDAY)(lifecycle_cmds.renew_cmd)
app.command("revoke", rich_help_panel=_EVERYDAY)(lifecycle_cmds.revoke_cmd)
app.command("unlock", rich_help_panel=_EVERYDAY)(config_cmds.unlock_cmd)
app.command("tui", rich_help_panel=_EVERYDAY)(_tui)
app.command("gui", rich_help_panel=_EVERYDAY)(_gui)
app.command("show", rich_help_panel=_MANAGE)(lifecycle_cmds.show)
app.command("note", rich_help_panel=_MANAGE)(note_cmds.note_cmd)
app.command("verify", rich_help_panel=_MANAGE)(lifecycle_cmds.verify_cmd)
app.command("lock", rich_help_panel=_MANAGE)(config_cmds.lock_cmd)
app.command("use", rich_help_panel=_MANAGE)(config_cmds.use_cmd)
app.command("doctor", rich_help_panel=_MANAGE)(lifecycle_cmds.doctor_cmd)
app.command("audit", rich_help_panel=_MANAGE)(lifecycle_cmds.audit_cmd)
app.command("algorithms", rich_help_panel=_MANAGE)(info_cmds.algorithms_cmd)
app.add_typer(vault_cmds.vault_app, name="vault", rich_help_panel=_EVERYDAY)
app.add_typer(vaults_cmds.vaults_app, name="vaults", rich_help_panel=_EVERYDAY)
app.add_typer(analyse_cmds.analyse_app, name="analyse", rich_help_panel=_EVERYDAY)
app.add_typer(config_cmds.preset_app, name="preset", rich_help_panel=_MANAGE)
app.add_typer(config_cmds.defaults_app, name="defaults", rich_help_panel=_MANAGE)
app.add_typer(ca_cmds.ca_app, name="ca", rich_help_panel=_ADVANCED)
app.add_typer(leaf_advanced.leaf_app, name="leaf", rich_help_panel=_ADVANCED)
app.add_typer(config_cmds.export_app, name="export", rich_help_panel=_ADVANCED)
app.add_typer(lifecycle_cmds.crl_app, name="crl", rich_help_panel=_ADVANCED)


def run(argv: Sequence[str] | None = None) -> int:
    command = typer.main.get_command(app)
    try:
        result = command.main(
            args=list(argv) if argv is not None else None,
            prog_name="oyster",
            standalone_mode=False,
        )
    except (OysterError, ValidationError, typer.TyperException) as exc:
        return _report(exc)
    finally:
        state.passphrases = None
        state.store = None
        state.assume_yes = False
    return result if isinstance(result, int) else 0


def _report(exc: Exception) -> int:
    if isinstance(exc, typer.Abort):
        err_console.print("aborted")
        return EXIT_ERROR
    if isinstance(exc, ValidationError):
        err_console.print(f"[red]error:[/] {escape(_validation_message(exc))}")
        return EXIT_ERROR
    show = getattr(exc, "show", None)
    if isinstance(exc, typer.TyperException) and callable(show):
        show()
        return int(getattr(exc, "exit_code", EXIT_ERROR))
    err_console.print(f"[red]error:[/] {escape(str(exc))}")
    return EXIT_ERROR


def _validation_message(exc: ValidationError) -> str:
    first = exc.errors()[0]
    location = ".".join(str(p) for p in first.get("loc", ()))
    message = str(first.get("msg", "invalid value")).removeprefix("Value error, ")
    return f"{location}: {message}" if location else message


def main() -> None:
    _utf8_streams()
    sys.exit(run())


def _utf8_streams() -> None:
    # Redirected output on Windows defaults to the ANSI code page, which can't encode ✓ or →.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper) and stream.encoding.lower() != "utf-8":
            stream.reconfigure(encoding="utf-8", errors="replace")
