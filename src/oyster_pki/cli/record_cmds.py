from __future__ import annotations

import getpass
import sys
import time
from datetime import date
from pathlib import Path
from typing import Annotated

import typer
from rich.markup import escape
from rich.table import Table

from oyster_pki.cli.context import console, open_ws, provider, state
from oyster_pki.domain.constants import DEFAULT_PASSWORD_LENGTH
from oyster_pki.domain.errors import InputError
from oyster_pki.domain.passwords import GeneratorOptions, estimate, generate
from oyster_pki.domain.records import CustomField, Record, otp_now, parse_otp
from oyster_pki.features.inventory.store import write_secret
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.vault import records
from oyster_pki.features.vault.ca_keys import open_vault
from oyster_pki.features.vault.container import Vault

record_app = typer.Typer(
    help="Password-manager records: username, password, URL, notes, tags, fields, OTP, files."
)
MASK = "••••••••"
FIELD_SEPARATOR = "="

UserOpt = Annotated[str | None, typer.Option("--username", "-u")]
UrlOpt = Annotated[str | None, typer.Option("--url")]
NotesOpt = Annotated[str | None, typer.Option("--notes", help="Free text notes.")]
TagOpt = Annotated[list[str] | None, typer.Option("--tag", "-t", help="Tag (repeatable).")]
FieldOpt = Annotated[
    list[str] | None, typer.Option("--field", help="Custom field NAME=VALUE (repeatable).")
]
SecretFieldOpt = Annotated[
    list[str] | None,
    typer.Option("--secret-field", help="Protected (masked) field NAME=VALUE (repeatable)."),
]
OtpOpt = Annotated[
    str | None, typer.Option("--otp", help="TOTP secret (base32) or otpauth:// URI.")
]
ExpiresOpt = Annotated[str | None, typer.Option("--expires", help="Expiry date YYYY-MM-DD.")]
GenerateOpt = Annotated[
    bool, typer.Option("--generate", "-g", help="Generate a strong password instead of asking.")
]
LengthOpt = Annotated[int, typer.Option("--length", help="Generated password length.")]


def _open(ws: Workspace) -> Vault:
    return open_vault(ws, provider(), state.vault)


def _fields(plain: list[str] | None, protected: list[str] | None) -> list[CustomField]:
    found: list[CustomField] = []
    for items, hidden in ((plain or [], False), (protected or [], True)):
        for item in items:
            name, sep, value = item.partition(FIELD_SEPARATOR)
            if not sep or not name.strip():
                raise InputError(f"Use NAME{FIELD_SEPARATOR}VALUE for fields, not {item!r}")
            found.append(CustomField(name=name.strip(), value=value, protected=hidden))
    return found


def _ask_password(generated: bool, length: int) -> str:
    if generated:
        return generate(GeneratorOptions(length=length))
    if not sys.stdin.isatty():
        return sys.stdin.read().rstrip("\n")
    first = getpass.getpass("Password (empty for none): ")
    if first and getpass.getpass("Repeat password: ") != first:
        raise InputError("Passwords do not match")
    return first


@record_app.command("add")
def add_cmd(
    name: Annotated[str, typer.Argument(help="Group/Title, e.g. 'Servers/db primary'.")],
    username: UserOpt = None,
    url: UrlOpt = None,
    notes: NotesOpt = None,
    tag: TagOpt = None,
    field: FieldOpt = None,
    secret_field: SecretFieldOpt = None,
    otp: OtpOpt = None,
    expires: ExpiresOpt = None,
    generated: GenerateOpt = False,
    length: LengthOpt = DEFAULT_PASSWORD_LENGTH,
) -> None:
    """Add a record; the password is prompted, piped on stdin, or generated."""
    values: dict[str, object] = {
        "username": username or "",
        "url": url or "",
        "notes": notes or "",
        "tags": tag or [],
        "fields": _fields(field, secret_field),
        "otp": parse_otp(otp) if otp else None,
        "expires": expires,
    }
    record = records.build_record(values)
    password = _ask_password(generated, length)
    ws = open_ws()
    try:
        records.save_record(_open(ws), name, record.model_copy(update={"password": password}))
        console.print(f"[green]✓[/] record {escape(name)} saved ({estimate(password).level.value})")
    finally:
        ws.close()


def _changes(
    plain: dict[str, object | None],
    fields: list[CustomField] | None,
    otp: str | None,
    expires: str | None,
) -> dict[str, object]:
    changes = {key: value for key, value in plain.items() if value is not None}
    if fields is not None:
        changes["fields"] = fields
    if otp is not None:
        changes["otp"] = parse_otp(otp) if otp else None
    if expires is not None:
        changes["expires"] = expires or None
    return changes


@record_app.command("edit")
def edit_cmd(
    name: str,
    rename: Annotated[str | None, typer.Option("--rename", help="New Group/Title.")] = None,
    username: UserOpt = None,
    url: UrlOpt = None,
    notes: NotesOpt = None,
    tag: TagOpt = None,
    field: FieldOpt = None,
    secret_field: SecretFieldOpt = None,
    otp: OtpOpt = None,
    expires: ExpiresOpt = None,
    password: Annotated[bool, typer.Option("--password", help="Ask for a new password.")] = False,
    generated: GenerateOpt = False,
    length: LengthOpt = DEFAULT_PASSWORD_LENGTH,
) -> None:
    """Change a record; the previous version is kept in its history."""
    changes = _changes(
        {"username": username, "url": url, "notes": notes, "tags": tag},
        _fields(field, secret_field) if field or secret_field else None,
        otp,
        expires,
    )
    if password or generated:
        changes["password"] = _ask_password(generated, length)
    ws = open_ws()
    try:
        vault = _open(ws)
        current = records.load_record(vault, name).model_dump()
        updated = records.build_record({**current, **changes})
        records.save_as(vault, rename or name, updated, name)
        console.print(f"[green]✓[/] record {escape(rename or name)} updated")
    finally:
        ws.close()


def _show_record(record: Record, reveal: bool) -> None:
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="bold")
    table.add_column()
    rows = [
        ("username", record.username),
        ("password", record.password if reveal else (MASK if record.password else "")),
        ("url", record.url),
        ("tags", ", ".join(record.tags)),
        ("expires", record.expires.isoformat() if record.expires else ""),
        ("otp", f"{record.otp.digits} digits / {record.otp.period}s" if record.otp else ""),
    ]
    rows += [(f.name, f.value if reveal or not f.protected else MASK) for f in record.fields]
    rows += [("attachment", f"{a.name} ({a.size} bytes)") for a in record.attachments]
    for caption, value in rows:
        if value:
            table.add_row(escape(caption), escape(value))
    console.print(table)
    if record.notes:
        console.print(f"\n[bold]notes[/]\n{escape(record.notes)}")


@record_app.command("show")
def show_cmd(
    name: str,
    reveal: Annotated[bool, typer.Option("--reveal", help="Show passwords in clear.")] = False,
) -> None:
    """Show a record (passwords and protected fields masked unless --reveal)."""
    ws = open_ws()
    try:
        record = records.load_record(_open(ws), name)
        if record.expired(date.today()):
            console.print("[yellow]this record has expired[/]")
        _show_record(record, reveal)
    finally:
        ws.close()


@record_app.command("password")
def password_cmd(name: str) -> None:
    """Print only the password (for piping into another tool)."""
    ws = open_ws()
    try:
        sys.stdout.write(records.load_record(_open(ws), name).password + "\n")
    finally:
        ws.close()


@record_app.command("otp")
def otp_cmd(name: str) -> None:
    """Print the current one-time code of a record."""
    ws = open_ws()
    try:
        spec = records.load_record(_open(ws), name).otp
        if spec is None:
            raise InputError(f"{name} has no one-time password set up")
        code, left = otp_now(spec, time.time())
        console.print(f"{code}  [dim](valid {left}s)[/]")
    finally:
        ws.close()


@record_app.command("attach")
def attach_cmd(
    name: str, source: Annotated[Path, typer.Argument(exists=True, dir_okay=False)]
) -> None:
    """Encrypt a file into a record (e.g. an SSH key or a recovery sheet)."""
    ws = open_ws()
    try:
        records.attach(_open(ws), name, source.name, source.read_bytes())
        console.print(f"[green]✓[/] attached {escape(source.name)} to {escape(name)}")
    finally:
        ws.close()


@record_app.command("detach")
def detach_cmd(name: str, file_name: str) -> None:
    """Remove an attachment (older versions keep it until their history rolls off)."""
    ws = open_ws()
    try:
        records.detach(_open(ws), name, file_name)
        console.print(f"[green]✓[/] detached {escape(file_name)}")
    finally:
        ws.close()


@record_app.command("save-attachment")
def save_attachment_cmd(name: str, file_name: str, to: Path) -> None:
    """Decrypt an attachment to a 0600 file."""
    ws = open_ws()
    try:
        data = records.attachment_data(_open(ws), name, file_name)
        target = to / Path(file_name).name if to.is_dir() else to
        console.print(f"[green]✓[/] wrote {write_secret(target, data)}")
    finally:
        ws.close()


@record_app.command("history")
def history_cmd(name: str) -> None:
    """List the saved versions of a record (newest first)."""
    ws = open_ws()
    try:
        table = Table("#", "saved", "size")
        for number, old in enumerate(records.revisions(_open(ws), name), start=1):
            table.add_row(str(number), old.saved_at, str(old.size))
        console.print(table)
    finally:
        ws.close()


@record_app.command("restore")
def restore_cmd(name: str, number: Annotated[int, typer.Argument(min=1)]) -> None:
    """Bring back version NUMBER (from: history); the current one goes into history."""
    ws = open_ws()
    try:
        records.restore(_open(ws), name, number - 1)
        console.print(f"[green]✓[/] {escape(name)} restored to version {number}")
    finally:
        ws.close()
