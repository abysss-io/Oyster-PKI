from __future__ import annotations

from typing import Annotated

import typer
from cryptography import x509
from rich.markup import escape

from oyster_pki.cli import render
from oyster_pki.cli.complete import complete_ca, complete_slug
from oyster_pki.cli.context import confirm, console, open_ws, provider
from oyster_pki.domain.constants import (
    DEFAULT_CRL_DAYS,
    DEFAULT_EXPIRY_WINDOW_DAYS,
    EXIT_ERROR,
    EXIT_EXPIRING,
    RevocationReason,
)
from oyster_pki.domain.ext_text import describe
from oyster_pki.domain.util import parse_duration_days
from oyster_pki.features.inventory.notes import all_notes, get_note
from oyster_pki.features.lifecycle.doctor import doctor
from oyster_pki.features.lifecycle.renew import expiring, renew, renew_expiring
from oyster_pki.features.lifecycle.revoke import generate_crl, revoke
from oyster_pki.features.lifecycle.verify import verify

crl_app = typer.Typer(help="Certificate revocation lists.")
SlugArg = Annotated[str, typer.Argument(autocompletion=complete_slug)]
AUDIT_DEFAULT_LIMIT = 50


def list_cmd(
    tree: Annotated[bool, typer.Option("--tree", "-t", help="Show the hierarchy.")] = False,
) -> None:
    """List all certificates."""
    ws = open_ws()
    try:
        records, notes = ws.db.all(), all_notes(ws.db)
        if not records:
            console.print("No certificates yet. Run: oyster init")
        elif tree:
            render.records_tree(records, notes)
        else:
            render.records_table(records, notes)
    finally:
        ws.close()


def show(slug: SlugArg, pem: Annotated[bool, typer.Option("--pem")] = False) -> None:
    """Show certificate details."""
    ws = open_ws()
    try:
        record, cert = ws.record(slug), ws.cert(slug)
        if pem:
            console.print(
                (ws.store.cert_dir(record.role, slug) / "cert.pem").read_text(encoding="ascii"),
                end="",
            )
            return
        _details(
            record.slug, record.role.value, record.key_protection.value, record.fingerprint, cert
        )
        render.records_table([record])
        note = get_note(ws.db, slug)
        if note:
            console.print(f"[bold]Note[/]\n{escape(note)}")
    finally:
        ws.close()


def _details(slug: str, role: str, protection: str, fp: str, cert: x509.Certificate) -> None:
    console.print(f"[bold]{slug}[/] ({role})")
    console.print(f"  subject     {cert.subject.rfc4514_string()}")
    console.print(f"  issuer      {cert.issuer.rfc4514_string()}")
    console.print(f"  serial      {cert.serial_number:x}")
    console.print(
        f"  valid       {cert.not_valid_before_utc:%Y-%m-%d} → {cert.not_valid_after_utc:%Y-%m-%d}"
    )
    console.print(f"  signature   {cert.signature_algorithm_oid._name}")
    console.print(f"  key storage {protection}")
    console.print(f"  sha256      {fp}")
    for ext in cert.extensions:
        critical = " (critical)" if ext.critical else ""
        console.print(f"  {ext.oid._name}{critical}: {describe(ext)}")


def expiry(
    days: Annotated[int, typer.Option("--days", "-d", min=0)] = DEFAULT_EXPIRY_WINDOW_DAYS,
) -> None:
    """List certificates expiring within N days (exit code 3 if any, for cron)."""
    ws = open_ws()
    try:
        due = expiring(ws, days)
        if not due:
            console.print(f"[green]Nothing expires within {days} days.[/]")
            return
        render.records_table(due)
        console.print(f"Renew with: [bold]oyster renew --expiring {days}d[/]")
        raise typer.Exit(EXIT_EXPIRING)
    finally:
        ws.close()


def renew_cmd(
    slug: Annotated[str | None, typer.Argument(autocompletion=complete_slug)] = None,
    expiring_within: Annotated[
        str | None, typer.Option("--expiring", help="e.g. 30d, 8w, 3m")
    ] = None,
    rekey: Annotated[bool, typer.Option("--rekey", help="Generate a new key pair.")] = False,
    days: Annotated[int | None, typer.Option("--days", min=1)] = None,
) -> None:
    """Renew one certificate, or all that expire soon."""
    ws = open_ws()
    try:
        if expiring_within:
            window = parse_duration_days(expiring_within)
            due = expiring(ws, window)
            if not due or not confirm(f"Renew {len(due)} certificates?"):
                console.print("Nothing renewed.")
                return
            for outcome in renew_expiring(ws, window, provider(), rekey):
                render.outcome(outcome)
                render.warn(outcome.warnings)
            return
        if not slug:
            raise typer.BadParameter("give a certificate name or --expiring")
        outcome = renew(ws, slug, provider(), rekey, days)
        render.outcome(outcome)
        render.warn(outcome.warnings)
    finally:
        ws.close()


def revoke_cmd(
    slug: SlugArg,
    reason: Annotated[RevocationReason, typer.Option("--reason")] = RevocationReason.UNSPECIFIED,
    no_crl: Annotated[bool, typer.Option("--no-crl", help="Do not regenerate the CRL.")] = False,
) -> None:
    """Revoke a certificate and regenerate the issuer's CRL."""
    ws = open_ws()
    try:
        if not confirm(f"Revoke {slug} ({reason.value})? This cannot be undone."):
            raise typer.Exit(EXIT_ERROR)
        record, crl = revoke(ws, slug, reason, provider(), publish_crl=not no_crl)
        console.print(f"[green]✓[/] {record.slug} revoked")
        if crl:
            console.print(f"  CRL updated: {crl}. Copy it to servers (ssl_crl) and reload them.")
    finally:
        ws.close()


@crl_app.command("generate")
def crl_generate(
    ca: Annotated[str, typer.Argument(autocompletion=complete_ca)],
    days: Annotated[int, typer.Option("--days", min=1)] = DEFAULT_CRL_DAYS,
) -> None:
    """Generate (or refresh) the CRL of a CA."""
    ws = open_ws()
    try:
        console.print(f"[green]✓[/] {generate_crl(ws, ca, provider(), days)}")
    finally:
        ws.close()


def verify_cmd(slug: SlugArg) -> None:
    """Verify a certificate chain (signatures, validity, constraints, revocation)."""
    ws = open_ws()
    try:
        report = verify(ws, slug)
        console.print(" → ".join(report.chain))
        if report.ok:
            console.print("[green]✓ chain valid[/]")
            return
        for problem in report.problems:
            console.print(f"[red]✗[/] {problem}")
        raise typer.Exit(EXIT_ERROR)
    finally:
        ws.close()


def doctor_cmd(
    fix: Annotated[bool, typer.Option("--fix", help="Re-index orphan folders.")] = False,
) -> None:
    """Check that the folder store and the index agree."""
    ws = open_ws()
    try:
        report = doctor(ws, fix)
        for item in report.fixed:
            console.print(f"[green]fixed[/] {item}")
        for problem in report.problems:
            console.print(f"[red]✗[/] {problem}")
        if report.ok:
            console.print("[green]✓ store is consistent[/]")
            return
        raise typer.Exit(EXIT_ERROR)
    finally:
        ws.close()


def audit_cmd(limit: Annotated[int, typer.Option("--limit", min=1)] = AUDIT_DEFAULT_LIMIT) -> None:
    """Show the append-only audit log."""
    ws = open_ws()
    try:
        for entry in ws.db.audit_log(limit):
            console.print(f"{entry.at}  {entry.action:<15} {entry.slug or '-':<28} {entry.detail}")
    finally:
        ws.close()
