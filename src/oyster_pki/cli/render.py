from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timezone

from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.tree import Tree

from oyster_pki.cli.context import console, err_console
from oyster_pki.domain.constants import DEFAULT_EXPIRY_WINDOW_DAYS, PQ_ALGOS, CertStatus, KeyAlgo
from oyster_pki.domain.settings import Resolved
from oyster_pki.facade.note_actions import preview
from oyster_pki.features.export.bundles import ExportResult
from oyster_pki.features.inventory.db import CertRecord
from oyster_pki.features.issuance import IssueOutcome
from oyster_pki.features.leaf.service import LeafPlan

_SUMMARY_ORDER = (
    ("issuer", "issuer"),
    ("key", "key"),
    ("hash", "hash"),
    ("days", "validity (days)"),
    ("organization", "organization"),
    ("org_unit", "org unit"),
    ("country", "country"),
    ("locality", "locality"),
    ("sans", "SAN"),
    ("p12", "bundle format"),
)


def warn(messages: Iterable[str]) -> None:
    for message in messages:
        err_console.print(f"[yellow]warning:[/] {message}")


def plan_summary(plan: LeafPlan, show_p12: bool) -> None:
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="bold")
    table.add_column()
    table.add_column(style="dim")
    for key, label in _SUMMARY_ORDER:
        item: Resolved | None = plan.settings.get(key)
        if item is None or (key == "p12" and not show_p12):
            continue
        value = item.text() + (" [magenta]PQ[/]" if key == "key" and _pq(item.text()) else "")
        table.add_row(label, value, f"({item.source.value})")
    title = f"Issuing {plan.kind.value} certificate  [bold]{plan.spec.subject.common_name}[/]"
    console.print(Panel(table, title=title, title_align="left", expand=False))
    warn(plan.warnings)


def _pq(algo: str) -> bool:
    return algo in {a.value for a in PQ_ALGOS}


def outcome(result: IssueOutcome, folder: str | None = None) -> None:
    record = result.record
    console.print(
        f"[green]✓[/] {record.role.value} [bold]{record.slug}[/] "
        f"serial {record.serial[:16]}… expires {record.not_after[:10]}"
    )
    if folder:
        console.print(f"  stored in {folder}")


def export_result(result: ExportResult, show_password: bool) -> None:
    console.print(f"[green]✓[/] exported to [bold]{result.folder}[/]")
    for path in result.files:
        console.print(f"  • {path.name}")
    warn(result.notes)
    if result.password and show_password:
        console.print(
            Panel(
                f"[bold]{result.password}[/]\n\nShown once. It is not stored anywhere.",
                title="Bundle password",
                title_align="left",
                expand=False,
                border_style="yellow",
            )
        )


def _status(record: CertRecord) -> str:
    if record.status == CertStatus.REVOKED:
        return "[red]revoked[/]"
    days = (record.expires - datetime.now(timezone.utc)).days
    if days < 0:
        return "[red]expired[/]"
    return f"[yellow]{days}d left[/]" if days <= DEFAULT_EXPIRY_WINDOW_DAYS else f"{days}d left"


def records_table(records: list[CertRecord], notes: dict[str, str] | None = None) -> None:
    notes = notes or {}
    headers = ["name", "role", "common name", "key", "expires", "status"]
    table = Table(*headers, *(["note"] if notes else []))
    for r in records:
        key = r.key_algo + (" [magenta]PQ[/]" if KeyAlgo(r.key_algo) in PQ_ALGOS else "")
        cells = [escape(r.slug), r.role.value, escape(r.common_name), key, r.not_after[:10]]
        note = [escape(preview(notes.get(r.slug, "")))] if notes else []
        table.add_row(*cells, _status(r), *note)
    console.print(table)


def records_tree(records: list[CertRecord], notes: dict[str, str] | None = None) -> None:
    by_parent: dict[str | None, list[CertRecord]] = {}
    for record in records:
        by_parent.setdefault(record.parent_slug, []).append(record)
    tree = Tree("[bold]certificates[/]")
    _grow(tree, None, by_parent, notes or {})
    console.print(tree)


def _grow(
    node: Tree,
    parent: str | None,
    by_parent: dict[str | None, list[CertRecord]],
    notes: dict[str, str],
) -> None:
    for record in by_parent.get(parent, []):
        pq = " [magenta]PQ[/]" if KeyAlgo(record.key_algo) in PQ_ALGOS else ""
        note = notes.get(record.slug, "")
        remark = f" [italic cyan]✎ {escape(preview(note))}[/]" if note else ""
        label = f"{escape(record.slug)} [dim]({record.role.value}, {record.key_algo})[/]{pq}"
        _grow(node.add(f"{label} {_status(record)}{remark}"), record.slug, by_parent, notes)
