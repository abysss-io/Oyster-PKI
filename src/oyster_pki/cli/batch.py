from __future__ import annotations

import csv
import io
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path

import typer

from oyster_pki.cli.context import confirm, console, provider
from oyster_pki.cli.render import warn
from oyster_pki.domain.constants import CertRole
from oyster_pki.domain.errors import InputError, OysterError
from oyster_pki.domain.util import generate_password
from oyster_pki.features.config.config import Value
from oyster_pki.features.export.bundles import client_bundle
from oyster_pki.features.inventory.store import ensure_dir, write_secret
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.leaf.service import LeafPlan, LeafRequest, execute_leaf, plan_leaf

_OVERRIDES = ("key", "days", "p12", "issuer")
MAX_BATCH_ROWS = 10_000


def read_rows(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8-sig") as handle:
        rows = list(csv.DictReader(handle))
    if not rows or "identity" not in rows[0]:
        raise InputError(
            "CSV needs a header with an 'identity' column (optional: names, key, days, p12, issuer)"
        )
    if len(rows) > MAX_BATCH_ROWS:
        raise InputError(f"CSV has more than {MAX_BATCH_ROWS} rows")
    return rows


def _request(
    row: Mapping[str, str], flags: Mapping[str, Value | None], preset: str | None
) -> LeafRequest:
    names = [row["identity"].strip(), *(row.get("names") or "").split(";")]
    overrides = {k: row[k].strip() for k in _OVERRIDES if (row.get(k) or "").strip()}
    return LeafRequest(
        CertRole.CLIENT, [n.strip() for n in names if n.strip()], {**flags, **overrides}, preset
    )


def issue_batch(
    ws: Workspace,
    path: Path,
    flags: Mapping[str, Value | None],
    preset: str | None,
    password_length: int,
    dry_run: bool,
) -> None:
    plans = [plan_leaf(ws, _request(row, flags, preset)) for row in read_rows(path)]
    console.print(f"{len(plans)} client certificates planned:")
    for plan in plans:
        console.print(f"  • {plan.slug}  [dim]{plan.spec.key_algo.value}, issuer {plan.issuer}[/]")
    if dry_run or not confirm(f"Issue and export {len(plans)} bundles?"):
        raise typer.Exit(0 if dry_run else 1)
    sheet = _run(ws, plans, password_length)
    folder = ensure_dir(
        ws.store.root / "exports" / f"batch-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}"
    )
    sheet_path = write_secret(folder / "passwords.csv", sheet.encode())
    console.print(
        f"[green]✓[/] password sheet (mode 0600): [bold]{sheet_path}[/]. "
        "Deliver it, then delete it."
    )


def _run(ws: Workspace, plans: list[LeafPlan], password_length: int) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["slug", "common_name", "bundle_folder", "password"])
    passphrases = provider()
    for plan in plans:
        try:
            execute_leaf(ws, plan, passphrases)
            password = generate_password(password_length)
            result = client_bundle(ws, plan.slug, passphrases, plan.p12_mode, password)
            writer.writerow(
                [plan.slug, plan.spec.subject.common_name, str(result.folder), password]
            )
            console.print(f"[green]✓[/] {plan.slug}")
        except OysterError as exc:
            warn([f"{plan.slug}: {exc}"])
    return out.getvalue()
