from __future__ import annotations

from oyster_pki.features.export.bundles import ExportResult
from oyster_pki.features.issuance import IssueOutcome
from oyster_pki.features.leaf.service import LeafPlan

_ROWS = (
    ("issuer", "issuer"),
    ("key", "key"),
    ("hash", "hash"),
    ("days", "days"),
    ("organization", "organization"),
    ("country", "country"),
    ("sans", "SAN"),
    ("p12", "bundle"),
)


def plan_text(plan: LeafPlan) -> str:
    lines = [f"[b]{plan.kind.value} certificate {plan.spec.subject.common_name}[/b]  → {plan.slug}"]
    for key, label in _ROWS:
        item = plan.settings.get(key)
        if item is None:
            continue
        lines.append(f"{label:<13} {item.text()}  [dim]({item.source.value})[/dim]")
    lines += [f"[yellow]⚠ {w}[/yellow]" for w in plan.warnings]
    return "\n".join(lines)


def export_text(export: ExportResult, warnings: list[str]) -> tuple[str, str | None]:
    lines = ["Files written to:", str(export.folder), ""]
    lines += [f"  • {p.name}" for p in export.files]
    lines += [f"⚠ {n}" for n in export.notes + warnings]
    return "\n".join(lines), export.password


def result_text(outcomes: list[IssueOutcome]) -> str:
    lines = [f"  • {o.record.slug}  ({o.record.role.value}, {o.record.key_algo})" for o in outcomes]
    lines += ["", "Browse (b) shows them in the tree. Set a default issuer there with d."]
    return "\n".join(lines)
