from __future__ import annotations

from oyster_pki.domain.constants import VaultEntryKind
from oyster_pki.domain.vault import VaultEntry
from oyster_pki.facade.vault_actions import VaultStatus
from oyster_pki.features.export.bundles import ExportResult
from oyster_pki.features.issuance import IssueOutcome
from oyster_pki.features.leaf.service import LeafPlan

_PLAN_ROWS = (
    ("issuer", "issuer"),
    ("key", "key"),
    ("hash", "hash"),
    ("days", "days"),
    ("organization", "organization"),
    ("country", "country"),
    ("sans", "names"),
    ("p12", "bundle"),
)
KIND_TEXT = {
    VaultEntryKind.RECORD: "Record",
    VaultEntryKind.FILE: "File",
    VaultEntryKind.SECRET: "Text secret",
    VaultEntryKind.CA_KEY: "CA key",
    VaultEntryKind.ATTACHMENT: "Attachment",
}
_UNITS = ("B", "KiB", "MiB")
_UNIT_STEP = 1024


def plan_text(plan: LeafPlan) -> str:
    lines = [f"{plan.kind.value} certificate {plan.spec.subject.common_name}  →  {plan.slug}", ""]
    for key, caption in _PLAN_ROWS:
        item = plan.settings.get(key)
        if item is not None:
            lines.append(f"{caption:<13} {item.text()}   ({item.source.value})")
    lines += [f"⚠ {warning}" for warning in plan.warnings]
    return "\n".join(lines)


def export_text(export: ExportResult, warnings: list[str]) -> str:
    lines = ["Files written to:", str(export.folder), ""]
    lines += [f"  • {path.name}" for path in export.files]
    lines += [f"⚠ {note}" for note in export.notes + warnings]
    return "\n".join(lines)


def outcomes_text(outcomes: list[IssueOutcome], sealed: list[str]) -> str:
    lines = [f"  • {o.record.slug}  ({o.record.role.value}, {o.record.key_algo})" for o in outcomes]
    if sealed:
        lines += ["", f"Root key sealed in the vault: {', '.join(sealed)}"]
    return "\n".join(lines)


def vault_facts(status: VaultStatus | None) -> dict[str, str]:
    if status is None:
        return {"Location": "No vault yet in this workspace"}
    kdf = status.kdf
    factors = " + HKDF-SHA256" if status.policy.factors else ""
    return {
        "Location": str(status.path),
        "Created": status.created_at[:19].replace("T", " "),
        "Encryption": f"AES-256-GCM · scrypt n={kdf.n} r={kdf.r} p={kdf.p}{factors}",
        "Sealed CA keys": ", ".join(status.sealed) or "none",
    }


def size_text(size: int) -> str:
    value = float(size)
    for unit in _UNITS:
        if value < _UNIT_STEP or unit == _UNITS[-1]:
            return f"{value:.0f} {unit}" if unit == _UNITS[0] else f"{value:.1f} {unit}"
        value /= _UNIT_STEP
    return f"{size} B"


def entry_row(name: str, entry: VaultEntry) -> list[str]:
    info = entry.info
    username, url = (info.username, info.url) if info else ("", entry.origin or "")
    changed = (entry.updated_at or entry.created_at)[:10]
    return [name, KIND_TEXT[entry.kind], username, url, changed]


def entry_summary(entry: VaultEntry) -> list[tuple[str, str]]:
    return [
        ("Size", size_text(entry.size)),
        ("Added", entry.created_at[:16].replace("T", " ")),
        ("Origin", entry.origin or "-"),
    ]
