from __future__ import annotations

from oyster_pki.domain.constants import CA_ROLES, LEAF_ROLES
from oyster_pki.domain.errors import OysterError
from oyster_pki.features.inventory.db import CertRecord


def _records() -> list[CertRecord]:
    from oyster_pki.cli.context import open_ws

    try:
        ws = open_ws()
    except OysterError:
        return []
    try:
        return ws.db.all()
    finally:
        ws.close()


def complete_slug(incomplete: str) -> list[str]:
    return [r.slug for r in _records() if r.slug.startswith(incomplete)]


def complete_ca(incomplete: str) -> list[str]:
    return [r.slug for r in _records() if r.role in CA_ROLES and r.slug.startswith(incomplete)]


def complete_leaf(incomplete: str) -> list[str]:
    return [r.slug for r in _records() if r.role in LEAF_ROLES and r.slug.startswith(incomplete)]


def complete_preset(incomplete: str) -> list[str]:
    from oyster_pki.cli.context import open_ws

    try:
        ws = open_ws()
    except OysterError:
        return []
    try:
        return [name for name in ws.presets.all() if name.startswith(incomplete)]
    finally:
        ws.close()
