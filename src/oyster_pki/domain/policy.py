from __future__ import annotations

from datetime import datetime

from oyster_pki.domain.constants import (
    CA_ROLES,
    EDDSA_ALGOS,
    LEAF_ROLES,
    PQ_ALGOS,
    SERVER_MAX_RECOMMENDED_DAYS,
    CertRole,
    KeyAlgo,
)
from oyster_pki.domain.models import CertSpec
from oyster_pki.domain.sans import SanSet


def security_warnings(spec: CertSpec) -> list[str]:
    warnings: list[str] = []
    if spec.role in CA_ROLES and spec.key_algo == KeyAlgo.RSA_2048:
        warnings.append("RSA 2048 on a CA is below the recommended strength; prefer EC P-384.")
    if spec.role == CertRole.SERVER and spec.days > SERVER_MAX_RECOMMENDED_DAYS:
        warnings.append(
            f"Server validity {spec.days}d exceeds {SERVER_MAX_RECOMMENDED_DAYS}d; "
            "Apple and browser clients may reject it."
        )
    if spec.role in LEAF_ROLES and spec.key_algo in EDDSA_ALGOS:
        warnings.append("EdDSA leaf certs are rejected by some clients (Windows, older Android).")
    if spec.key_algo in PQ_ALGOS:
        warnings.append(
            "ML-DSA (quantum-safe) needs OpenSSL 3.5+ on both peers; browsers and OS "
            "keychains do not accept it yet."
        )
    return warnings


def cap_warning(requested_end: datetime, issuer_end: datetime) -> str | None:
    if requested_end <= issuer_end:
        return None
    return f"Validity capped to issuer expiry {issuer_end:%Y-%m-%d}."


def constraint_violations(sans: SanSet, permitted: tuple[str, ...]) -> list[str]:
    if not permitted:
        return []
    bad = [d for d in sans.dns if not _within(d.lstrip("*."), permitted)]
    bad += [e for e in sans.emails if not _within(e.rpartition("@")[2], permitted)]
    return [f"{name} is outside the CA name constraints {', '.join(permitted)}" for name in bad]


def _within(host: str, permitted: tuple[str, ...]) -> bool:
    host = host.lower()
    return any(
        host == d or host.endswith("." + d) for d in (p.lower().lstrip(".") for p in permitted)
    )
