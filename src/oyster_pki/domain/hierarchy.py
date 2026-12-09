from __future__ import annotations

from cryptography import x509

from oyster_pki.domain.constants import CA_ROLES, CertRole
from oyster_pki.domain.errors import PolicyError

_MIN_PARENT_LIMIT = {CertRole.INTERMEDIATE: 2}
_FORBIDDEN_PARENT = {
    CertRole.SERVER: CertRole.ISSUING_CLIENT,
    CertRole.CLIENT: CertRole.ISSUING_SERVER,
}


def check_parent(
    parent_role: CertRole,
    parent: x509.Certificate,
    child_role: CertRole,
    child_path_len: int | None,
) -> None:
    if parent_role not in CA_ROLES:
        raise PolicyError("Only CA certificates can issue certificates")
    if _FORBIDDEN_PARENT.get(child_role) == parent_role:
        raise PolicyError(f"A {parent_role.value} CA cannot issue {child_role.value} certificates")
    if child_role in CA_ROLES:
        _check_path_len(parent, child_path_len)


def _check_path_len(parent: x509.Certificate, child_path_len: int | None) -> None:
    limit = path_limit(parent)
    if limit is None:
        return
    if limit == 0:
        raise PolicyError("Issuer has path length 0 and cannot issue CA certificates")
    if child_path_len is None or child_path_len >= limit:
        raise PolicyError(f"Child CA path length must be below the issuer's ({limit})")


def child_path_len(default: int | None, parent_limit: int | None) -> int | None:
    if default is None or parent_limit is None:
        return default
    return min(default, max(parent_limit - 1, 0))


def can_issue_ca(child_role: CertRole, parent_limit: int | None) -> bool:
    needed = _MIN_PARENT_LIMIT.get(child_role, 1)
    return parent_limit is None or parent_limit >= needed


def path_limit(cert: x509.Certificate) -> int | None:
    return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length


def constraint_sets(chain: list[x509.Certificate]) -> list[tuple[str, ...]]:
    sets: list[tuple[str, ...]] = []
    for cert in chain:
        try:
            nc = cert.extensions.get_extension_for_class(x509.NameConstraints).value
        except x509.ExtensionNotFound:
            continue
        subtrees = nc.permitted_subtrees or []
        sets.append(tuple(str(n.value) for n in subtrees if isinstance(n, x509.DNSName)))
    return [s for s in sets if s]
