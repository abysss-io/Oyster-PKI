from __future__ import annotations

import pytest

from oyster_pki.domain.constants import (
    CA_ROLES,
    SERVER_MAX_RECOMMENDED_DAYS,
    CertRole,
    HashAlgo,
    KeyAlgo,
)
from oyster_pki.domain.profiles import role_defaults

DAYS_PER_YEAR = 365


@pytest.mark.parametrize("role", sorted(CA_ROLES, key=lambda r: r.value))
def test_ca_defaults_use_p384_sha384(role: CertRole) -> None:
    defaults = role_defaults(role, pq=False)

    assert (defaults.key, defaults.hash) == (KeyAlgo.EC_P384, HashAlgo.SHA384)


@pytest.mark.parametrize("role", [CertRole.SERVER, CertRole.CLIENT])
def test_leaf_defaults_use_p256_sha256(role: CertRole) -> None:
    defaults = role_defaults(role, pq=False)

    assert (defaults.key, defaults.hash) == (KeyAlgo.EC_P256, HashAlgo.SHA256)


def test_validity_defaults_nest_and_respect_browser_limits() -> None:
    days = {role: role_defaults(role, pq=False).days for role in CertRole}

    assert days[CertRole.SERVER] <= SERVER_MAX_RECOMMENDED_DAYS
    assert days[CertRole.CLIENT] == DAYS_PER_YEAR
    assert days[CertRole.ROOT] > days[CertRole.INTERMEDIATE] > days[CertRole.ISSUING_SERVER]
    assert days[CertRole.ISSUING_SERVER] > days[CertRole.SERVER]


def test_quantum_safe_is_never_the_classical_default() -> None:
    keys = [role_defaults(role, pq=False).key.value for role in CertRole]

    assert not any(key.startswith("ml-dsa") for key in keys)
