from __future__ import annotations

from dataclasses import dataclass

from oyster_pki.domain.constants import CertRole, HashAlgo, KeyAlgo, Profile

ROOT_PATH_LEN = 2
INTERMEDIATE_PATH_LEN = 1
ISSUING_PATH_LEN = 0
ROOT_DAYS = 7300
INTERMEDIATE_DAYS = 3650
ISSUING_DAYS = 1825
SERVER_DAYS = 397
CLIENT_DAYS = 365


@dataclass(frozen=True)
class RoleDefaults:
    key: KeyAlgo
    hash: HashAlgo
    days: int
    path_len: int | None


_DAYS = {
    CertRole.ROOT: ROOT_DAYS,
    CertRole.INTERMEDIATE: INTERMEDIATE_DAYS,
    CertRole.ISSUING_SERVER: ISSUING_DAYS,
    CertRole.ISSUING_CLIENT: ISSUING_DAYS,
    CertRole.SERVER: SERVER_DAYS,
    CertRole.CLIENT: CLIENT_DAYS,
}
_PATH_LEN: dict[CertRole, int | None] = {
    CertRole.ROOT: ROOT_PATH_LEN,
    CertRole.INTERMEDIATE: INTERMEDIATE_PATH_LEN,
    CertRole.ISSUING_SERVER: ISSUING_PATH_LEN,
    CertRole.ISSUING_CLIENT: ISSUING_PATH_LEN,
    CertRole.SERVER: None,
    CertRole.CLIENT: None,
}
_CLASSICAL_KEYS = {
    CertRole.ROOT: (KeyAlgo.EC_P384, HashAlgo.SHA384),
    CertRole.INTERMEDIATE: (KeyAlgo.EC_P384, HashAlgo.SHA384),
    CertRole.ISSUING_SERVER: (KeyAlgo.EC_P384, HashAlgo.SHA384),
    CertRole.ISSUING_CLIENT: (KeyAlgo.EC_P384, HashAlgo.SHA384),
    CertRole.SERVER: (KeyAlgo.EC_P256, HashAlgo.SHA256),
    CertRole.CLIENT: (KeyAlgo.EC_P256, HashAlgo.SHA256),
}
_PQ_KEYS = {
    CertRole.ROOT: KeyAlgo.ML_DSA_87,
    CertRole.INTERMEDIATE: KeyAlgo.ML_DSA_87,
    CertRole.ISSUING_SERVER: KeyAlgo.ML_DSA_65,
    CertRole.ISSUING_CLIENT: KeyAlgo.ML_DSA_65,
    CertRole.SERVER: KeyAlgo.ML_DSA_65,
    CertRole.CLIENT: KeyAlgo.ML_DSA_65,
}


def role_defaults(role: CertRole, pq: bool) -> RoleDefaults:
    key, hash_algo = _CLASSICAL_KEYS[role]
    if pq:
        key = _PQ_KEYS[role]
    return RoleDefaults(key=key, hash=hash_algo, days=_DAYS[role], path_len=_PATH_LEN[role])


def families(profile: Profile) -> tuple[bool, ...]:
    return {Profile.CLASSICAL: (False,), Profile.PQ: (True,), Profile.BOTH: (False, True)}[profile]
