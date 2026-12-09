from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from oyster_pki.domain.constants import CertRole, KeyAlgo
from oyster_pki.domain.models import CertSpec, SubjectSpec
from oyster_pki.domain.policy import cap_warning, constraint_violations, security_warnings
from oyster_pki.domain.sans import classify


def spec(role: CertRole = CertRole.SERVER, **kwargs: object) -> CertSpec:
    values: dict[str, object] = {
        "role": role,
        "subject": SubjectSpec(common_name="a.lan"),
        "sans": classify(["a.lan"]),
        "key_algo": KeyAlgo.EC_P256,
        "days": 100,
    }
    values.update(kwargs)
    return CertSpec(**values)  # type: ignore[arg-type]


def test_subject_normalises_country_and_roundtrips() -> None:
    subject = SubjectSpec(common_name=" x ", organization="Acme", country="de", locality="")

    assert subject.country == "DE"
    assert subject.locality is None
    assert SubjectSpec.from_name(subject.to_name()) == subject.model_copy(
        update={"common_name": "x"}
    )


@pytest.mark.parametrize("country", ["DEU", "1A"])
def test_subject_rejects_bad_country(country: str) -> None:
    with pytest.raises(ValidationError):
        SubjectSpec(common_name="x", country=country)


def test_subject_rejects_empty_and_long_cn() -> None:
    with pytest.raises(ValidationError):
        SubjectSpec(common_name="")
    with pytest.raises(ValidationError):
        SubjectSpec(common_name="x" * 65)


def test_server_requires_san() -> None:
    with pytest.raises(ValidationError, match="DNS name or IP"):
        spec(sans=classify([]))


def test_leaf_cannot_have_ca_fields() -> None:
    with pytest.raises(ValidationError, match="CAs only"):
        spec(path_len=0)


def test_crl_url_must_be_http() -> None:
    with pytest.raises(ValidationError):
        spec(CertRole.INTERMEDIATE, crl_url="ftp://x")


def test_days_bounds() -> None:
    with pytest.raises(ValidationError):
        spec(days=0)


def test_security_warnings() -> None:
    assert security_warnings(spec()) == []
    assert any("398" in w for w in security_warnings(spec(days=500)))
    assert any(
        "RSA 2048" in w for w in security_warnings(spec(CertRole.ROOT, key_algo=KeyAlgo.RSA_2048))
    )
    assert any("EdDSA" in w for w in security_warnings(spec(key_algo=KeyAlgo.ED25519)))
    assert any("ML-DSA" in w for w in security_warnings(spec(key_algo=KeyAlgo.ML_DSA_65)))


def test_cap_warning() -> None:
    now = datetime.now(timezone.utc)

    assert cap_warning(now, now + timedelta(days=1)) is None
    assert "capped" in str(cap_warning(now + timedelta(days=2), now))


def test_constraint_violations() -> None:
    sans = classify(
        ["a.acme.lan", "acme.lan", "*.x.acme.lan", "evil.com", "bob@acme.lan", "eve@evil.com"]
    )

    problems = constraint_violations(sans, (".acme.lan",))

    assert [p.split()[0] for p in problems] == ["evil.com", "eve@evil.com"]
    assert constraint_violations(sans, ()) == []
