from __future__ import annotations

import ipaddress

import pytest
from cryptography import x509

from oyster_pki.domain.errors import InputError
from oyster_pki.domain.sans import SanSet, classify, detect_kind, from_extension, merge


def test_classify_detects_each_kind() -> None:
    sans = classify(["api.acme.lan", "10.0.0.5", "fe80::1", "alice@acme.lan", "spiffe://acme/x"])

    assert sans.dns == ("api.acme.lan",)
    assert sans.ips == (ipaddress.ip_address("10.0.0.5"), ipaddress.ip_address("fe80::1"))
    assert sans.emails == ("alice@acme.lan",)
    assert sans.uris == ("spiffe://acme/x",)


def test_classify_honours_explicit_prefixes_and_dedupes() -> None:
    sans = classify(["DNS:Api.Acme.lan.", "api.acme.lan", "IP:::1", "email:bob@acme.lan"])

    assert sans.dns == ("api.acme.lan",)
    assert sans.ips == (ipaddress.ip_address("::1"),)
    assert sans.emails == ("bob@acme.lan",)


def test_classify_accepts_wildcards() -> None:
    assert classify(["*.acme.lan"]).dns == ("*.acme.lan",)


@pytest.mark.parametrize(
    "bad", ["", "bad_name.lan", "-x.lan", "IP:999.1.1.1", "email:nope", "a" * 300]
)
def test_classify_rejects_invalid(bad: str) -> None:
    with pytest.raises(InputError):
        classify([bad])


def test_detect_kind() -> None:
    assert [detect_kind(v) for v in ("1.2.3.4", "a@b.c", "https://x", "host")] == [
        "ip",
        "email",
        "uri",
        "dns",
    ]


def test_extension_roundtrip_and_describe() -> None:
    sans = classify(["a.lan", "10.0.0.1", "x@a.lan", "urn:x:y"])

    ext = sans.to_extension()

    assert isinstance(ext, x509.SubjectAlternativeName)
    assert from_extension(ext) == sans
    assert sans.describe() == "DNS:a.lan, IP:10.0.0.1, email:x@a.lan, URI:urn:x:y"


def test_empty_set() -> None:
    empty = SanSet()

    assert empty.is_empty()
    assert empty.to_extension() is None
    assert empty.describe() == "(none)"


def test_merge_keeps_order_without_duplicates() -> None:
    merged = merge(classify(["a.lan"]), classify(["a.lan", "b.lan"]))

    assert merged.dns == ("a.lan", "b.lan")
