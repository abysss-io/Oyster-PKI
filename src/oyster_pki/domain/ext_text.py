from __future__ import annotations

from collections.abc import Callable
from typing import Any

from cryptography import x509

from oyster_pki.domain.sans import from_extension

_KU_FLAGS = (
    "digital_signature",
    "content_commitment",
    "key_encipherment",
    "data_encipherment",
    "key_agreement",
    "key_cert_sign",
    "crl_sign",
)


def _basic(value: x509.BasicConstraints) -> str:
    path = f", pathLen={value.path_length}" if value.path_length is not None else ""
    return f"CA={value.ca}{path}"


def _names(value: x509.NameConstraints) -> str:
    names = value.permitted_subtrees or []
    return "permitted: " + ", ".join(f"{type(n).__name__}:{n.value}" for n in names)


_DESCRIBERS: dict[type, Callable[[Any], str]] = {
    x509.BasicConstraints: _basic,
    x509.KeyUsage: lambda v: ", ".join(f for f in _KU_FLAGS if getattr(v, f)),
    x509.ExtendedKeyUsage: lambda v: ", ".join(oid._name for oid in v),
    x509.SubjectAlternativeName: lambda v: from_extension(v).describe(),
    x509.SubjectKeyIdentifier: lambda v: v.digest.hex(":"),
    x509.AuthorityKeyIdentifier: lambda v: v.key_identifier.hex(":") if v.key_identifier else "-",
    x509.NameConstraints: _names,
    x509.CRLDistributionPoints: lambda v: ", ".join(
        str(n.value) for p in v for n in p.full_name or []
    ),
}


def describe(ext: x509.Extension[x509.ExtensionType]) -> str:
    describer = _DESCRIBERS.get(type(ext.value))
    return describer(ext.value) if describer else str(ext.value)
