from __future__ import annotations

from dataclasses import dataclass

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

from oyster_pki.domain.constants import CA_ROLES, RSA_ALGOS, CertRole
from oyster_pki.domain.keys import PublicKey
from oyster_pki.domain.models import CertSpec

_EKU = {
    CertRole.ISSUING_SERVER: [ExtendedKeyUsageOID.SERVER_AUTH],
    CertRole.ISSUING_CLIENT: [ExtendedKeyUsageOID.CLIENT_AUTH],
    CertRole.SERVER: [ExtendedKeyUsageOID.SERVER_AUTH],
    CertRole.CLIENT: [ExtendedKeyUsageOID.CLIENT_AUTH],
}


@dataclass(frozen=True)
class Ext:
    value: x509.ExtensionType
    critical: bool


def build_extensions(
    spec: CertSpec, subject_key: PublicKey, issuer_ski: x509.SubjectKeyIdentifier | None
) -> list[Ext]:
    ski = x509.SubjectKeyIdentifier.from_public_key(subject_key)
    is_ca = spec.role in CA_ROLES
    exts = [
        Ext(x509.BasicConstraints(ca=is_ca, path_length=spec.path_len if is_ca else None), True),
        Ext(_key_usage(spec), True),
        Ext(ski, False),
        Ext(
            x509.AuthorityKeyIdentifier(
                issuer_ski.digest if issuer_ski else ski.digest, None, None
            ),
            False,
        ),
    ]
    exts += _optional(spec)
    return exts


def _optional(spec: CertSpec) -> list[Ext]:
    exts: list[Ext] = []
    if spec.role in _EKU:
        exts.append(Ext(x509.ExtendedKeyUsage(_EKU[spec.role]), False))
    san = spec.sans.to_extension()
    if san is not None:
        exts.append(Ext(san, False))
    if spec.permitted_domains:
        exts.append(Ext(_name_constraints(spec.permitted_domains), True))
    if spec.crl_url and spec.role != CertRole.ROOT:
        exts.append(Ext(_crl_dp(spec.crl_url), False))
    return exts


def _key_usage(spec: CertSpec) -> x509.KeyUsage:
    is_ca = spec.role in CA_ROLES
    return x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=(not is_ca) and spec.key_algo in RSA_ALGOS,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=is_ca,
        crl_sign=is_ca,
        encipher_only=False,
        decipher_only=False,
    )


def _name_constraints(domains: tuple[str, ...]) -> x509.NameConstraints:
    subtrees: list[x509.GeneralName] = []
    for raw in domains:
        domain = raw.lower().lstrip(".")
        subtrees += [x509.DNSName(domain), x509.RFC822Name(domain), x509.RFC822Name("." + domain)]
    return x509.NameConstraints(permitted_subtrees=subtrees, excluded_subtrees=None)


def _crl_dp(url: str) -> x509.CRLDistributionPoints:
    point = x509.DistributionPoint([x509.UniformResourceIdentifier(url)], None, None, None)
    return x509.CRLDistributionPoints([point])
