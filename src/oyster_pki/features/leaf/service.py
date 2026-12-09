from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from cryptography import x509

from oyster_pki.domain.constants import (
    INTRINSIC_HASH_ALGOS,
    INTRINSIC_HASH_TEXT,
    ISSUING_ROLE_FOR_LEAF,
    LEAF_ROLES,
    PQ_ALGOS,
    CertRole,
    HashAlgo,
    KeyAlgo,
    KeyProtection,
    P12Mode,
    Source,
)
from oyster_pki.domain.errors import InputError, PolicyError
from oyster_pki.domain.hierarchy import constraint_sets
from oyster_pki.domain.keys import PublicKey, generate_key, key_algo_of
from oyster_pki.domain.models import CertSpec, SubjectSpec
from oyster_pki.domain.policy import constraint_violations, security_warnings
from oyster_pki.domain.profiles import role_defaults
from oyster_pki.domain.sans import SanSet, classify, detect_kind
from oyster_pki.domain.settings import Layer, Resolved, resolve
from oyster_pki.domain.util import check_slug, slugify
from oyster_pki.features.config.config import SUBJECT_KEYS, Value
from oyster_pki.features.inventory.db import CertRecord
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.issuance import (
    IssueOutcome,
    IssueRequest,
    PassphraseProvider,
    issue,
    unlock_ca,
)

_SETTING_KEYS = ("key", "hash", "days", "p12")


@dataclass(frozen=True)
class LeafRequest:
    kind: CertRole
    names: Sequence[str]
    flags: Mapping[str, Value | None] = field(default_factory=dict)
    preset: str | None = None
    slug: str | None = None
    encrypt_key: bool = True
    public_key: PublicKey | None = None


@dataclass(frozen=True)
class LeafPlan:
    kind: CertRole
    slug: str
    issuer: str
    spec: CertSpec
    settings: dict[str, Resolved]
    warnings: list[str]
    protection: KeyProtection
    public_key: PublicKey | None

    @property
    def p12_mode(self) -> P12Mode:
        return P12Mode(self.settings["p12"].value)


def plan_leaf(ws: Workspace, req: LeafRequest) -> LeafPlan:
    if req.kind not in LEAF_ROLES:
        raise InputError("Leaf kind must be server or client")
    if not req.names:
        raise InputError("Give at least one name (the first becomes the common name)")
    issuer_record, settings = _settings(ws, req)
    spec = _spec(req, settings)
    if spec.key_algo in INTRINSIC_HASH_ALGOS:
        settings["hash"] = Resolved(INTRINSIC_HASH_TEXT, Source.AUTO)
    _check_constraints(ws, issuer_record.slug, spec)
    return LeafPlan(
        kind=req.kind,
        slug=check_slug(req.slug) if req.slug else slugify(spec.subject.common_name),
        issuer=issuer_record.slug,
        spec=spec,
        settings=settings,
        warnings=security_warnings(spec),
        protection=_protection(req),
        public_key=req.public_key,
    )


def _settings(ws: Workspace, req: LeafRequest) -> tuple[CertRecord, dict[str, Resolved]]:
    flags = {k: v for k, v in req.flags.items() if v is not None}
    preset = dict(ws.presets.get(req.preset)) if req.preset else {}
    known_key = _known_key(ws, req, flags, preset)
    issuer = select_issuer(ws, req.kind, flags.get("issuer") or preset.get("issuer"), known_key)
    issuer_record = ws.record(str(issuer.value))
    settings = _resolve(ws, req, flags, preset, issuer_record)
    settings["issuer"] = issuer
    return issuer_record, settings


def _protection(req: LeafRequest) -> KeyProtection:
    if req.public_key is not None:
        return KeyProtection.EXTERNAL
    return KeyProtection.ISSUER if req.encrypt_key else KeyProtection.NONE


def _known_key(
    ws: Workspace, req: LeafRequest, flags: Mapping[str, Value], preset: Mapping[str, Value]
) -> KeyAlgo | None:
    if req.public_key is not None:
        return key_algo_of(req.public_key)
    raw = flags.get("key") or preset.get("key") or ws.config.get(f"{req.kind.value}_key")
    return KeyAlgo(raw) if raw else None


def select_issuer(
    ws: Workspace, kind: CertRole, explicit: Value | None, key: KeyAlgo | None
) -> Resolved:
    if explicit:
        ws.record(str(explicit))
        return Resolved(str(explicit), Source.FLAG)
    candidates = ws.db.by_role(ISSUING_ROLE_FOR_LEAF[kind])
    if key is not None:
        same_family = [c for c in candidates if _is_pq(c.key_algo) == (key in PQ_ALGOS)]
        candidates = same_family or candidates
    default = ws.config.get(f"{kind.value}_issuer")
    if default and any(c.slug == default for c in candidates):
        return Resolved(str(default), Source.WORKSPACE)
    if len(candidates) == 1:
        return Resolved(candidates[0].slug, Source.AUTO)
    return _no_issuer(kind, candidates)


def _no_issuer(kind: CertRole, candidates: list[CertRecord]) -> Resolved:
    if not candidates:
        raise PolicyError(f"No active {kind.value}-issuing CA. Run: oyster init")
    names = ", ".join(c.slug for c in candidates)
    raise InputError(f"Several {kind.value}-issuing CAs ({names}): pass --issuer or run oyster use")


def _is_pq(algo: str) -> bool:
    return KeyAlgo(algo) in PQ_ALGOS


def _resolve(
    ws: Workspace,
    req: LeafRequest,
    flags: Mapping[str, Value],
    preset: Mapping[str, Value],
    issuer: CertRecord,
) -> dict[str, Resolved]:
    config = ws.config.values()
    inherited = SubjectSpec.from_name(ws.cert(issuer.slug).subject).model_dump()
    if req.public_key is not None:
        flags = {**flags, "key": key_algo_of(req.public_key).value}
    layers: list[Layer] = [(Source.FLAG, flags), (Source.PRESET, preset)]
    settings = resolve(_SETTING_KEYS, [*layers, *_default_layers(req.kind, config, issuer)])
    subject_layers = [*layers, (Source.INHERITED, inherited), (Source.WORKSPACE, config)]
    settings.update(resolve(SUBJECT_KEYS, subject_layers))
    return settings


def _default_layers(kind: CertRole, config: Mapping[str, Value], issuer: CertRecord) -> list[Layer]:
    workspace = {
        **config,
        "key": config.get(f"{kind.value}_key"),
        "days": config.get(f"{kind.value}_days"),
    }
    defaults = role_defaults(kind, pq=_is_pq(issuer.key_algo))
    role = {"key": defaults.key.value, "hash": defaults.hash.value, "days": defaults.days}
    return [
        (Source.WORKSPACE, workspace),
        (Source.ROLE, role),
        (Source.BUILTIN, {"p12": P12Mode.MODERN.value}),
    ]


def _spec(req: LeafRequest, settings: dict[str, Resolved]) -> CertSpec:
    sans = classify(list(req.names)) if req.kind == CertRole.SERVER else _client_sans(req.names)
    subject = SubjectSpec(
        common_name=req.names[0].partition(":")[2] if _prefixed(req.names[0]) else req.names[0],
        **{k: str(settings[k].value) for k in SUBJECT_KEYS if k in settings},
    )
    settings["sans"] = Resolved(sans.describe(), Source.DETECTED)
    return CertSpec(
        role=req.kind,
        subject=subject,
        sans=sans,
        key_algo=KeyAlgo(settings["key"].value),
        hash_algo=HashAlgo(settings["hash"].value),
        days=int(str(settings["days"].value)),
    )


def _prefixed(name: str) -> bool:
    return name.partition(":")[0].lower() in ("dns", "ip", "email", "uri")


def _client_sans(names: Sequence[str]) -> SanSet:
    first = names[0]
    extra = list(names[1:])
    if _prefixed(first) or detect_kind(first) in ("email", "uri"):
        extra.insert(0, first)
    return classify(extra)


def _check_constraints(ws: Workspace, issuer: str, spec: CertSpec) -> None:
    for permitted in constraint_sets(ws.chain(issuer)):
        problems = constraint_violations(spec.sans, permitted)
        if problems:
            raise PolicyError("; ".join(problems))


def execute_leaf(ws: Workspace, plan: LeafPlan, provider: PassphraseProvider) -> IssueOutcome:
    parent = unlock_ca(ws, plan.issuer, provider)
    key = None if plan.public_key is not None else generate_key(plan.spec.key_algo)
    request = IssueRequest(
        slug=plan.slug,
        spec=plan.spec,
        parent_slug=plan.issuer,
        protection=plan.protection,
        key=key,
        public_key=plan.public_key,
    )
    return issue(ws, request, parent)


def csr_request(
    csr_pem: bytes,
    kind: CertRole,
    flags: Mapping[str, Value | None],
    preset: str | None,
    slug: str | None,
) -> LeafRequest:
    try:
        csr = x509.load_pem_x509_csr(csr_pem)
    except ValueError as exc:
        raise InputError(f"Cannot parse CSR: {exc}") from exc
    if not csr.is_signature_valid:
        raise PolicyError("CSR signature is invalid")
    return LeafRequest(
        kind=kind,
        names=_csr_names(csr),
        flags=flags,
        preset=preset,
        slug=slug,
        public_key=csr.public_key(),
    )


def _csr_names(csr: x509.CertificateSigningRequest) -> list[str]:
    cn = csr.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    names = [str(cn[0].value)] if cn else []
    try:
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        san = None
    if san is not None:
        names += [f"DNS:{d}" for d in san.get_values_for_type(x509.DNSName)]
        names += [f"IP:{i}" for i in san.get_values_for_type(x509.IPAddress)]
        names += [f"email:{e}" for e in san.get_values_for_type(x509.RFC822Name)]
        names += [f"URI:{u}" for u in san.get_values_for_type(x509.UniformResourceIdentifier)]
    if not names:
        raise InputError("CSR has no common name or SAN")
    return names
