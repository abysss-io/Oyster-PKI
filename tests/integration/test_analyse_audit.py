from __future__ import annotations

from pathlib import Path

import pytest

from oyster_pki.domain.constants import CertRole
from oyster_pki.domain.tls_constants import ProbeState
from oyster_pki.features.analyse.http_check import check_http
from oyster_pki.features.analyse.probe import LOCAL_REASONS, scan_ciphers, scan_protocols
from oyster_pki.features.analyse.remote import Target
from oyster_pki.features.analyse.service import ScanOptions, analyse_remote
from oyster_pki.features.export.bundles import server_bundle
from oyster_pki.features.inventory.workspace import Workspace
from oyster_pki.features.leaf.service import LeafRequest, execute_leaf, plan_leaf
from tests.conftest import StaticProvider
from tests.integration.tls_helpers import (
    LOOPBACK,
    http_handler,
    rsa_self_signed,
    serve_tls,
    server_context,
)

HOST = "api.acme.lan"
STRONG_HSTS = "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"
STATIC_RSA_CBC = "AES128-SHA:@SECLEVEL=0"
MODERN_ONLY = "ECDHE+AESGCM"
NO_HTTP = ScanOptions(http=False)


def _states(results: list) -> dict[str, ProbeState]:  # type: ignore[type-arg]
    return {r.name: r.state for r in results}


def _leaf(ws: Workspace, provider: StaticProvider) -> tuple[Path, Path]:
    plan = plan_leaf(ws, LeafRequest(CertRole.SERVER, [HOST], {}))
    slug = execute_leaf(ws, plan, provider).record.slug
    folder = server_bundle(ws, slug, provider).folder
    return folder / "fullchain.pem", folder / "key.pem"


def test_protocol_scan_on_a_modern_server(tmp_path: Path) -> None:
    cert, key = rsa_self_signed(tmp_path)
    with serve_tls(server_context(cert, key)) as port:
        states = _states(scan_protocols(Target(LOOPBACK, port, sni="localhost")))

    assert states["TLS 1.3"] == ProbeState.ACCEPTED
    assert states["TLS 1.2"] == ProbeState.ACCEPTED
    assert states["TLS 1.0"] in (ProbeState.REFUSED, ProbeState.UNTESTED)
    assert states["TLS 1.1"] in (ProbeState.REFUSED, ProbeState.UNTESTED)


def test_tls12_only_static_rsa_server_is_capped(tmp_path: Path) -> None:
    cert, key = rsa_self_signed(tmp_path)
    context = server_context(cert, key, STATIC_RSA_CBC, top="TLSv1_2")
    with serve_tls(context) as port:
        report = analyse_remote(
            Target(LOOPBACK, port, sni="localhost"), None, False, options=NO_HTTP
        )

    codes = {f.code for f in report.findings}
    assert {"kx-nofs", "enc-cbc", "no-tls13"} <= codes
    assert report.audit is not None and report.audit.suite is not None
    assert not report.audit.suite.forward_secret
    assert report.grade is not None and report.grade.letter == "F"  # self-signed, untrusted


def test_deep_scan_finds_weak_groups(tmp_path: Path) -> None:
    cert, key = rsa_self_signed(tmp_path)
    with serve_tls(server_context(cert, key, STATIC_RSA_CBC, top="TLSv1_2")) as port:
        weak = {r.name: r for r in scan_ciphers(Target(LOOPBACK, port, sni="localhost"))}
    with serve_tls(server_context(cert, key, MODERN_ONLY)) as port:
        modern = _states(scan_ciphers(Target(LOOPBACK, port, sni="localhost")))

    for group in ("Static RSA (no forward secrecy)", "CBC mode"):
        # A strict system crypto policy (Fedora DEFAULT) stops this client offering them.
        blocked_here = weak[group].detail in LOCAL_REASONS
        expected = ProbeState.UNTESTED if blocked_here else ProbeState.ACCEPTED
        assert weak[group].state == expected
    assert ProbeState.ACCEPTED not in modern.values()
    assert modern["Export-grade"] == ProbeState.UNTESTED


def test_hsts_read_over_the_same_address(tmp_path: Path) -> None:
    cert, key = rsa_self_signed(tmp_path)
    with serve_tls(server_context(cert, key), http_handler(STRONG_HSTS)) as port:
        result = check_http(Target(LOOPBACK, port, sni="localhost"))

    assert result.status.startswith("HTTP/1.1 200")
    assert result.hsts is not None and result.hsts.subdomains


def test_http_check_reports_a_non_http_server(tmp_path: Path) -> None:
    cert, key = rsa_self_signed(tmp_path)
    with serve_tls(server_context(cert, key)) as port:
        result = check_http(Target(LOOPBACK, port, sni="localhost", timeout=2))

    assert result.hsts is None and result.error


def test_trusted_modern_server_with_hsts_gets_a_plus(
    ws: Workspace, provider: StaticProvider
) -> None:
    cert, key = _leaf(ws, provider)
    context = server_context(cert, key)
    context.set_alpn_protocols(["http/1.1"])
    with serve_tls(context, http_handler(STRONG_HSTS)) as port:
        report = analyse_remote(Target(LOOPBACK, port, sni=HOST), ws, use_system=False)

    assert report.grade is not None
    assert report.grade.letter == "A+", report.grade.reasons
    assert {"hsts", "cipher", "alpn"} <= {f.code for f in report.findings}


def test_file_reports_have_no_grade(ws: Workspace, provider: StaticProvider) -> None:
    from oyster_pki.features.analyse.service import analyse_bytes

    cert, _ = _leaf(ws, provider)
    report, _ = analyse_bytes(cert.read_bytes(), "chain.pem", ws, HOST)

    assert report.grade is None and report.audit is None


@pytest.mark.parametrize("deep", [False, True])
def test_untested_checks_are_counted(tmp_path: Path, deep: bool) -> None:
    cert, key = rsa_self_signed(tmp_path)
    with serve_tls(server_context(cert, key)) as port:
        options = ScanOptions(deep=deep, http=False)
        report = analyse_remote(
            Target(LOOPBACK, port, sni="localhost"), None, False, options=options
        )

    assert report.audit is not None and report.grade is not None
    assert report.grade.untested == report.audit.untested
    if deep:
        assert report.audit.untested >= 1  # export-grade suites are gone from OpenSSL 3


@pytest.mark.parametrize("host, sni", [("evil.lan\r\nX: y", None), ("ok.lan", "a b")])
def test_target_refuses_control_characters_and_spaces(host: str, sni: str | None) -> None:
    from oyster_pki.domain.errors import InputError
    from oyster_pki.features.analyse.remote import Target

    with pytest.raises(InputError):
        Target(host, sni=sni)
