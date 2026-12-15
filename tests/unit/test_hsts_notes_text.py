from __future__ import annotations

import pytest

from oyster_pki.domain.constants import Severity
from oyster_pki.domain.errors import InputError
from oyster_pki.domain.tls_constants import HSTS_MIN_SECONDS, NOTE_MAX_CHARS
from oyster_pki.facade.note_actions import preview
from oyster_pki.features.analyse.fetch import check_url
from oyster_pki.features.analyse.http_check import (
    HttpResult,
    http_findings,
    parse_head,
    parse_hsts,
)
from oyster_pki.features.inventory.notes import clean_note

YEAR = 31_536_000
OK_HEAD = "HTTP/1.1 200 OK\r\n"


def test_parse_hsts_directives() -> None:
    hsts = parse_hsts(f'max-age="{YEAR}"; includeSubDomains; preload')

    assert hsts is not None
    assert (hsts.max_age, hsts.subdomains, hsts.preload) == (YEAR, True, True)


def test_parse_hsts_rejects_missing_max_age() -> None:
    assert parse_hsts("includeSubDomains") is None
    assert parse_hsts("max-age=soon") is None


def test_parse_head_reads_status_and_first_header() -> None:
    raw = (
        b"HTTP/1.1 200 OK\r\nServer: x\r\nStrict-Transport-Security: max-age=600\r\n"
        b"strict-transport-security: max-age=1\r\n\r\nbody"
    )
    result = parse_head(raw)

    assert result.status == "HTTP/1.1 200 OK"
    assert result.hsts is not None and result.hsts.max_age == 600


@pytest.mark.parametrize(
    ("result", "code", "severity"),
    [
        (HttpResult("", None, "refused"), "http-unchecked", Severity.INFO),
        (HttpResult("HTTP/1.1 200 OK", None), "hsts-missing", Severity.WARNING),
        (
            parse_head(b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=60\r\n\r\n"),
            "hsts-short",
            Severity.WARNING,
        ),
        (
            parse_head(
                f"{OK_HEAD}Strict-Transport-Security: max-age={HSTS_MIN_SECONDS}\r\n\r\n".encode()
            ),
            "hsts",
            Severity.OK,
        ),
    ],
)
def test_http_findings(result: HttpResult, code: str, severity: Severity) -> None:
    (finding,) = http_findings(result)

    assert (finding.code, finding.severity) == (code, severity)


@pytest.mark.parametrize(
    "url", ["file:///etc/passwd", "ftp://ca.example/x.crl", "http://", "ldap://x"]
)
def test_check_url_refuses_non_web_schemes(url: str) -> None:
    with pytest.raises(InputError, match="only http and https"):
        check_url(url)


def test_check_url_accepts_web_urls() -> None:
    assert check_url("http://ocsp.example.com") == "http://ocsp.example.com"


def test_clean_note_trims_and_limits() -> None:
    assert clean_note("  hello\r\nworld  ") == "hello\nworld"
    with pytest.raises(InputError, match="at most"):
        clean_note("x" * (NOTE_MAX_CHARS + 1))


@pytest.mark.parametrize(
    ("note", "expected"),
    [
        ("", ""),
        ("short", "short"),
        ("first\nsecond", "first…"),
        ("x" * 70, "x" * 59 + "…"),
    ],
)
def test_preview(note: str, expected: str) -> None:
    assert preview(note) == expected
