from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.markup import escape

from oyster_pki.cli.context import console, state
from oyster_pki.domain.constants import DB_FILE, EXIT_ERROR, Severity, StartTls
from oyster_pki.facade.analyse_actions import FileForm, RemoteForm
from oyster_pki.facade.analyse_text import (
    cert_rows,
    csr_lines,
    extension_rows,
    report_json,
    report_lines,
)
from oyster_pki.facade.controller import Controller
from oyster_pki.features.analyse.report import AnalysisReport

analyse_app = typer.Typer(
    help="Analyse certificates: a server's TLS chain (host:port) or local files.",
    no_args_is_help=True,
)

JsonOpt = Annotated[bool, typer.Option("--json", help="Machine-readable output.")]
DetailOpt = Annotated[bool, typer.Option("--details", "-d", help="Every field and extension.")]
RevocationOpt = Annotated[
    bool,
    typer.Option(
        "--revocation",
        help="Ask the OCSP responder / CRL named in the certificate (contacts the CA).",
    ),
]


def _controller() -> Controller:
    controller = Controller(state.root)
    if (state.root / DB_FILE).is_file():
        controller.open()
    return controller


def _print(report: AnalysisReport, as_json: bool, details: bool) -> int:
    if as_json:
        typer.echo(json.dumps(report_json(report), indent=2))
    else:
        for line in report_lines(report):
            console.print(escape(line))
        if details:
            _details(report)
    return EXIT_ERROR if report.verdict == Severity.ERROR else 0


def _details(report: AnalysisReport) -> None:
    for node in report.nodes:
        console.print(f"\n[bold]{escape(node.role)}: {escape(node.info.common_name)}[/]")
        for caption, value in cert_rows(node.info) + extension_rows(node.info):
            console.print(f"  {escape(caption):<24} {escape(value)}")


def url(
    address: Annotated[str, typer.Argument(help="host, host:port, \\[ipv6]:port or https:// URL.")],
    port: Annotated[int | None, typer.Option("--port", "-p", help="Port (default 443).")] = None,
    starttls: Annotated[
        StartTls, typer.Option("--starttls", help="Upgrade a plain protocol first.")
    ] = StartTls.NONE,
    sni: Annotated[str, typer.Option("--sni", help="Server name to send and check.")] = "",
    no_system: Annotated[
        bool, typer.Option("--no-system", help="Trust only this workspace's roots.")
    ] = False,
    deep: Annotated[
        bool, typer.Option("--deep", help="Also offer weak cipher groups (RC4, 3DES, CBC...).")
    ] = False,
    revocation: RevocationOpt = False,
    no_http: Annotated[
        bool, typer.Option("--no-http", help="Skip the HTTP request that reads HSTS.")
    ] = False,
    as_json: JsonOpt = False,
    details: DetailOpt = False,
) -> None:
    """Connect to a server (outbound), check its chain and grade its TLS setup. Exit 1 on errors."""
    form = RemoteForm(address, port, starttls, sni, not no_system, deep, revocation, not no_http)
    report = _controller().analyse_remote(form)
    raise typer.Exit(_print(report, as_json, details))


def file(
    path: Annotated[Path, typer.Argument(help="PEM, DER, PKCS#7, PKCS#12 or CSR file.")],
    host: Annotated[str, typer.Option("--host", help="Check the leaf is valid for it.")] = "",
    password: Annotated[
        bool, typer.Option("--password", help="Ask for the key or PKCS#12 password.")
    ] = False,
    revocation: RevocationOpt = False,
    as_json: JsonOpt = False,
    details: DetailOpt = False,
) -> None:
    """Analyse local certificates, chains, keys and CSRs (offline unless --revocation)."""
    secret = typer.prompt("Password", hide_input=True) if password else ""
    report, csr = _controller().analyse_file(FileForm(path, host, secret, revocation))
    if csr is not None and not as_json:
        for line in csr_lines(csr):
            console.print(escape(line))
    code = _print(report, as_json, details) if report.nodes else 0
    raise typer.Exit(code)


analyse_app.command("url")(url)
analyse_app.command("file")(file)
