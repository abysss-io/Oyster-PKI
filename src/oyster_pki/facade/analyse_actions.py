from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from oyster_pki.domain.constants import StartTls
from oyster_pki.features.analyse.local import CsrInfo
from oyster_pki.features.analyse.remote import Target
from oyster_pki.features.analyse.report import AnalysisReport
from oyster_pki.features.analyse.service import (
    ScanOptions,
    analyse_file,
    analyse_remote,
    parse_target,
    with_revocation,
    workspace_roots,
)
from oyster_pki.features.analyse.trust import system_roots
from oyster_pki.features.inventory.workspace import Workspace


@dataclass(frozen=True)
class RemoteForm:
    address: str
    port: int | None = None
    starttls: StartTls = StartTls.NONE
    sni: str = ""
    use_system: bool = True
    deep: bool = False
    revocation: bool = False
    http: bool = True

    @property
    def options(self) -> ScanOptions:
        return ScanOptions(deep=self.deep, http=self.http, revocation=self.revocation)


@dataclass(frozen=True)
class FileForm:
    path: Path
    host: str = ""
    password: str = ""
    revocation: bool = False


class AnalyseActions:
    """Certificate analysis: remote chains (outbound, on request) and local files."""

    ws: Workspace | None

    def analyse_remote(self, form: RemoteForm) -> AnalysisReport:
        target = parse_target(form.address, form.port, form.starttls)
        if form.sni.strip():
            target = Target(target.host, target.port, form.sni.strip(), target.starttls)
        return analyse_remote(target, self.ws, form.use_system, options=form.options)

    def trust_counts(self) -> tuple[int, int]:
        return len(workspace_roots(self.ws)), len(system_roots())

    def analyse_file(self, form: FileForm) -> tuple[AnalysisReport, CsrInfo | None]:
        report, csr = analyse_file(form.path, self.ws, form.host.strip() or None, form.password)
        return (with_revocation(report) if form.revocation and report.nodes else report), csr
