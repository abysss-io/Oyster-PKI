from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, TypeVar

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, Checkbox, Footer, Input, Select, Static, Tree

from oyster_pki.domain.constants import StartTls
from oyster_pki.domain.inspect import CertInfo
from oyster_pki.facade.analyse_actions import FileForm, RemoteForm
from oyster_pki.facade.analyse_text import (
    SEVERITY_MARK,
    cert_rows,
    csr_lines,
    extension_rows,
    node_title,
    report_lines,
)
from oyster_pki.features.analyse.local import CsrInfo
from oyster_pki.features.analyse.report import AnalysisReport
from oyster_pki.tui.widgets import AppHeader, HelpButton

if TYPE_CHECKING:
    from oyster_pki.tui.app import OysterApp

T = TypeVar("T")
_HINT = (
    "Outbound: Oyster connects only when you press Analyse, and only to that address unless "
    "revocation is ticked. Files are analysed offline."
)


def cert_text(info: CertInfo) -> str:
    rows = cert_rows(info) + extension_rows(info)
    return "\n".join(f"{caption:<22} {value}" for caption, value in rows)


class AnalyseScreen(Screen[None]):
    """A server's chain (host:port) or a local file, drawn as a tree with details beside it."""

    HELP_TOPIC = "analyse"
    BINDINGS = [Binding("escape", "app.pop_screen", "Back")]

    @property
    def tui(self) -> OysterApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        yield AppHeader()
        with Vertical(classes="form"):
            with Horizontal(classes="field"):
                yield Static("Analyse", classes="title")
                yield HelpButton("analyse")
            with Horizontal(classes="buttons"):
                yield Input(placeholder="host, host:port or https:// URL", id="address")
                yield Select([(s.value, s) for s in StartTls], value=StartTls.NONE, id="starttls")
                yield Input(placeholder="SNI (optional)", id="sni")
                yield Checkbox("System roots", value=True, id="system")
                yield Button("Analyse", id="remote", variant="primary")
            with Horizontal(classes="buttons"):
                yield Checkbox("Read HSTS", value=True, id="http")
                yield Checkbox("Deep cipher scan", id="deep")
                yield Checkbox("Check revocation (contacts the CA)", id="revocation")
            with Horizontal(classes="buttons"):
                yield Input(placeholder="file path: PEM, DER, P7B, P12 or CSR", id="path")
                yield Input(placeholder="host to check (optional)", id="host")
                yield Input(placeholder="password (optional)", password=True, id="password")
                yield Button("Analyse file", id="file")
            yield Static(_HINT, classes="dim")
            with Horizontal():
                yield Tree("Chain", id="chain", classes="tree")
                with VerticalScroll(classes="details"):
                    yield Static("", id="summary", markup=False)
                    yield Static("", id="detail", markup=False)
        yield Footer()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._run("file" if event.input.id in ("path", "host", "password") else "remote")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id in ("remote", "file"):
            self._run(event.button.id)

    def _value(self, widget_id: str) -> str:
        return self.query_one(f"#{widget_id}", Input).value

    def _checked(self, widget_id: str) -> bool:
        return self.query_one(f"#{widget_id}", Checkbox).value

    def _run(self, mode: str) -> None:
        controller = self.tui.controller
        if mode == "remote":
            starttls = self.query_one("#starttls", Select).value
            form = RemoteForm(
                self._value("address"),
                starttls=starttls if isinstance(starttls, StartTls) else StartTls.NONE,
                sni=self._value("sni"),
                use_system=self._checked("system"),
                deep=self._checked("deep"),
                revocation=self._checked("revocation"),
                http=self._checked("http"),
            )
            self._background(lambda: (controller.analyse_remote(form), None))
            return
        path = Path(self._value("path")).expanduser()
        file_form = FileForm(
            path, self._value("host"), self._value("password"), self._checked("revocation")
        )
        self._background(lambda: controller.analyse_file(file_form))

    def _background(self, job: Callable[[], tuple[AnalysisReport, CsrInfo | None]]) -> None:
        self.query_one("#summary", Static).update("Working…")

        def work() -> None:
            try:
                result = job()
            except Exception as exc:  # a worker failure must not end the app; report it instead
                self.app.call_from_thread(self._failed, str(exc))
                return
            self.app.call_from_thread(self.show, *result)

        self.run_worker(work, thread=True, exclusive=True)

    def _failed(self, message: str) -> None:
        self.query_one("#summary", Static).update("")
        self.notify(message, severity="error", timeout=8)

    def show(self, report: AnalysisReport, csr: CsrInfo | None) -> None:
        lines = ([*csr_lines(csr), ""] if csr else []) + report_lines(report)
        self.query_one("#summary", Static).update("\n".join(lines))
        tree = self.query_one("#chain", Tree)
        tree.clear()
        tree.root.label = report.source
        parent = tree.root
        for node in report.nodes:
            mark = SEVERITY_MARK[node.status]
            parent = parent.add(f"{mark} {node_title(node)}", data=node.info, expand=True)
        tree.root.expand_all()
        first = report.nodes[0].info if report.nodes else None
        self.query_one("#detail", Static).update(cert_text(first) if first else "")

    def on_tree_node_highlighted(self, event: Tree.NodeHighlighted[CertInfo]) -> None:
        info = event.node.data
        if info is not None:
            self.query_one("#detail", Static).update(cert_text(info))
