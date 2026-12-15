from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Protocol, TypeVar

from pydantic import ValidationError
from textual.app import App
from textual.binding import Binding
from textual.notifications import SeverityLevel

from oyster_pki import brand
from oyster_pki.domain.constants import (
    MAX_PASSPHRASE_ATTEMPTS,
    VAULT_SLOT,
    CertRole,
    RevocationReason,
)
from oyster_pki.domain.errors import OysterError
from oyster_pki.facade.controller import Controller, IssueResult
from oyster_pki.facade.vault_security import FactorAnswer, credentials_from
from oyster_pki.features.ca.bootstrap import InitOptions
from oyster_pki.features.export.bundles import ExportResult
from oyster_pki.features.inventory.db import CertRecord
from oyster_pki.features.issuance import IssueOutcome
from oyster_pki.features.leaf.service import LeafPlan
from oyster_pki.features.lifecycle.verify import VerifyReport
from oyster_pki.features.session.provider import PassphraseNeeded, VaultFactorsNeeded
from oyster_pki.tui.brand_theme import OYSTER_DARK, THEMES
from oyster_pki.tui.ca_screen import CAScreen
from oyster_pki.tui.factor_modal import FactorModal
from oyster_pki.tui.issue_screen import IssueScreen
from oyster_pki.tui.modals import MessageModal, NoteModal, PassphraseModal, RevokeModal
from oyster_pki.tui.render import export_text, plan_text, result_text
from oyster_pki.tui.screens import HomeScreen, InitScreen
from oyster_pki.tui.widgets import HelpModal

T = TypeVar("T")
CSS_PATH = Path(__file__).with_name("theme.tcss")


class Refreshable(Protocol):
    def refresh_tree(self) -> None: ...


class OysterApp(App[None]):
    TITLE = brand.NAME
    SUB_TITLE = brand.TAGLINE
    CSS_PATH = CSS_PATH
    BINDINGS = [Binding("f1", "screen_help", "Help", priority=True)]

    def __init__(self, root: Path) -> None:
        super().__init__()
        for theme in THEMES:
            self.register_theme(theme)
        self.theme = OYSTER_DARK.name
        self.controller = Controller(root)
        self._attempts: dict[str, int] = {}

    def on_mount(self) -> None:
        if self.controller.open():
            self.push_screen(HomeScreen())
        else:
            self.push_screen(InitScreen())

    def on_unmount(self) -> None:
        self.controller.close()

    def action_screen_help(self) -> None:
        if not isinstance(self.screen, HelpModal):
            self.push_screen(HelpModal(getattr(self.screen, "HELP_TOPIC", "home")))

    def notify(
        self,
        message: str,
        *,
        title: str = "",
        severity: SeverityLevel = "information",
        timeout: float | None = None,
        markup: bool = True,
    ) -> None:
        # Messages carry certificate fields, notes and paths; never parse them as markup.
        super().notify(message, title=title, severity=severity, timeout=timeout, markup=False)

    def attempt(self, action: Callable[[], T], on_success: Callable[[T], None]) -> None:
        try:
            result = action()
        except PassphraseNeeded as need:
            self._ask_passphrase(need, action, on_success)
            return
        except VaultFactorsNeeded as need:
            self._ask_factors(need, action, on_success)
            return
        except ValidationError as exc:
            self.notify(str(exc.errors()[0]["msg"]).removeprefix("Value error, "), severity="error")
            return
        except OysterError as exc:
            self.notify(str(exc), severity="error", timeout=8)
            return
        on_success(result)

    def _ask_passphrase(
        self, need: PassphraseNeeded, action: Callable[[], T], on_success: Callable[[T], None]
    ) -> None:
        retry = self._attempts.get(need.slug, 0) > 0

        def entered(secret: str | None) -> None:
            if secret is None:
                self._attempts.pop(need.slug, None)
                return
            self._attempts[need.slug] = self._attempts.get(need.slug, 0) + 1
            self.controller.passphrases.remember(need.slug, secret.encode())
            self.attempt(action, on_success)

        self.push_screen(PassphraseModal(need.label, retry), entered)

    def _ask_factors(
        self, need: VaultFactorsNeeded, action: Callable[[], T], on_success: Callable[[T], None]
    ) -> None:
        tries = self._attempts.get(VAULT_SLOT, 0)
        if tries >= MAX_PASSPHRASE_ATTEMPTS:
            self._attempts.pop(VAULT_SLOT, None)
            self.notify(need.problem or "The vault stayed locked", severity="error", timeout=8)
            return

        def entered(answer: FactorAnswer | None) -> None:
            if answer is None:
                self._attempts.pop(VAULT_SLOT, None)
                return
            self._attempts[VAULT_SLOT] = tries + 1
            try:
                self.controller.passphrases.offer(credentials_from(answer))
            except OysterError as exc:
                self._ask_factors(
                    VaultFactorsNeeded(need.policy, str(exc), need.vault), action, on_success
                )
                return
            self.attempt(action, on_success)

        self.push_screen(FactorModal(need.policy, need.problem), entered)

    def initialize(self, opts: InitOptions, passphrase: str) -> None:
        def done(count: int) -> None:
            self.notify(f"Created {count} CA certificates")
            self.switch_screen(HomeScreen())

        self.attempt(lambda: self.controller.initialize(opts, passphrase), done)

    def open_issue(self, kind: CertRole) -> None:
        self.push_screen(IssueScreen(kind))

    def open_ca(self, parent: str | None) -> None:
        self.push_screen(CAScreen(parent))

    def create_ca(self, screen: CAScreen) -> None:
        def done(outcomes: list[IssueOutcome]) -> None:
            self._attempts.clear()
            self.pop_screen()
            self.push_screen(MessageModal("Certificate authority created", result_text(outcomes)))
            roots = [o.record.slug for o in outcomes if o.record.role == CertRole.ROOT]
            self.attempt(lambda: self.controller.seal_new_roots(roots), self._sealed)

        self.attempt(lambda: self.controller.create_ca(screen.form()), done)

    def _sealed(self, slugs: list[str]) -> None:
        if slugs:
            self.notify(f"Root key sealed in the vault: {', '.join(slugs)}")

    def toggle_seal(self, slug: str, screen: Refreshable) -> None:
        def done(message: str) -> None:
            self.notify(message)
            screen.refresh_tree()

        self.attempt(lambda: self.controller.toggle_seal(slug), done)

    def preview(self, screen: IssueScreen) -> None:
        def show(plan: LeafPlan) -> None:
            screen.show_summary(plan_text(plan))

        self.attempt(lambda: self.controller.plan(screen.form()), show)

    def run_issue(self, screen: IssueScreen) -> None:
        def done(result: IssueResult) -> None:
            self._attempts.clear()
            body, secret = export_text(result.export, result.plan.warnings)
            self.pop_screen()
            self.push_screen(MessageModal("Certificate issued", body, secret))

        self.attempt(lambda: self.controller.issue(screen.form()), done)

    def export(self, slug: str, _screen: Refreshable) -> None:
        def done(result: ExportResult) -> None:
            body, secret = export_text(result, [])
            self.push_screen(MessageModal(f"Exported {slug}", body, secret))

        self.attempt(lambda: self.controller.export(slug), done)

    def use_default(self, slug: str, screen: Refreshable) -> None:
        def done(key: str) -> None:
            self.notify(f"{slug} is now the default ({key.replace('_', ' ')})")
            screen.refresh_tree()

        self.attempt(lambda: self.controller.use_default(slug), done)

    def renew(self, slug: str, screen: Refreshable) -> None:
        def done(record: CertRecord) -> None:
            self.notify(f"Renewed {record.slug} until {record.not_after[:10]}")
            screen.refresh_tree()

        self.attempt(lambda: self.controller.renew(slug), done)

    def verify(self, slug: str, _screen: Refreshable) -> None:
        def done(report: VerifyReport) -> None:
            text = "Chain valid" if report.ok else "\n".join(report.problems)
            self.notify(text, severity="information" if report.ok else "error", timeout=8)

        self.attempt(lambda: self.controller.verify(slug), done)

    def revoke(self, slug: str, screen: Refreshable) -> None:
        def revoked(record: CertRecord) -> None:
            self.notify(f"Revoked {record.slug}; CRL updated")
            screen.refresh_tree()

        def chosen(reason: RevocationReason | None) -> None:
            if reason is not None:
                self.attempt(lambda: self.controller.revoke(slug, reason), revoked)

        self.push_screen(RevokeModal(slug), chosen)

    def edit_note(self, slug: str, screen: Refreshable) -> None:
        def saved(note: str) -> None:
            self.notify(f"Note {'saved' if note else 'cleared'} for {slug}")
            screen.refresh_tree()

        def entered(text: str | None) -> None:
            if text is not None:
                self.attempt(lambda: self.controller.set_note(slug, text), saved)

        self.push_screen(NoteModal(slug, self.controller.note(slug)), entered)


def run_tui(root: Path) -> None:
    OysterApp(root).run()
