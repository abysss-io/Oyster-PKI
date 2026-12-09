from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from typing import Protocol, runtime_checkable

from oyster_pki.domain.constants import (
    ENV_ISSUER_PASSPHRASE,
    ENV_VAULT_KEY_FILE,
    ENV_VAULT_PASSPHRASE,
    MAX_PASSPHRASE_ATTEMPTS,
    VAULT_SLOT,
)
from oyster_pki.domain.errors import FactorError, OysterError, WrongPassphraseError
from oyster_pki.domain.factors import Credentials, UnlockPolicy, parse_key_file
from oyster_pki.features.session.keyring import KernelKeyring

Prompt = Callable[[str], str]
FactorPrompt = Callable[[UnlockPolicy, str], Credentials | None]
Unlock = Callable[[Credentials], bytes]
Check = Callable[[bytes], bool]


class PassphraseNeeded(OysterError):
    def __init__(self, slug: str, label: str) -> None:
        super().__init__(f"Passphrase needed for {slug}")
        self.slug = slug
        self.label = label


class VaultFactorsNeeded(OysterError):
    def __init__(self, policy: UnlockPolicy, problem: str = "") -> None:
        super().__init__(problem or "The vault needs its unlock factors")
        self.policy = policy
        self.problem = problem


@runtime_checkable
class FactorProvider(Protocol):
    def vault_token(self, policy: UnlockPolicy, unlock: Unlock, check: Check) -> bytes: ...


def env_credentials() -> Credentials | None:
    passphrase = os.environ.get(ENV_VAULT_PASSPHRASE)
    if not passphrase:
        return None
    key_path = os.environ.get(ENV_VAULT_KEY_FILE)
    key_file = parse_key_file(Path(key_path).read_text(encoding="utf-8")) if key_path else None
    return Credentials(passphrase=passphrase.encode(), key_file=key_file)


class SessionPassphrases:
    """Resolves CA passphrases: memory cache → env var → kernel keyring → prompt."""

    def __init__(
        self,
        keyring: KernelKeyring | None,
        prompt: Prompt | None,
        on_wrong: Callable[[], None] | None = None,
        factors: FactorPrompt | None = None,
    ) -> None:
        self._keyring = keyring
        self._prompt = prompt
        self._on_wrong = on_wrong
        self._factors = factors
        self._offered: Credentials | None = None
        self._cache: dict[str, bytes] = {}

    def remember(self, slug: str, passphrase: bytes) -> None:
        self._cache[slug] = passphrase

    def forget(self, slug: str) -> None:
        self._cache.pop(slug, None)

    def offer(self, credentials: Credentials) -> None:
        self._offered = credentials

    @property
    def unlocked(self) -> int:
        return len(self._cache)

    def forget_all(self) -> None:
        self._cache.clear()
        self._offered = None

    def passphrase(self, slug: str, label: str, check: Check) -> bytes:
        for candidate in self._candidates(slug):
            if candidate and check(candidate):
                self._cache[slug] = candidate
                return candidate
        if self._prompt is None:
            raise PassphraseNeeded(slug, label)
        return self._ask(slug, label, check, self._prompt)

    def _candidates(self, slug: str) -> list[bytes | None]:
        env = os.environ.get(ENV_VAULT_PASSPHRASE if slug == VAULT_SLOT else ENV_ISSUER_PASSPHRASE)
        stored = self._keyring.load(slug) if self._keyring else None
        return [self._cache.get(slug), env.encode() if env else None, stored]

    def _ask(self, slug: str, label: str, check: Check, prompt: Prompt) -> bytes:
        for _ in range(MAX_PASSPHRASE_ATTEMPTS):
            candidate = prompt(f"Enter {label}: ").encode()
            if check(candidate):
                self._cache[slug] = candidate
                return candidate
            if self._on_wrong:
                self._on_wrong()
        raise WrongPassphraseError(f"Wrong passphrase for {slug}")

    def vault_token(self, policy: UnlockPolicy, unlock: Unlock, check: Check) -> bytes:
        stored = self._keyring.load(VAULT_SLOT) if self._keyring else None
        for candidate in (self._cache.get(VAULT_SLOT), stored):
            if candidate and check(candidate):
                return self._keep(candidate)
        offered, self._offered = self._offered, None
        if offered is not None:
            return self._keep(self._try(policy, unlock, offered))
        from_env = env_credentials()
        if from_env is not None:
            return self._keep(unlock(from_env))
        if self._factors is None:
            raise VaultFactorsNeeded(policy)
        return self._keep(self._ask_factors(policy, unlock, self._factors))

    def _keep(self, token: bytes) -> bytes:
        self._cache[VAULT_SLOT] = token
        return token

    @staticmethod
    def _try(policy: UnlockPolicy, unlock: Unlock, credentials: Credentials) -> bytes:
        try:
            return unlock(credentials)
        except FactorError as exc:
            raise VaultFactorsNeeded(policy, str(exc)) from exc

    def _ask_factors(self, policy: UnlockPolicy, unlock: Unlock, ask: FactorPrompt) -> bytes:
        problem = ""
        for _ in range(MAX_PASSPHRASE_ATTEMPTS):
            credentials = ask(policy, problem)
            if credentials is None:
                break
            try:
                return unlock(credentials)
            except FactorError as exc:
                problem = str(exc)
        raise FactorError(problem or "Vault unlock cancelled")
