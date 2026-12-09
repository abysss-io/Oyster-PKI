from __future__ import annotations


class OysterError(Exception):
    pass


class InputError(OysterError):
    pass


class NotFoundError(OysterError):
    pass


class AlreadyExistsError(OysterError):
    pass


class NotInitializedError(OysterError):
    pass


class WrongPassphraseError(OysterError):
    pass


class KeyUnavailableError(OysterError):
    pass


class UnsupportedError(OysterError):
    pass


class PolicyError(OysterError):
    pass


class VaultIntegrityError(OysterError):
    pass


class FactorError(WrongPassphraseError):
    pass
