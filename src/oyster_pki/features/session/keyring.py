from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import platform
from dataclasses import dataclass
from pathlib import Path

_SYSCALLS = {"x86_64": (248, 250), "aarch64": (217, 219)}
_KEY_SPEC_USER_KEYRING = -4
_KEYCTL_GET_KEYRING_ID = 0
_KEYCTL_INVALIDATE = 21
_KEYCTL_SEARCH = 10
_KEYCTL_READ = 11
_KEYCTL_SET_TIMEOUT = 15
_KEY_TYPE = b"user"
_READ_BUFFER = 4096
_NAMESPACE = "oyster"
_HASH_PREFIX = 16
_PROBE_NAME = b"oyster:probe"


@dataclass(frozen=True)
class _Syscalls:
    libc: ctypes.CDLL
    add_key: int
    keyctl: int

    def call(self, number: int, *args: object) -> int:
        return int(self.libc.syscall(number, *args))


class KernelKeyring:
    """Linux kernel user keyring; secrets live in kernel memory and expire after a TTL."""

    def __init__(self, store_root: Path) -> None:
        digest = hashlib.sha256(str(store_root.resolve()).encode()).hexdigest()[:_HASH_PREFIX]
        self._prefix = f"{_NAMESPACE}:{digest}:"
        self._sys = _load()

    @property
    def available(self) -> bool:
        return self._sys is not None

    def _name(self, slug: str) -> bytes:
        return (self._prefix + slug).encode()

    def store(self, slug: str, secret: bytes, ttl_seconds: int) -> bool:
        if self._sys is None:
            return False
        calls = self._sys
        serial = calls.call(
            calls.add_key, _KEY_TYPE, self._name(slug), secret, len(secret), _KEY_SPEC_USER_KEYRING
        )
        return (
            serial > 0 and calls.call(calls.keyctl, _KEYCTL_SET_TIMEOUT, serial, ttl_seconds) == 0
        )

    def load(self, slug: str) -> bytes | None:
        serial = self._search(slug)
        if serial is None or self._sys is None:
            return None
        buffer = ctypes.create_string_buffer(_READ_BUFFER)
        size = self._sys.call(self._sys.keyctl, _KEYCTL_READ, serial, buffer, _READ_BUFFER)
        if size < 0 or size > _READ_BUFFER:
            return None
        return buffer.raw[:size]

    def remove(self, slug: str) -> bool:
        serial = self._search(slug)
        if serial is None or self._sys is None:
            return False
        return self._sys.call(self._sys.keyctl, _KEYCTL_INVALIDATE, serial) == 0

    def _search(self, slug: str) -> int | None:
        if self._sys is None:
            return None
        serial = self._sys.call(
            self._sys.keyctl, _KEYCTL_SEARCH, _KEY_SPEC_USER_KEYRING, _KEY_TYPE, self._name(slug), 0
        )
        return serial if serial > 0 else None


def _load() -> _Syscalls | None:
    numbers = _SYSCALLS.get(platform.machine())
    name = ctypes.util.find_library("c")
    if numbers is None or name is None:
        return None
    libc = ctypes.CDLL(name, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    calls = _Syscalls(libc, *numbers)
    return calls if _writable(calls) else None


def _writable(calls: _Syscalls) -> bool:
    # Seccomp profiles block keyctl, and CI runners often expose a user keyring that
    # can be looked up but not written; only a real write proves the keyring works.
    if calls.call(calls.keyctl, _KEYCTL_GET_KEYRING_ID, _KEY_SPEC_USER_KEYRING, 0) <= 0:
        return False
    serial = calls.call(calls.add_key, _KEY_TYPE, _PROBE_NAME, b"1", 1, _KEY_SPEC_USER_KEYRING)
    if serial <= 0:
        return False
    usable = (
        calls.call(calls.keyctl, _KEYCTL_SET_TIMEOUT, serial, 1) == 0
        and calls.call(
            calls.keyctl, _KEYCTL_SEARCH, _KEY_SPEC_USER_KEYRING, _KEY_TYPE, _PROBE_NAME, 0
        )
        == serial
    )
    calls.call(calls.keyctl, _KEYCTL_INVALIDATE, serial)
    return usable
