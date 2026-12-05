# SPDX-License-Identifier: Apache-2.0
"""Master-key sources.

The KEK never lives next to the database. Supported sources:

* ``file``     — a 0600 file outside the data directory (refused if group/other
                 bits are set).
* ``env``      — ``TRIAGE_MASTER_KEY`` (development / CI only; documented).
* ``keychain`` — macOS Keychain generic password item, read through ``security``.

``build_kek`` returns a :class:`crypto.Kek`; callers must ``close()`` it.
"""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Protocol

from .crypto import KEY_BYTES, Kek, key_id_for
from .errors import Codes, TriageError

MASTER_KEY_ENV = "TRIAGE_MASTER_KEY"
_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
Runner = Callable[[list[str]], subprocess.CompletedProcess[str]]


def parse_key_hex(raw: str) -> bytearray:
    text = raw.strip()
    if not _HEX_RE.match(text):
        raise TriageError(Codes.KEY_INVALID, detail={"reason": "expected 64 hex characters"})
    key = bytearray(bytes.fromhex(text))
    if len(key) != KEY_BYTES:  # pragma: no cover - regex already guarantees
        raise TriageError(Codes.KEY_INVALID, detail={"reason": "length"})
    return key


class KeySource(Protocol):
    name: str

    def load(self) -> bytearray: ...


class EnvKeySource:
    name = "env"

    def __init__(self, environ: Mapping[str, str] | None = None) -> None:
        self._environ = dict(os.environ) if environ is None else dict(environ)

    def load(self) -> bytearray:
        raw = self._environ.get(MASTER_KEY_ENV, "")
        if not raw:
            raise TriageError(Codes.KEY_MISSING, detail={"source": self.name})
        return parse_key_hex(raw)


class FileKeySource:
    name = "file"

    def __init__(self, path: Path) -> None:
        self._path = path

    def load(self) -> bytearray:
        path = self._path
        if not path.is_file():
            raise TriageError(Codes.KEY_MISSING, detail={"source": self.name})
        mode = path.stat().st_mode & 0o777
        if mode & 0o077:
            raise TriageError(
                Codes.KEY_PERMISSION,
                detail={"source": self.name, "mode": oct(mode)},
            )
        return parse_key_hex(path.read_text(encoding="utf-8"))


class KeychainKeySource:
    name = "keychain"

    def __init__(
        self,
        service: str,
        account: str,
        *,
        runner: Runner | None = None,
    ) -> None:
        self._service = service
        self._account = account
        self._runner = runner or _run_security

    def load(self) -> bytearray:
        try:
            completed = self._runner(
                [
                    "security",
                    "find-generic-password",
                    "-s",
                    self._service,
                    "-a",
                    self._account,
                    "-w",
                ]
            )
        except (OSError, FileNotFoundError) as exc:
            raise TriageError(Codes.KEY_MISSING, detail={"source": self.name}) from exc
        if completed.returncode != 0 or not completed.stdout.strip():
            raise TriageError(Codes.KEY_MISSING, detail={"source": self.name})
        return parse_key_hex(completed.stdout)


def _run_security(args: list[str]) -> subprocess.CompletedProcess[str]:  # pragma: no cover - macOS
    return subprocess.run(args, capture_output=True, text=True, timeout=10, check=False)


def build_key_source(settings, environ: Mapping[str, str] | None = None) -> KeySource:
    source = settings.crypto.key_source
    if source == "file":
        if settings.crypto.key_file is None:  # pragma: no cover - config guarantees
            raise TriageError(Codes.CONFIG_INVALID, detail={"key": "crypto.key_file"})
        return FileKeySource(settings.crypto.key_file)
    if source == "env":
        return EnvKeySource(environ)
    if source == "keychain":
        return KeychainKeySource(
            settings.crypto.keychain_service,
            settings.crypto.keychain_account,
        )
    raise TriageError(Codes.CONFIG_INVALID, detail={"key": "crypto.key_source"})


def build_kek(settings, environ: Mapping[str, str] | None = None) -> Kek:
    source = build_key_source(settings, environ)
    key = source.load()
    return Kek(
        key,
        key_id=key_id_for(key),
        version=settings.crypto.associated_data_version,
        mlock=settings.crypto.mlock,
        key_id_source=source.name,
    )


def init_key_file(path: Path, *, mode: int, dir_mode: int = 0o700) -> Path:
    """Create a new 32-byte hex key file. Never overwrites an existing key."""
    import secrets

    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True, mode=dir_mode)
    os.chmod(parent, dir_mode)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
    except FileExistsError as exc:
        raise TriageError(Codes.KEY_INVALID, detail={"reason": "key file exists"}) from exc
    key = secrets.token_bytes(KEY_BYTES)
    try:
        os.write(fd, key.hex().encode("ascii") + b"\n")
    finally:
        os.close(fd)
    os.chmod(path, mode)
    return path
