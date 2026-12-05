# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

from open_helplines_triage.errors import Codes, TriageError
from open_helplines_triage.keystore import (
    EnvKeySource,
    FileKeySource,
    KeychainKeySource,
    build_key_source,
    init_key_file,
    parse_key_hex,
)


class FakeRunner:
    def __init__(self, *, stdout: str = "", returncode: int = 0) -> None:
        self.stdout = stdout
        self.returncode = returncode
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        self.calls.append(args)
        return subprocess.CompletedProcess(args, self.returncode, self.stdout, "")


def test_init_key_file_is_0600_and_hex(tmp_path: Path):
    path = tmp_path / "keys" / "master.key"
    init_key_file(path, mode=0o600)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert len(path.read_text().strip()) == 64
    with pytest.raises(TriageError):
        init_key_file(path, mode=0o600)  # never overwrite


def test_file_source_refuses_loose_permissions(tmp_path: Path):
    path = tmp_path / "master.key"
    path.write_text("00" * 32)
    os.chmod(path, 0o644)
    with pytest.raises(TriageError) as info:
        FileKeySource(path).load()
    assert info.value.code == Codes.KEY_PERMISSION


def test_file_source_missing(tmp_path: Path):
    with pytest.raises(TriageError) as info:
        FileKeySource(tmp_path / "missing.key").load()
    assert info.value.code == Codes.KEY_MISSING


def test_env_source(tmp_path: Path):
    with pytest.raises(TriageError) as info:
        EnvKeySource({}).load()
    assert info.value.code == Codes.KEY_MISSING
    key = EnvKeySource({"TRIAGE_MASTER_KEY": "ab" * 32}).load()
    assert len(key) == 32


def test_keychain_source_uses_security_output():
    runner = FakeRunner(stdout="cd" * 32 + "\n")
    source = KeychainKeySource("svc", "acct", runner=runner)
    assert len(source.load()) == 32
    assert runner.calls[0][:2] == ["security", "find-generic-password"]


def test_keychain_missing_entry():
    with pytest.raises(TriageError) as info:
        KeychainKeySource("svc", "acct", runner=FakeRunner(returncode=44)).load()
    assert info.value.code == Codes.KEY_MISSING


def test_invalid_hex_is_refused():
    with pytest.raises(TriageError) as info:
        parse_key_hex("not-hex")
    assert info.value.code == Codes.KEY_INVALID


def test_build_key_source_follows_config(settings):
    assert isinstance(build_key_source(settings, environ={}), FileKeySource)
