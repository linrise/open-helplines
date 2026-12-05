# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from pathlib import Path

import pytest
from conftest import CONFIG_DIR, write_config

from open_helplines_triage.config import load_settings
from open_helplines_triage.errors import Codes, TriageError


def test_defaults_are_loopback_and_lan_off(settings):
    assert settings.server.host == "127.0.0.1"
    assert settings.lan.enabled is False
    assert settings.loopback_only is True
    assert settings.egress.http_allowlist == ()
    assert settings.crypto.algorithm == "AES-256-GCM"
    assert settings.storage.db_path.parent == settings.storage.data_dir


def test_missing_config_file(tmp_path: Path):
    with pytest.raises(TriageError) as info:
        load_settings(tmp_path / "nope.toml", environ={})
    assert info.value.code == Codes.CONFIG_MISSING


def test_missing_key_is_reported_by_name(tmp_path: Path):
    path = write_config(tmp_path)
    text = path.read_text(encoding="utf-8").replace("port = 0\n", "")
    path.write_text(text, encoding="utf-8")
    with pytest.raises(TriageError) as info:
        load_settings(path, environ={})
    assert info.value.code == Codes.CONFIG_MISSING
    assert info.value.detail["key"] == "server.port"


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.0.10", "example.com"])
def test_non_loopback_bind_is_refused(tmp_path: Path, host: str):
    path = write_config(tmp_path, server={"host": host})
    with pytest.raises(TriageError) as info:
        load_settings(path, environ={})
    assert info.value.code == Codes.CONFIG_UNSAFE
    assert info.value.detail["key"] == "server.host"


def test_lan_mode_needs_one_concrete_interface(tmp_path: Path):
    path = write_config(tmp_path, lan={"enabled": True})
    with pytest.raises(TriageError) as info:
        load_settings(path, environ={})
    assert info.value.code == Codes.CONFIG_UNSAFE
    assert info.value.detail["key"] == "lan.bind_host"


def test_lan_mode_refuses_wildcard(tmp_path: Path):
    path = write_config(tmp_path, lan={"enabled": True, "bind_host": "0.0.0.0"})
    with pytest.raises(TriageError) as info:
        load_settings(path, environ={})
    assert info.value.code == Codes.CONFIG_UNSAFE


def test_env_override(tmp_path: Path):
    path = write_config(tmp_path)
    settings = load_settings(path, environ={"TRIAGE_SERVER__PORT": "9091"})
    assert settings.server.port == 9091


def test_dotenv_override_and_real_env_wins(tmp_path: Path):
    path = write_config(tmp_path)
    (path.parent / ".env").write_text(
        "TRIAGE_SERVER__PORT=9301\nTRIAGE_LOGGING__LEVEL=WARNING\n", encoding="utf-8"
    )
    settings = load_settings(path, environ={})
    assert settings.server.port == 9301
    assert settings.logging.level == "WARNING"
    settings = load_settings(path, environ={"TRIAGE_SERVER__PORT": "9302"})
    assert settings.server.port == 9302


def test_unknown_algorithm_is_refused(tmp_path: Path):
    path = write_config(tmp_path, crypto={"algorithm": "AES-256-CBC"})
    with pytest.raises(TriageError) as info:
        load_settings(path, environ={})
    assert info.value.detail["key"] == "crypto.algorithm"


def test_key_length_and_nonce_layout_are_fixed(tmp_path: Path):
    path = write_config(tmp_path, crypto={"key_bytes": 16})
    with pytest.raises(TriageError) as info:
        load_settings(path, environ={})
    assert info.value.detail["key"] == "crypto.key_bytes"

    path = write_config(tmp_path, crypto={"nonce_prefix_bytes": 8})
    with pytest.raises(TriageError) as info:
        load_settings(path, environ={})
    assert info.value.detail["key"] == "crypto.nonce_prefix_bytes"


def test_file_mode_is_octal(tmp_path: Path):
    path = write_config(tmp_path)
    settings = load_settings(path, environ={})
    assert settings.storage.file_mode == 0o600
    assert settings.storage.dir_mode == 0o700

    bad = write_config(tmp_path, storage={"file_mode": "rw-r--r--"})
    with pytest.raises(TriageError):
        load_settings(bad, environ={})


def test_redacted_settings_hold_no_paths_or_keys(settings):
    redacted = settings.redacted()
    text = repr(redacted)
    assert "master" not in text
    assert str(settings.base_dir) not in text


def test_shipped_config_is_valid():
    settings = load_settings(CONFIG_DIR / "triage.toml", environ={})
    assert settings.server.port == 8787
    assert settings.lan.enabled is False
