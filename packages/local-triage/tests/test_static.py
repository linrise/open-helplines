# SPDX-License-Identifier: Apache-2.0
"""Static checks that hold the security contract without running anything."""

from __future__ import annotations

import ast
import re
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]
SOURCE = PACKAGE / "open_helplines_triage"
PYPROJECT = PACKAGE / "pyproject.toml"

FORBIDDEN_CLIENTS = {"requests", "httpx", "aiohttp", "urllib3"}
ALLOWED_URLLIB_MODULE = SOURCE / "netguard.py"


def python_files() -> list[Path]:
    return sorted(SOURCE.rglob("*.py"))


def imports_of(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_no_http_client_outside_the_guard():
    for path in python_files():
        modules = imports_of(path)
        for name in modules:
            root = name.split(".")[0]
            assert root not in FORBIDDEN_CLIENTS, f"{path.name} imports {name}"
            if name.startswith("urllib.request") or name.startswith("http.client"):
                assert path == ALLOWED_URLLIB_MODULE, f"{path.name} imports {name}"


def test_urllib_request_is_only_in_netguard():
    for path in python_files():
        if path == ALLOWED_URLLIB_MODULE:
            continue
        assert "urllib.request" not in path.read_text(encoding="utf-8")


def test_no_unmaintained_hwp_parser():
    assert "pyhwp" not in PYPROJECT.read_text(encoding="utf-8").lower()
    for path in python_files():
        assert not any(
            name.split(".")[0] == "pyhwp" for name in imports_of(path)
        ), f"{path.name} imports pyhwp"
        assert "import hwp5" not in path.read_text(encoding="utf-8")


def test_crypto_uses_no_weak_randomness():
    text = (SOURCE / "crypto.py").read_text(encoding="utf-8")
    assert "import random" not in text
    assert "random." not in text
    assert "secrets.token_bytes" in text


def test_no_hardcoded_runtime_tunables():
    """Ports and data paths belong to config/triage.toml, not to code."""
    for path in python_files():
        text = path.read_text(encoding="utf-8")
        assert "8787" not in text, f"{path.name} hardcodes the port"
        assert "var/data" not in text, f"{path.name} hardcodes a data path"
        assert "52428800" not in text, f"{path.name} hardcodes a size limit"


def test_master_key_is_only_read_through_the_keystore():
    for path in python_files():
        if path.name in {"keystore.py", "config.py"}:
            continue
        text = path.read_text(encoding="utf-8")
        assert "TRIAGE_MASTER_KEY" not in text, f"{path.name} touches the master key env var"


def test_no_shell_or_subprocess_outside_the_runner_and_keystore():
    allowed = {SOURCE / "parser" / "runner.py", SOURCE / "keystore.py"}
    for path in python_files():
        modules = imports_of(path)
        if "subprocess" in modules or "os.system" in modules:
            assert path in allowed, f"{path.name} spawns processes"


def test_dialling_or_sending_is_not_implemented():
    for path in python_files():
        text = path.read_text(encoding="utf-8").lower()
        for word in ("tel:", "sms:", "smtplib", "twilio", "send_message"):
            assert word not in text, f"{path.name} contains {word}"


def test_bind_hosts_are_restricted_to_loopback_constants():
    text = (SOURCE / "config.py").read_text(encoding="utf-8")
    assert "_LOOPBACK_HOSTS" in text
    assert "0.0.0.0" in text  # only in the deny-list
    assert re.search(r"_WILDCARD_HOSTS = frozenset", text)


def test_docs_and_config_carry_the_safety_gate():
    config = (PACKAGE / "config" / "triage.toml").read_text(encoding="utf-8")
    assert "127.0.0.1" in config
    assert "enabled = false" in config  # LAN default OFF
