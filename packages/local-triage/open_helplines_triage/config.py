# SPDX-License-Identifier: Apache-2.0
"""Configuration loading.

Source of truth is ``config/triage.toml`` (a data file, not code). Overrides come
from ``TRIAGE_<SECTION>__<KEY>`` environment variables or a ``.env`` file, so the
package itself contains no tunable default. Anything missing or unsafe stops the
process at load time with ``E_CONFIG_MISSING`` / ``E_CONFIG_INVALID`` /
``E_CONFIG_UNSAFE``.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - 3.10 only
    import tomli as tomllib  # type: ignore[no-redef]

from .errors import Codes, TriageError

ENV_PREFIX = "TRIAGE_"
DEFAULT_CONFIG_NAME = "config/triage.toml"
CONFIG_ENV = "TRIAGE_CONFIG"

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_WILDCARD_HOSTS = frozenset({"0.0.0.0", "::", "*"})
_JOURNAL_MODES = frozenset({"DELETE", "TRUNCATE", "PERSIST", "MEMORY", "WAL", "OFF"})
_TEMP_STORES = frozenset({"DEFAULT", "FILE", "MEMORY"})


def _missing(key: str) -> TriageError:
    return TriageError(Codes.CONFIG_MISSING, detail={"key": key})


def _invalid(key: str, reason: str) -> TriageError:
    return TriageError(Codes.CONFIG_INVALID, detail={"key": key, "reason": reason})


def _unsafe(key: str, reason: str) -> TriageError:
    return TriageError(Codes.CONFIG_UNSAFE, detail={"key": key, "reason": reason})


@dataclass(frozen=True)
class ServerSettings:
    host: str
    port: int
    token_bytes: int
    max_body_bytes: int
    allowed_hosts: tuple[str, ...]
    allowed_origins: tuple[str, ...]
    access_log: bool


@dataclass(frozen=True)
class LanSettings:
    enabled: bool
    bind_host: str
    pairing_store: Path | None
    session_rekey_seconds: int
    session_rekey_frames: int


@dataclass(frozen=True)
class StorageSettings:
    data_dir: Path
    db_path: Path
    blob_dir: Path
    file_mode: int
    dir_mode: int
    journal_mode: str
    temp_store: str
    busy_timeout_ms: int
    synchronous: str


@dataclass(frozen=True)
class CryptoSettings:
    algorithm: str
    key_source: str
    key_file: Path | None
    keychain_service: str
    keychain_account: str
    key_bytes: int
    nonce_prefix_bytes: int
    nonce_counter_bytes: int
    mlock: bool
    associated_data_version: str


@dataclass(frozen=True)
class LoggingSettings:
    file: Path
    level: str
    hmac_bytes: int
    third_party_level: str
    max_value_chars: int
    console: bool


@dataclass(frozen=True)
class EgressSettings:
    http_allowlist: tuple[str, ...]
    loopback_allowed: bool
    allow_loopback_ports: tuple[int, ...]
    probe_hosts: tuple[str, ...]
    probe_port: int
    probe_dns: str


@dataclass(frozen=True)
class ParserSettings:
    timeout_seconds: int
    max_input_bytes: int
    zip_max_entries: int
    zip_max_ratio: int
    zip_max_uncompressed_bytes: int
    max_output_bytes: int
    memory_limit_bytes: int
    max_value_chars: int
    decode_candidates: tuple[str, ...]
    sandbox_enabled: bool
    sandbox_exec: str
    csv_sniff_delimiter: bool
    csv_max_rows: int
    pdf_max_pages: int
    profile_file: Path


@dataclass(frozen=True)
class TriageSettings:
    rules_file: Path
    schema_file: Path
    passed_tense_window_chars: int
    negation_window_chars: int


@dataclass(frozen=True)
class Settings:
    config_path: Path
    base_dir: Path
    server: ServerSettings
    lan: LanSettings
    storage: StorageSettings
    crypto: CryptoSettings
    logging: LoggingSettings
    egress: EgressSettings
    parser: ParserSettings
    triage: TriageSettings

    @property
    def loopback_only(self) -> bool:
        return not self.lan.enabled

    def redacted(self) -> dict[str, Any]:
        """Settings safe to print: no key material, no absolute home paths."""
        return {
            "server": {"host": self.server.host, "port": self.server.port},
            "lan": {"enabled": self.lan.enabled},
            "storage": {"db_file": self.storage.db_path.name},
            "crypto": {
                "algorithm": self.crypto.algorithm,
                "key_source": self.crypto.key_source,
            },
            "egress": {"http_allowlist": len(self.egress.http_allowlist)},
            "parser": {"timeout_seconds": self.parser.timeout_seconds},
        }


# --------------------------------------------------------------------------- #
# raw mapping helpers
# --------------------------------------------------------------------------- #


def _get(raw: Mapping[str, Any], dotted: str) -> Any:
    node: Any = raw
    for part in dotted.split("."):
        if not isinstance(node, Mapping) or part not in node:
            raise _missing(dotted)
        node = node[part]
    return node


def _as_bool(value: Any, key: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in {"1", "true", "yes", "on"}:
        return True
    if isinstance(value, str) and value.strip().lower() in {"0", "false", "no", "off"}:
        return False
    raise _invalid(key, "expected boolean")


def _as_int(value: Any, key: str) -> int:
    if isinstance(value, bool):
        raise _invalid(key, "expected integer")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"-?\d+", value.strip()):
        return int(value.strip())
    raise _invalid(key, "expected integer")


def _as_str(value: Any, key: str) -> str:
    if isinstance(value, str):
        return value
    raise _invalid(key, "expected string")


def _as_str_list(value: Any, key: str) -> tuple[str, ...]:
    if isinstance(value, str):
        items = [part.strip() for part in value.split(",") if part.strip()]
        return tuple(items)
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return tuple(value)
    raise _invalid(key, "expected list of strings")


def _as_int_list(value: Any, key: str) -> tuple[int, ...]:
    if isinstance(value, str):
        items = [part.strip() for part in value.split(",") if part.strip()]
        return tuple(_as_int(item, key) for item in items)
    if isinstance(value, list):
        return tuple(_as_int(item, key) for item in value)
    raise _invalid(key, "expected list of integers")


def _as_mode(value: Any, key: str) -> int:
    text = _as_str(value, key).strip()
    if text.startswith("0o"):
        text = text[2:]
    elif text.startswith("0") and len(text) > 1:
        text = text[1:]
    try:
        mode = int(text, 8)
    except ValueError as exc:  # pragma: no cover - defensive
        raise _invalid(key, "expected octal file mode") from exc
    if mode < 0 or mode > 0o777:
        raise _invalid(key, "file mode out of range")
    return mode


def _path(value: Any, key: str, base: Path) -> Path:
    text = _as_str(value, key).strip()
    if not text:
        raise _invalid(key, "empty path")
    candidate = Path(text)
    return candidate if candidate.is_absolute() else (base / candidate).resolve()


# --------------------------------------------------------------------------- #
# .env / env overrides
# --------------------------------------------------------------------------- #


def load_dotenv(path: Path, environ: Mapping[str, str]) -> dict[str, str]:
    """Read KEY=VALUE lines; real environment wins over the file."""
    values: dict[str, str] = {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, raw = line.partition("=")
            key = key.strip()
            raw = raw.strip().strip('"').strip("'")
            if key:
                values[key] = raw
    values.update({k: v for k, v in environ.items() if k.startswith(ENV_PREFIX)})
    return values


def _apply_env_overrides(raw: dict[str, Any], overrides: Mapping[str, str]) -> dict[str, Any]:
    for env_key, env_value in overrides.items():
        if not env_key.startswith(ENV_PREFIX) or env_key in {CONFIG_ENV, "TRIAGE_MASTER_KEY"}:
            continue
        parts = [p for p in env_key[len(ENV_PREFIX):].split("__") if p]
        if len(parts) < 2:
            continue
        node = raw
        for part in parts[:-1]:
            section = part.lower()
            child = node.get(section)
            if not isinstance(child, dict):
                child = {}
                node[section] = child
            node = child
        node[parts[-1].lower()] = env_value
    return raw


# --------------------------------------------------------------------------- #
# public loader
# --------------------------------------------------------------------------- #


def resolve_config_path(explicit: Path | str | None, environ: Mapping[str, str]) -> Path:
    if explicit is not None:
        return Path(explicit).expanduser().resolve()
    from_env = environ.get(CONFIG_ENV)
    if from_env:
        return Path(from_env).expanduser().resolve()
    return (Path.cwd() / DEFAULT_CONFIG_NAME).resolve()


def load_settings(
    explicit: Path | str | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> Settings:
    env = dict(os.environ) if environ is None else dict(environ)
    config_path = resolve_config_path(explicit, env)
    if not config_path.is_file():
        raise TriageError(Codes.CONFIG_MISSING, detail={"key": "config_file"})

    dotenv = load_dotenv(config_path.parent / ".env", env)
    try:
        raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise _invalid("config_file", "toml parse error") from exc
    raw = _apply_env_overrides(raw, dotenv)

    base = _path(_get(raw, "base_dir"), "base_dir", config_path.parent)

    lan_enabled = _as_bool(_get(raw, "lan.enabled"), "lan.enabled")
    lan_bind = _as_str(_get(raw, "lan.bind_host"), "lan.bind_host").strip()
    pairing_raw = _as_str(_get(raw, "lan.pairing_store"), "lan.pairing_store").strip()

    server_host = _as_str(_get(raw, "server.host"), "server.host").strip()
    if not lan_enabled and server_host not in _LOOPBACK_HOSTS:
        raise _unsafe("server.host", "must be a loopback address while lan.enabled is false")
    if lan_enabled:
        if not lan_bind:
            raise _unsafe("lan.bind_host", "required when lan.enabled is true")
        if lan_bind in _WILDCARD_HOSTS:
            raise _unsafe("lan.bind_host", "wildcard bind is never allowed")
        if server_host in _WILDCARD_HOSTS:
            raise _unsafe("server.host", "wildcard bind is never allowed")

    port = _as_int(_get(raw, "server.port"), "server.port")
    if not 0 <= port <= 65535:
        raise _invalid("server.port", "out of range")  # 0 = ephemeral (tests, one-shot runs)

    token_bytes = _as_int(_get(raw, "server.token_bytes"), "server.token_bytes")
    if token_bytes < 16:
        raise _invalid("server.token_bytes", "must be >= 16")
    max_body = _as_int(_get(raw, "server.max_body_bytes"), "server.max_body_bytes")
    if max_body <= 0:
        raise _invalid("server.max_body_bytes", "must be positive")

    data_dir = _path(_get(raw, "storage.data_dir"), "storage.data_dir", base)
    db_path = data_dir / _as_str(_get(raw, "storage.db_file"), "storage.db_file")
    blob_dir = data_dir / _as_str(_get(raw, "storage.blob_dir"), "storage.blob_dir")
    journal_mode = _as_str(_get(raw, "storage.journal_mode"), "storage.journal_mode").upper()
    if journal_mode not in _JOURNAL_MODES:
        raise _invalid("storage.journal_mode", "unknown mode")
    temp_store = _as_str(_get(raw, "storage.temp_store"), "storage.temp_store").upper()
    if temp_store not in _TEMP_STORES:
        raise _invalid("storage.temp_store", "unknown mode")
    sync = _as_str(_get(raw, "storage.synchronous"), "storage.synchronous").upper()
    if sync not in {"OFF", "NORMAL", "FULL", "EXTRA"}:
        raise _invalid("storage.synchronous", "unknown mode")

    algorithm = _as_str(_get(raw, "crypto.algorithm"), "crypto.algorithm").strip()
    if algorithm != "AES-256-GCM":
        raise _invalid("crypto.algorithm", "only AES-256-GCM is supported")
    key_source = _as_str(_get(raw, "crypto.key_source"), "crypto.key_source").strip()
    if key_source not in {"file", "env", "keychain"}:
        raise _invalid("crypto.key_source", "file|env|keychain")
    key_file_raw = _as_str(_get(raw, "crypto.key_file"), "crypto.key_file").strip()
    key_file = _path(key_file_raw, "crypto.key_file", base) if key_file_raw else None
    if key_source == "file" and key_file is None:
        raise _invalid("crypto.key_file", "required for key_source=file")
    key_bytes = _as_int(_get(raw, "crypto.key_bytes"), "crypto.key_bytes")
    prefix_bytes = _as_int(_get(raw, "crypto.nonce_prefix_bytes"), "crypto.nonce_prefix_bytes")
    counter_bytes = _as_int(_get(raw, "crypto.nonce_counter_bytes"), "crypto.nonce_counter_bytes")
    if key_bytes != 32:
        raise _invalid("crypto.key_bytes", "AES-256 requires 32")
    if prefix_bytes != 4 or counter_bytes != 8 or prefix_bytes + counter_bytes != 12:
        raise _invalid(
            "crypto.nonce_prefix_bytes", "GCM nonce must be 4-byte prefix + 8-byte counter"
        )

    log_file = _path(_get(raw, "logging.file"), "logging.file", base)
    hmac_bytes = _as_int(_get(raw, "logging.hmac_bytes"), "logging.hmac_bytes")
    if not 4 <= hmac_bytes <= 32:
        raise _invalid("logging.hmac_bytes", "4..32")
    level = _as_str(_get(raw, "logging.level"), "logging.level").upper()
    if level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        raise _invalid("logging.level", "unknown level")

    timeout = _as_int(_get(raw, "parser.timeout_seconds"), "parser.timeout_seconds")
    if not 1 <= timeout <= 120:
        raise _invalid("parser.timeout_seconds", "1..120")
    max_input = _as_int(_get(raw, "parser.max_input_bytes"), "parser.max_input_bytes")
    for key in (
        "parser.zip_max_entries",
        "parser.zip_max_ratio",
        "parser.zip_max_uncompressed_bytes",
        "parser.max_output_bytes",
        "parser.memory_limit_bytes",
        "parser.max_value_chars",
        "parser.csv_max_rows",
        "parser.pdf_max_pages",
    ):
        if _as_int(_get(raw, key), key) <= 0:
            raise _invalid(key, "must be positive")

    decode_candidates = _as_str_list(
        _get(raw, "parser.decode_candidates"), "parser.decode_candidates"
    )
    if not decode_candidates:
        raise _invalid("parser.decode_candidates", "empty")

    parser = ParserSettings(
        timeout_seconds=timeout,
        max_input_bytes=max_input,
        zip_max_entries=_as_int(_get(raw, "parser.zip_max_entries"), "parser.zip_max_entries"),
        zip_max_ratio=_as_int(_get(raw, "parser.zip_max_ratio"), "parser.zip_max_ratio"),
        zip_max_uncompressed_bytes=_as_int(
            _get(raw, "parser.zip_max_uncompressed_bytes"), "parser.zip_max_uncompressed_bytes"
        ),
        max_output_bytes=_as_int(_get(raw, "parser.max_output_bytes"), "parser.max_output_bytes"),
        memory_limit_bytes=_as_int(
            _get(raw, "parser.memory_limit_bytes"), "parser.memory_limit_bytes"
        ),
        max_value_chars=_as_int(
            _get(raw, "parser.max_value_chars"), "parser.max_value_chars"
        ),
        decode_candidates=decode_candidates,
        sandbox_enabled=_as_bool(_get(raw, "parser.sandbox_enabled"), "parser.sandbox_enabled"),
        sandbox_exec=_as_str(_get(raw, "parser.sandbox_exec"), "parser.sandbox_exec"),
        csv_sniff_delimiter=_as_bool(
            _get(raw, "parser.csv_sniff_delimiter"), "parser.csv_sniff_delimiter"
        ),
        csv_max_rows=_as_int(_get(raw, "parser.csv_max_rows"), "parser.csv_max_rows"),
        pdf_max_pages=_as_int(_get(raw, "parser.pdf_max_pages"), "parser.pdf_max_pages"),
        profile_file=_path(_get(raw, "parser.profile.file"), "parser.profile.file", base),
    )

    triage = TriageSettings(
        rules_file=_path(_get(raw, "triage.rules_file"), "triage.rules_file", base),
        schema_file=_path(_get(raw, "triage.schema_file"), "triage.schema_file", base),
        passed_tense_window_chars=_as_int(
            _get(raw, "triage.passed_tense_window_chars"), "triage.passed_tense_window_chars"
        ),
        negation_window_chars=_as_int(
            _get(raw, "triage.negation_window_chars"), "triage.negation_window_chars"
        ),
    )

    return Settings(
        config_path=config_path,
        base_dir=base,
        server=ServerSettings(
            host=server_host,
            port=port,
            token_bytes=token_bytes,
            max_body_bytes=max_body,
            allowed_hosts=_as_str_list(_get(raw, "server.allowed_hosts"), "server.allowed_hosts"),
            allowed_origins=_as_str_list(
                _get(raw, "server.allowed_origins"), "server.allowed_origins"
            ),
            access_log=_as_bool(_get(raw, "server.access_log"), "server.access_log"),
        ),
        lan=LanSettings(
            enabled=lan_enabled,
            bind_host=lan_bind,
            pairing_store=_path(pairing_raw, "lan.pairing_store", base) if pairing_raw else None,
            session_rekey_seconds=_as_int(
                _get(raw, "lan.session_rekey_seconds"), "lan.session_rekey_seconds"
            ),
            session_rekey_frames=_as_int(
                _get(raw, "lan.session_rekey_frames"), "lan.session_rekey_frames"
            ),
        ),
        storage=StorageSettings(
            data_dir=data_dir,
            db_path=db_path,
            blob_dir=blob_dir,
            file_mode=_as_mode(_get(raw, "storage.file_mode"), "storage.file_mode"),
            dir_mode=_as_mode(_get(raw, "storage.dir_mode"), "storage.dir_mode"),
            journal_mode=journal_mode,
            temp_store=temp_store,
            busy_timeout_ms=_as_int(
                _get(raw, "storage.busy_timeout_ms"), "storage.busy_timeout_ms"
            ),
            synchronous=sync,
        ),
        crypto=CryptoSettings(
            algorithm=algorithm,
            key_source=key_source,
            key_file=key_file,
            keychain_service=_as_str(
                _get(raw, "crypto.keychain_service"), "crypto.keychain_service"
            ),
            keychain_account=_as_str(
                _get(raw, "crypto.keychain_account"), "crypto.keychain_account"
            ),
            key_bytes=key_bytes,
            nonce_prefix_bytes=prefix_bytes,
            nonce_counter_bytes=counter_bytes,
            mlock=_as_bool(_get(raw, "crypto.mlock"), "crypto.mlock"),
            associated_data_version=_as_str(
                _get(raw, "crypto.associated_data_version"), "crypto.associated_data_version"
            ),
        ),
        logging=LoggingSettings(
            file=log_file,
            level=level,
            hmac_bytes=hmac_bytes,
            third_party_level=_as_str(
                _get(raw, "logging.third_party_level"), "logging.third_party_level"
            ).upper(),
            max_value_chars=_as_int(
                _get(raw, "logging.max_value_chars"), "logging.max_value_chars"
            ),
            console=_as_bool(_get(raw, "logging.console"), "logging.console"),
        ),
        egress=EgressSettings(
            http_allowlist=_as_str_list(
                _get(raw, "egress.http_allowlist"), "egress.http_allowlist"
            ),
            loopback_allowed=_as_bool(
                _get(raw, "egress.loopback_allowed"), "egress.loopback_allowed"
            ),
            allow_loopback_ports=_as_int_list(
                _get(raw, "egress.allow_loopback_ports"), "egress.allow_loopback_ports"
            ),
            probe_hosts=_as_str_list(_get(raw, "egress.probe_hosts"), "egress.probe_hosts"),
            probe_port=_as_int(_get(raw, "egress.probe_port"), "egress.probe_port"),
            probe_dns=_as_str(_get(raw, "egress.probe_dns"), "egress.probe_dns"),
        ),
        parser=parser,
        triage=triage,
    )
