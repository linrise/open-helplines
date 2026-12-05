# SPDX-License-Identifier: Apache-2.0
"""Parent side of the isolated parser: spawn, time-limit, kill, decode."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..errors import Codes, TriageError

PACKAGE_ROOT = Path(__file__).resolve().parents[2]


@dataclass
class ParseOutcome:
    extraction: dict[str, Any] | None
    error: TriageError | None

    @property
    def ok(self) -> bool:
        return self.error is None and self.extraction is not None


def child_env(tmp_dir: Path) -> dict[str, str]:
    """Minimal environment: no master key, no user profile, no proxy variables.

    ``PYTHONPATH`` carries the package root plus the interpreter's own
    site-packages directories, because ``HOME`` is redirected (which would
    otherwise hide a user-site installation of the parser dependencies).
    """
    site_dirs = [path for path in sys.path if path and path.endswith("site-packages")]
    pythonpath = os.pathsep.join(dict.fromkeys([str(PACKAGE_ROOT), *site_dirs]))
    return {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "PYTHONPATH": pythonpath,
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": str(tmp_dir),
        "TMPDIR": str(tmp_dir),
    }


def _seatbelt_profile(tmp_dir: Path, blob_path: Path) -> str:
    python = sys.executable
    reads = {"(subpath \"/usr/lib\")", "(subpath \"/System\")", "(subpath \"/usr/local\")"}
    reads.add(f"(subpath \"{sys.base_prefix}\")")
    reads.add(f"(subpath \"{sys.prefix}\")")
    reads.add(f"(subpath \"{PACKAGE_ROOT}\")")
    reads.add(f"(literal \"{blob_path}\")")
    return "\n".join(
        [
            "(version 1)",
            "(deny default)",
            f'(allow process-exec (literal "{python}"))',
            "(allow process-fork)",
            f"(allow file-read* {' '.join(sorted(reads))})",
            f'(allow file-read* file-write* (subpath "{tmp_dir}"))',
            "(allow sysctl-read)",
            "(allow mach-lookup)",
            "(deny network*)",
        ]
    )


class ParserRunner:
    def __init__(self, settings) -> None:
        self._settings = settings
        self._parser = settings.parser

    def _limits(self) -> dict[str, int]:
        parser = self._parser
        return {
            "max_input_bytes": parser.max_input_bytes,
            "zip_max_entries": parser.zip_max_entries,
            "zip_max_ratio": parser.zip_max_ratio,
            "zip_max_uncompressed_bytes": parser.zip_max_uncompressed_bytes,
            "max_output_bytes": parser.max_output_bytes,
            "max_value_chars": parser.max_value_chars,
            "csv_max_rows": parser.csv_max_rows,
            "pdf_max_pages": parser.pdf_max_pages,
        }

    def _argv(self, tmp_dir: Path, blob_path: Path) -> list[str]:
        base = [sys.executable, "-B", "-m", "open_helplines_triage.parser.worker"]
        if not self._parser.sandbox_enabled:
            return base
        sandbox = Path(self._parser.sandbox_exec)
        if sys.platform != "darwin" or not sandbox.exists():
            return base  # documented fallback: process + rlimits remain in force
        profile_path = tmp_dir / "sandbox.sb"
        profile_path.write_text(_seatbelt_profile(tmp_dir, blob_path), encoding="utf-8")
        return [str(sandbox), "-f", str(profile_path), *base]

    def run(self, *, data: bytes, format_name: str) -> ParseOutcome:
        parser = self._parser
        tmp_root = self._settings.storage.data_dir / "tmp"
        tmp_root.mkdir(parents=True, exist_ok=True, mode=self._settings.storage.dir_mode)
        tmp_dir = Path(tempfile.mkdtemp(prefix="parse-", dir=tmp_root))
        os.chmod(tmp_dir, self._settings.storage.dir_mode)

        input_path = tmp_dir / "input.bin"
        fd = os.open(input_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)

        job = {
            "format": format_name,
            "input_path": str(input_path),
            "profile_path": str(parser.profile_file),
            "decode_candidates": list(parser.decode_candidates),
            "options": {"csv_sniff_delimiter": parser.csv_sniff_delimiter},
            "limits": self._limits(),
            "rlimits": {
                "memory_bytes": parser.memory_limit_bytes,
                "cpu_seconds": parser.timeout_seconds,
                "fsize_bytes": 0,
            },
        }
        argv = self._argv(tmp_dir, input_path)
        try:
            outcome = self._spawn(argv, job, tmp_dir, timeout=parser.timeout_seconds)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
        return outcome

    def _spawn(
        self, argv: list[str], job: dict[str, Any], tmp_dir: Path, *, timeout: int
    ) -> ParseOutcome:
        tmp_dir.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(job, ensure_ascii=False).encode("utf-8")
        try:
            process = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=child_env(tmp_dir),
                cwd=str(tmp_dir),
                start_new_session=True,
            )
        except OSError:
            return ParseOutcome(None, TriageError(Codes.ADAPTER_FAILED, detail={"reason": "spawn"}))

        try:
            stdout, _ = process.communicate(payload, timeout=timeout)
        except subprocess.TimeoutExpired:
            self._kill(process)
            return ParseOutcome(None, TriageError(Codes.TIMEOUT, detail={"seconds": timeout}))

        if len(stdout) > self._parser.max_output_bytes:
            return ParseOutcome(None, TriageError(Codes.TOO_LARGE, detail={"part": "output"}))
        if process.returncode != 0:
            return ParseOutcome(
                None, TriageError(Codes.ADAPTER_FAILED, detail={"exit": process.returncode})
            )
        try:
            response = json.loads(stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return ParseOutcome(None, TriageError(Codes.WORKER_PROTOCOL))

        if not isinstance(response, dict) or "ok" not in response:
            return ParseOutcome(None, TriageError(Codes.WORKER_PROTOCOL))
        if response["ok"] is True:
            result = response.get("result")
            if not isinstance(result, dict):
                return ParseOutcome(None, TriageError(Codes.WORKER_PROTOCOL))
            return ParseOutcome(result, None)
        error = response.get("error") or {}
        code = str(error.get("code", Codes.ADAPTER_FAILED))
        detail = error.get("detail") if isinstance(error.get("detail"), dict) else {}
        return ParseOutcome(None, TriageError(code, detail=detail))

    @staticmethod
    def _kill(process: subprocess.Popen[bytes]) -> None:
        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL)
            else:  # pragma: no cover - non-posix
                process.kill()
        except ProcessLookupError:  # pragma: no cover - already gone
            pass
        finally:
            process.communicate()
