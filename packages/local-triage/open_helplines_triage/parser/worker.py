# SPDX-License-Identifier: Apache-2.0
"""Isolated parse worker.

Runs one job from stdin to stdout as JSON. The parent starts this module as its
own process with a minimal environment (no key material), a CPU/memory limit and
no permission to write files, so a malicious document can only hurt this process.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ..errors import Codes, TriageError
from .adapters import get_adapter
from .adapters.base import ExtractContext
from .profile import load_profile


def _set_limits(rlimits: Mapping[str, int]) -> None:
    try:
        import resource

        memory = int(rlimits.get("memory_bytes", 0))
        cpu = int(rlimits.get("cpu_seconds", 0))
        fsize = int(rlimits.get("fsize_bytes", 0))
        if memory > 0:
            resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
        if cpu > 0:
            resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
        resource.setrlimit(resource.RLIMIT_FSIZE, (fsize, fsize))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    except (ImportError, ValueError, OSError):  # pragma: no cover - platform dependent
        pass


def run_job(job: Mapping[str, Any]) -> dict[str, Any]:
    limits = dict(job["limits"])
    input_path = Path(job["input_path"])
    data = input_path.read_bytes()
    if len(data) > int(limits["max_input_bytes"]):
        raise TriageError(Codes.TOO_LARGE, detail={"limit": int(limits["max_input_bytes"])})

    context = ExtractContext(
        limits=limits,
        decode_candidates=tuple(job.get("decode_candidates", ())),
        profiles=load_profile(Path(job["profile_path"])),
        options=dict(job.get("options", {})),
    )
    adapter = get_adapter(str(job["format"]))
    extraction = adapter(data, context)
    payload = extraction.to_dict()
    encoded = json.dumps(payload, ensure_ascii=False)
    if len(encoded.encode("utf-8")) > int(limits["max_output_bytes"]):
        raise TriageError(Codes.TOO_LARGE, detail={"part": "output"})
    return payload


def main() -> int:
    raw = sys.stdin.buffer.read()
    try:
        job = json.loads(raw.decode("utf-8"))
        _set_limits(dict(job.get("rlimits", {})))
    except (ValueError, KeyError, UnicodeDecodeError):
        response = {"ok": False, "error": TriageError(Codes.WORKER_PROTOCOL).to_dict()}
        sys.stdout.write(json.dumps(response))
        return 0

    try:
        result = run_job(job)
        response = {"ok": True, "result": result}
    except TriageError as exc:
        response = {"ok": False, "error": exc.to_dict()}
    except MemoryError:
        response = {
            "ok": False,
            "error": TriageError(Codes.TOO_LARGE, detail={"part": "memory"}).to_dict(),
        }
    except BaseException as exc:  # never leak message or traceback
        response = {
            "ok": False,
            "error": TriageError(
                Codes.ADAPTER_FAILED, detail={"exception": type(exc).__name__}
            ).to_dict(),
        }
    sys.stdout.write(json.dumps(response, ensure_ascii=False))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised via subprocess
    raise SystemExit(main())
