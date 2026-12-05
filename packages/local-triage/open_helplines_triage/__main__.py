# SPDX-License-Identifier: Apache-2.0
"""CLI entry point: serve the loopback API, ingest a file, or print the self-check."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .app import build_context
from .config import load_settings
from .errors import TriageError
from .keystore import build_kek, init_key_file
from .logsafe import configure_logging, harden_process, install_exception_hooks, log_event
from .netguard import EgressPolicy, egress_selfcheck, install_egress_guard
from .server import TriageServer


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="triage", description="local triage scaffold")
    parser.add_argument("--config", type=Path, default=None, help="path to triage.toml")
    parser.add_argument("--init-key", action="store_true", help="create the master key file")
    parser.add_argument("--selfcheck", action="store_true", help="run the egress self-check")
    parser.add_argument(
        "--ingest",
        type=Path,
        nargs="*",
        default=None,
        help="ingest these files instead of serving",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    settings = load_settings(args.config)
    harden_process()

    if args.init_key:
        if settings.crypto.key_source != "file" or settings.crypto.key_file is None:
            print("key_source is not 'file'; nothing to create", file=sys.stderr)
            return 2
        path = init_key_file(settings.crypto.key_file, mode=settings.storage.file_mode)
        print(f"master key written: {path.name} (mode {settings.storage.file_mode:o})")
        return 0

    policy = EgressPolicy.from_settings(settings)
    install_egress_guard(policy)
    selfcheck = egress_selfcheck(policy)
    print(selfcheck.label_ko())
    if not selfcheck.blocked:
        print("egress guard failed; refusing to start", file=sys.stderr)
        return 3
    if args.selfcheck:
        print(json.dumps(selfcheck.as_dict(), ensure_ascii=False))
        return 0

    logger, redactor = configure_logging(settings)
    install_exception_hooks(logger)
    kek = build_kek(settings)
    context = build_context(settings, kek=kek, logger=logger, redactor=redactor)

    if args.ingest is not None:
        exit_code = 0
        for path in args.ingest:
            result = context.ingestor.ingest_path(path)
            print(json.dumps(result.to_dict(), ensure_ascii=False))
            if not result.ok:
                exit_code = 1
        context.store.close()
        kek.close()
        return exit_code

    server = TriageServer(context)
    host, port = server.start()
    print(f"listening on http://{host}:{port} (token: {context.token_path.name})")
    log_event(logger, "server_start", bind=f"{host}:{port}", result="ok")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("stopping")
    finally:
        server.stop()
        context.store.close()
        kek.close()
        log_event(logger, "server_stop", result="ok")
    return 0


if __name__ == "__main__":  # pragma: no cover
    try:
        raise SystemExit(main())
    except TriageError as error:
        print(error.code, file=sys.stderr)
        raise SystemExit(1) from error
