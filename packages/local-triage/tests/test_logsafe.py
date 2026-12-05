# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import logging
import stat

import pytest

from open_helplines_triage.logsafe import (
    Redactor,
    configure_logging,
    install_exception_hooks,
    log_event,
)


def read(path) -> str:
    return path.read_text(encoding="utf-8")


def test_unknown_fields_are_dropped(settings, canary: str):
    logger, _ = configure_logging(settings)
    log_event(logger, "ingest", text=canary, arbitrary=canary)
    content = read(settings.logging.file)
    assert canary not in content
    assert "arbitrary" not in content


def test_invalid_value_for_a_whitelisted_field_is_replaced(settings, canary: str):
    logger, _ = configure_logging(settings)
    log_event(logger, "ingest", adapter=canary, event=canary)
    content = read(settings.logging.file)
    assert canary not in content
    assert '"-"' in content


def test_whitelisted_fields_and_counts_survive(settings):
    logger, redactor = configure_logging(settings)
    log_event(
        logger,
        "ingest",
        adapter="docx@0.1",
        format="docx",
        bytes=1024,
        count=3,
        result="ok",
    )
    content = read(settings.logging.file)
    assert '"adapter":"docx@0.1"' in content
    assert '"count":3' in content


def test_correlation_ref_is_stable_and_irreversible(settings):
    _, redactor = configure_logging(settings)
    first = redactor.ref("같은 문장")
    second = redactor.ref("같은 문장")
    other = redactor.ref("다른 문장")
    assert first == second != other
    assert "같은" not in first
    assert len(first) == settings.logging.hmac_bytes * 2


def test_third_party_loggers_are_silenced(settings, canary: str):
    logger, _ = configure_logging(settings)
    logging.getLogger("pdfminer").error("file %s", canary)
    log_event(logger, "ingest", result="ok")
    assert canary not in read(settings.logging.file)


def test_exception_hook_never_logs_the_message(settings, canary: str):
    logger, _ = configure_logging(settings)
    install_exception_hooks(logger)
    import sys

    try:
        raise ValueError(canary)
    except ValueError:
        sys.excepthook(*sys.exc_info())
    content = read(settings.logging.file)
    assert canary not in content
    assert '"exception":"ValueError"' in content


def test_log_files_are_private(settings):
    configure_logging(settings)
    assert stat.S_IMODE(settings.logging.file.stat().st_mode) == 0o600
    salt = settings.logging.file.with_name(settings.logging.file.name + ".salt")
    assert stat.S_IMODE(salt.stat().st_mode) == 0o600


def test_redactor_rejects_short_salt():
    with pytest.raises(ValueError):
        Redactor(b"short", hmac_bytes=8)
