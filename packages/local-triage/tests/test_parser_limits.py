# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import sys

from open_helplines_triage.errors import Codes
from open_helplines_triage.parser.runner import ParserRunner, child_env


def test_input_size_limit(ingestor, settings):
    data = b"x" * (settings.parser.max_input_bytes + 1)
    result = ingestor.ingest_bytes(data, filename="big.txt")
    assert result.ok is False
    assert result.error_code == Codes.TOO_LARGE


def test_zip_bomb_ratio(make_zip, ingestor):
    bomb = make_zip({"word/document.xml": b"\x00" * (4 * 1024 * 1024)})
    result = ingestor.ingest_path(bomb)
    assert result.ok is False
    assert result.error_code == Codes.ZIP_LIMIT


def test_zip_path_traversal(make_zip, ingestor):
    evil = make_zip({"../escape.txt": b"x", "word/document.xml": b"<x/>"})
    result = ingestor.ingest_path(evil)
    assert result.ok is False
    assert result.error_code == Codes.ZIP_LIMIT


def test_corrupt_docx(tmp_path, ingestor):
    path = tmp_path / "broken.docx"
    path.write_bytes(b"PK\x03\x04" + b"\x00" * 32)
    result = ingestor.ingest_path(path)
    assert result.ok is False
    assert result.error_code in {Codes.CORRUPT, Codes.FORMAT_UNSUPPORTED}


def test_unsupported_binary(tmp_path, ingestor):
    path = tmp_path / "blob.bin"
    path.write_bytes(b"\x00\x01\x02\x03" * 100)
    result = ingestor.ingest_path(path)
    assert result.ok is False
    assert result.error_code == Codes.FORMAT_UNSUPPORTED


def test_empty_file(tmp_path, ingestor):
    path = tmp_path / "empty.txt"
    path.write_bytes(b"")
    result = ingestor.ingest_path(path)
    assert result.ok is False
    assert result.error_code == Codes.CORRUPT


def test_timeout_kills_the_child(settings):
    runner = ParserRunner(settings)
    outcome = runner._spawn(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        {},
        settings.storage.data_dir,
        timeout=1,
    )
    assert outcome.error is not None
    assert outcome.error.code == Codes.TIMEOUT


def test_child_environment_has_no_secrets(settings):
    env = child_env(settings.storage.data_dir)
    assert "TRIAGE_MASTER_KEY" not in env
    assert not any("KEY" in name for name in env)
    assert env["PYTHONPATH"]


def test_worker_protocol_error(settings):
    runner = ParserRunner(settings)
    outcome = runner._spawn(
        [sys.executable, "-c", "print('not json')"],
        {},
        settings.storage.data_dir,
        timeout=5,
    )
    assert outcome.error is not None
    assert outcome.error.code == Codes.WORKER_PROTOCOL


def test_worker_reports_adapter_failure(tmp_path, settings, kek):
    from open_helplines_triage.parser.blob import BlobStore

    BlobStore(
        settings.storage.blob_dir,
        max_bytes=settings.parser.max_input_bytes,
        file_mode=settings.storage.file_mode,
        dir_mode=settings.storage.dir_mode,
        kek=kek,
    ).put(b"%PDF-1.4 not really a pdf")
    outcome = ParserRunner(settings).run(data=b"%PDF-1.4 not really a pdf", format_name="pdf")
    assert outcome.error is not None
    assert outcome.error.code in {Codes.CORRUPT, Codes.ADAPTER_FAILED}
