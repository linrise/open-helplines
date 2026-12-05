# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import pytest

from open_helplines_triage.errors import Codes, TriageError
from open_helplines_triage.logsafe import configure_logging
from open_helplines_triage.parser.blob import BlobStore


def make_store(settings, kek) -> BlobStore:
    return BlobStore(
        settings.storage.blob_dir,
        max_bytes=settings.parser.max_input_bytes,
        file_mode=settings.storage.file_mode,
        dir_mode=settings.storage.dir_mode,
        kek=kek,
    )


def test_blob_is_encrypted_at_rest(settings, kek, canary: str):
    blobs = make_store(settings, kek)
    payload = f"원문 {canary}".encode()
    ref = blobs.put(payload)
    on_disk = ref.path.read_bytes()
    assert canary.encode() not in on_disk
    assert blobs.read(ref) == payload
    assert blobs.verify(ref) is True


def test_blob_is_content_addressed_and_immutable(settings, kek):
    blobs = make_store(settings, kek)
    first = blobs.put(b"same-bytes")
    second = blobs.put(b"same-bytes")
    other = blobs.put(b"same-bytes!")
    assert first.sha256 == second.sha256 and first.path == second.path
    assert other.sha256 != first.sha256
    assert blobs.read(first) == b"same-bytes"


def test_tampered_blob_is_rejected(settings, kek):
    blobs = make_store(settings, kek)
    ref = blobs.put(b"original")
    raw = bytearray(ref.path.read_bytes())
    raw[-1] ^= 0x01
    ref.path.write_bytes(bytes(raw))
    with pytest.raises(TriageError):
        blobs.read(ref)


def test_blob_size_limit(settings, kek):
    blobs = make_store(settings, kek)
    with pytest.raises(TriageError) as info:
        blobs.put(b"x" * (settings.parser.max_input_bytes + 1))
    assert info.value.code == Codes.TOO_LARGE


def test_end_to_end_leaves_no_plaintext_in_log_or_db(make_docx, settings, store, kek, canary: str, tmp_path):
    from open_helplines_triage.pipeline import Ingestor

    logger, redactor = configure_logging(settings)
    ingestor = Ingestor(settings, store, kek=kek, logger=logger, redactor=redactor)
    path = make_docx([f"자유 서술: {canary}"], table=[["비고", canary]])
    result = ingestor.ingest_path(path)
    assert result.ok, result.error_code

    log_text = settings.logging.file.read_text(encoding="utf-8")
    assert canary not in log_text
    assert result.case_ref not in log_text  # only the HMAC prefix is logged
    db_bytes = settings.storage.db_path.read_bytes()
    assert canary.encode() not in db_bytes
    for blob in settings.storage.blob_dir.rglob("*.bin"):
        assert canary.encode() not in blob.read_bytes()

    record = store.get_case(result.case_ref)
    assert canary in record["text"]


def test_adapter_and_source_are_recorded(make_xlsx, ingestor, store):
    path = make_xlsx([["상담원", "C909"], ["비고", "확인 필요"]])
    result = ingestor.ingest_path(path)
    record = store.get_case(result.case_ref)
    assert record["source"]["adapter_id"] == "xlsx"
    assert record["source"]["adapter_ver"] == "0.1"
    assert record["source"]["sha256"] == result.sha256
    assert record["source"]["bytes"] == len(path.read_bytes())


def test_unmapped_values_are_all_kept(make_xlsx, ingestor, store):
    rows = [["상담일시", "2026-12-05 14:30"], ["미지1", "값1"], ["미지2", "값2"], ["미지3", 7]]
    path = make_xlsx(rows)
    result = ingestor.ingest_path(path)
    record = store.get_case(result.case_ref)
    values = [entry["value"] for entry in record["extra"]]
    assert result.extra_count == len(record["extra"])
    for expected in ("값1", "값2", 7):
        assert expected in values


def test_failed_ingest_keeps_quarantine_copy(tmp_path, settings, store, kek):
    from open_helplines_triage.pipeline import Ingestor

    ingestor = Ingestor(settings, store, kek=kek)
    path = tmp_path / "old.hwp"
    path.write_bytes(b"HWP Document File" + b"\x00" * 32)
    result = ingestor.ingest_path(path)
    assert result.ok is False
    assert list(settings.storage.blob_dir.rglob("*.bin"))


def test_risk_terms_are_extracted(ingestor, store):
    result = ingestor.ingest_bytes("자유 서술: 죽고 싶다고 했습니다.".encode(), filename="risk.txt")
    assert result.ok
    assert "suicidal_ideation" in result.risk_terms
    record = store.get_case(result.case_ref)
    assert "suicidal_ideation" in record["risk_terms"]
    assert record["text"].startswith("자유 서술")


def test_adapter_crash_becomes_a_reported_failure(settings, store, kek, canary: str):
    from open_helplines_triage.logsafe import configure_logging
    from open_helplines_triage.pipeline import Ingestor

    logger, redactor = configure_logging(settings)
    ingestor = Ingestor(settings, store, kek=kek, logger=logger, redactor=redactor)

    class ExplodingRunner:
        def run(self, **_kwargs):
            raise RuntimeError(canary)

    ingestor._runner = ExplodingRunner()
    result = ingestor.ingest_bytes(b"plain text", filename="x.txt")
    assert result.ok is False
    assert result.error_code == Codes.ADAPTER_FAILED
    log_text = settings.logging.file.read_text(encoding="utf-8")
    assert canary not in log_text
    assert '"exception":"RuntimeError"' in log_text
