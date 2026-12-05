# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from open_helplines_triage.errors import Codes


def test_pdf_text_layer_is_mapped(make_pdf, ingestor, store):
    path = make_pdf(["date: 2026-12-05 14:30", "operator: A321", "note: follow up next week"])
    result = ingestor.ingest_path(path)
    assert result.ok, result.error_code
    record = store.get_case(result.case_ref)
    assert record["occurred_at"] == "2026-12-05T14:30:00+09:00"
    assert record["operator"] == "A321"
    assert "follow up" in record["text"]
    assert record["source"]["adapter_id"] == "pdf"


def test_encrypted_pdf_is_reported_not_swallowed(make_pdf, ingestor):
    path = make_pdf(["secret"], encrypted=True)
    result = ingestor.ingest_path(path)
    assert result.ok is False
    assert result.error_code == Codes.ENCRYPTED_DOC


def test_scanned_pdf_warns(make_pdf, ingestor, store):
    path = make_pdf([""])
    result = ingestor.ingest_path(path)
    assert result.ok
    record = store.get_case(result.case_ref)
    assert Codes.W_SCANNED_PDF in record["warnings"]


def test_page_limit_is_reported(make_pdf, tmp_path, kek):

    from conftest import write_config

    from open_helplines_triage.config import load_settings
    from open_helplines_triage.pipeline import Ingestor
    from open_helplines_triage.store import CaseStore

    config_path = write_config(tmp_path, parser={"pdf_max_pages": 1})
    settings = load_settings(config_path, environ={})
    store = CaseStore(settings, kek).open()
    try:
        ingestor = Ingestor(settings, store, kek=kek)
        path = make_pdf([["page one"], ["page two"]], pages=2)
        result = ingestor.ingest_path(path)
        assert result.ok, result.error_code
        record = store.get_case(result.case_ref)
        assert Codes.W_PARTIAL in record["warnings"]
    finally:
        store.close()
