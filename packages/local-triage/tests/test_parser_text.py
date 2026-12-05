# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from open_helplines_triage.errors import Codes


def test_txt_maps_labels_and_keeps_pii_in_extra(ingestor, store):
    data = (
        "상담일시: 2026-12-05 14:30\n"
        "연령대: 30대\n"
        "성명: 홍길동\n"
        "자유 서술: 그냥 힘들다고 하셨습니다.\n"
    ).encode()
    result = ingestor.ingest_bytes(data, filename="메모.txt")
    assert result.ok, result.error_code
    record = store.get_case(result.case_ref)
    assert record["occurred_at"] == "2026-12-05T14:30:00+09:00"
    assert record["age_band"] == "30s"
    assert record["channel"] == "unknown"
    assert "힘들다고" in record["text"]
    labels = {entry["label"]: entry for entry in record["extra"]}
    assert labels["성명"]["pii_like"] is True
    assert labels["성명"]["pointer"] == "/line/3"
    assert labels["자유 서술"]["value"] == "그냥 힘들다고 하셨습니다."


def test_txt_cp949_falls_back_with_a_warning(ingestor, store):
    data = "상담원: A123\n비고: 한국어 인코딩\n".encode("cp949")
    result = ingestor.ingest_bytes(data, filename="cp949.txt")
    assert result.ok
    record = store.get_case(result.case_ref)
    assert record["operator"] == "A123"
    assert Codes.W_ENCODING_FALLBACK in record["warnings"]
    assert any(entry["label"] == "encoding" for entry in record["extra"])


def test_csv_maps_headers_and_keeps_unknown_cells(ingestor, store):
    data = (
        "상담일시,연령대,비고,성명\n"
        "2026-12-05 14:30,40대,두 번째 통화,김영희\n"
        "2026-12-06 09:10,20대,문자 상담,이철수\n"
    ).encode()
    result = ingestor.ingest_bytes(data, filename="기록.csv")
    assert result.ok, result.error_code
    record = store.get_case(result.case_ref)
    assert record["occurred_at"] == "2026-12-05T14:30:00+09:00"
    assert record["age_band"] == "40s"
    values = {(entry["pointer"], entry["value"]) for entry in record["extra"]}
    assert ("/row/1/col/2", "두 번째 통화") in values
    assert ("/row/2/col/2", "문자 상담") in values
    # The second row's mapped values are preserved in extra, not dropped.
    assert ("/row/2/col/0", "2026-12-06 09:10") in values or any(
        entry["value"] == "2026-12-06 09:10" for entry in record["extra"]
    )
    assert any(entry.get("pii_like") for entry in record["extra"])


def test_csv_without_header_keeps_first_row(ingestor, store):
    data = "2026-12-05,30대\n2026-12-06,40대\n".encode()
    result = ingestor.ingest_bytes(data, filename="no-header.csv")
    assert result.ok
    record = store.get_case(result.case_ref)
    values = [entry["value"] for entry in record["extra"]]
    assert "2026-12-05" in values


def test_extension_is_not_trusted(make_docx, ingestor, store):
    path = make_docx(["상담일시: 2026-12-05 14:30"])
    result = ingestor.ingest_bytes(path.read_bytes(), filename="disguised.txt")
    assert result.ok
    assert result.format == "docx"
    record = store.get_case(result.case_ref)
    assert record["source"]["declared_extension"] == "txt"
    assert record["occurred_at"] == "2026-12-05T14:30:00+09:00"


def test_text_named_docx_is_still_text(ingestor, store):
    data = "상담원: B777\n".encode()
    result = ingestor.ingest_bytes(data, filename="fake.docx")
    assert result.ok
    assert result.format == "txt"


def test_long_values_are_capped_by_config(make_xlsx, ingestor, store, settings):
    long_value = "가" * 5000
    path = make_xlsx([["비고", long_value]])
    result = ingestor.ingest_path(path)
    assert result.ok, result.error_code
    record = store.get_case(result.case_ref)
    capped = record["extra"][0]["value"]
    assert len(capped) == settings.parser.max_value_chars
    assert Codes.W_PARTIAL in record["warnings"]
