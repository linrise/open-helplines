# SPDX-License-Identifier: Apache-2.0
"""Parser hardening: zip limits, XML entity refusal, size caps."""

from __future__ import annotations

import zipfile
from collections.abc import Mapping
from pathlib import PurePosixPath
from typing import Any

from lxml import etree

from ..errors import Codes, TriageError


def check_zip(zf: zipfile.ZipFile, limits: Mapping[str, Any]) -> None:
    infos = zf.infolist()
    if len(infos) > int(limits["zip_max_entries"]):
        raise TriageError(Codes.ZIP_LIMIT, detail={"reason": "entries"})
    total = 0
    for info in infos:
        name = info.filename
        parts = PurePosixPath(name.replace("\\", "/")).parts
        if name.startswith("/") or ".." in parts or "\\" in name:
            raise TriageError(Codes.ZIP_LIMIT, detail={"reason": "path"})
        ratio = info.file_size / max(info.compress_size, 1)
        if ratio > float(limits["zip_max_ratio"]):
            raise TriageError(Codes.ZIP_LIMIT, detail={"reason": "ratio"})
        total += info.file_size
        if total > int(limits["zip_max_uncompressed_bytes"]):
            raise TriageError(Codes.ZIP_LIMIT, detail={"reason": "total"})
    if not infos:
        raise TriageError(Codes.CORRUPT, detail={"reason": "empty-zip"})


def read_member(zf: zipfile.ZipFile, name: str, *, max_bytes: int) -> bytes:
    try:
        info = zf.getinfo(name)
    except KeyError as exc:
        raise TriageError(Codes.CORRUPT, detail={"reason": "missing-part"}) from exc
    if info.file_size > max_bytes:
        raise TriageError(Codes.TOO_LARGE, detail={"part": "xml"})
    with zf.open(info) as handle:
        return handle.read(max_bytes + 1)


def refuse_entities(data: bytes) -> None:
    head = data[:4096].upper()
    if b"<!DOCTYPE" in head or b"<!ENTITY" in head:
        raise TriageError(Codes.XML_ENTITY, detail={"reason": "dtd"})


def safe_xml_parser() -> etree.XMLParser:
    return etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        dtd_validation=False,
        huge_tree=False,
        recover=False,
        remove_comments=True,
    )
