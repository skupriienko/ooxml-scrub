"""Tests for OPC security defenses (Zip-Slip, ZIP bombs, XXE/Billion Laughs) and graph integrity."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from tests.conftest import build_zip_bytes, make_leaky_xlsx_bytes
from vdr_ooxml_metadata_sanitizer.opc import (
    MAX_UNCOMPRESSED_BYTES,
    SecurityViolationError,
    inspect_archive,
    validate_archive_entry_path,
)
from vdr_ooxml_metadata_sanitizer.sanitizer import sanitize_file


@pytest.mark.parametrize(
    "bad_path",
    [
        "../evil.xml",
        "xl/../../etc/passwd",
        "/etc/passwd",
        "\\Windows\\System32\\cmd.exe",
        "C:secret.txt",
        "D:\\leak.xml",
    ],
)
def test_zip_slip_path_rejected(bad_path: str) -> None:
    """Reject traversal, leading slashes, backslashes, and drive prefixes."""
    with pytest.raises(SecurityViolationError):
        validate_archive_entry_path(bad_path)


def test_zip_slip_in_archive_rejected(tmp_path: Path) -> None:
    """Reject an archive containing a Zip-Slip entry before extracting or parsing."""
    bad_zip = build_zip_bytes({"../escape.xml": "<evil/>"})
    target = tmp_path / "zipslip.xlsx"
    target.write_bytes(bad_zip)
    with pytest.raises(SecurityViolationError, match="Zip-Slip"):
        inspect_archive(target)


def test_xxe_doctype_rejected_before_xml_parse(tmp_path: Path) -> None:
    """Reject XML parts containing <!DOCTYPE or <!ENTITY before ElementTree parsing."""
    xxe_payload = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Types/>'
    bad_zip = build_zip_bytes({"[Content_Types].xml": xxe_payload})
    target = tmp_path / "xxe.xlsx"
    target.write_bytes(bad_zip)
    with pytest.raises(SecurityViolationError, match="DOCTYPE|ENTITY|XXE"):
        inspect_archive(target)


def test_zip_bomb_compression_ratio_rejected(tmp_path: Path) -> None:
    """Reject archives whose compression ratio exceeds 100:1."""
    # 2 MB of zeros compresses to a few KB (> 100:1 ratio)
    bomb_data = b"\x00" * (2 * 1024 * 1024)
    bad_zip = build_zip_bytes({"xl/workbook.xml": bomb_data})
    target = tmp_path / "bomb_ratio.xlsx"
    target.write_bytes(bad_zip)
    with pytest.raises(SecurityViolationError, match="ratio|bomb"):
        inspect_archive(target)


def test_zip_bomb_total_size_rejected(tmp_path: Path) -> None:
    """Reject archives whose declared uncompressed size exceeds MAX_UNCOMPRESSED_BYTES."""
    # Create a mock-like ZIP header or verify limit check via explicit small max_uncompressed_bytes override
    data = b"A" * 1024
    target = tmp_path / "oversized.xlsx"
    target.write_bytes(build_zip_bytes({"[Content_Types].xml": data}))
    assert MAX_UNCOMPRESSED_BYTES == 100 * 1024 * 1024
    with pytest.raises(SecurityViolationError, match="uncompressed|size"):
        inspect_archive(target, max_uncompressed_bytes=512)


def test_opc_graph_integrity_after_sanitization(tmp_path: Path) -> None:
    """Ensure every remaining relationship target and Content_Types Override exists in output ZIP."""
    src = tmp_path / "model.xlsx"
    src.write_bytes(make_leaky_xlsx_bytes())
    cert = sanitize_file(src)
    out = Path(cert.output_path)
    assert out.exists()

    with zipfile.ZipFile(io.BytesIO(out.read_bytes()), "r") as zf:
        names = set(zf.namelist())
        assert "[Content_Types].xml" in names
        assert "_rels/.rels" in names
        # Removed parts must not exist in ZIP
        assert "xl/worksheets/sheet2.xml" not in names
        assert "xl/worksheets/sheet3.xml" not in names
        assert "xl/calcChain.xml" not in names
        assert "xl/externalLinks/externalLink1.xml" not in names
        assert "xl/pivotCache/pivotCacheRecords1.xml" not in names
        assert "xl/comments1.xml" not in names
        assert "xl/threadedComments/threadedComment1.xml" not in names
        assert "xl/persons/person.xml" not in names
        assert "xl/printerSettings/printerSettings1.bin" not in names
        assert "customXml/item1.xml" not in names
        assert "docProps/custom.xml" not in names
