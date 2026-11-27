"""Tests for WordprocessingML (.docx) and PresentationML (.pptx) ECMA-376 sanitization."""

from __future__ import annotations

import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import pytest

from tests.conftest import make_leaky_pptx_bytes
from vdr_ooxml_metadata_sanitizer.models import RiskCategory
from vdr_ooxml_metadata_sanitizer.opc import SanitizationError
from vdr_ooxml_metadata_sanitizer.sanitizer import inspect_file, sanitize_file


def test_docx_inspect_and_sanitize_tracked_changes_comments_hidden_text(leaky_docx_path: Path) -> None:
    """Sanitize .docx: remove <w:del>, unwrap <w:ins>, strip *Change, comments, vanish/webHidden, attachedTemplate."""
    report = inspect_file(leaky_docx_path)
    categories = {f.category for f in report.findings}
    assert RiskCategory.TRACKED_CHANGES in categories
    assert RiskCategory.COMMENTS in categories
    assert RiskCategory.HIDDEN_TEXT in categories
    assert RiskCategory.EXTERNAL_LINK in categories

    cert = sanitize_file(leaky_docx_path)
    with zipfile.ZipFile(cert.output_path, "r") as zf:
        names = set(zf.namelist())
        assert "word/comments.xml" not in names
        assert "word/people.xml" not in names

        doc_xml = ET.fromstring(zf.read("word/document.xml"))
        w_ns = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
        # No <w:del> or <w:ins> or *Change or commentRange* or vanish/webHidden
        assert doc_xml.findall(f".//{{{w_ns}}}del") == []
        assert doc_xml.findall(f".//{{{w_ns}}}ins") == []
        assert doc_xml.findall(f".//{{{w_ns}}}rPrChange") == []
        assert doc_xml.findall(f".//{{{w_ns}}}pPrChange") == []
        assert doc_xml.findall(f".//{{{w_ns}}}sectPrChange") == []
        assert doc_xml.findall(f".//{{{w_ns}}}commentRangeStart") == []
        assert doc_xml.findall(f".//{{{w_ns}}}commentRangeEnd") == []
        assert doc_xml.findall(f".//{{{w_ns}}}commentReference") == []
        assert doc_xml.findall(f".//{{{w_ns}}}vanish") == []
        assert doc_xml.findall(f".//{{{w_ns}}}webHidden") == []

        all_text = "".join(t.text or "" for t in doc_xml.findall(f".//{{{w_ns}}}t"))
        assert "$100M" in all_text
        assert "$95M" not in all_text
        assert "HIDDEN_NOTE" not in all_text
        assert "WEB_HIDDEN_NOTE" not in all_text

        settings_xml = ET.fromstring(zf.read("word/settings.xml"))
        assert settings_xml.findall(f".//{{{w_ns}}}rsids") == []
        assert settings_xml.findall(f".//{{{w_ns}}}attachedTemplate") == []

        settings_rels = ET.fromstring(zf.read("word/_rels/settings.xml.rels"))
        rel_ns = "http://schemas.openxmlformats.org/package/2006/relationships"
        assert settings_rels.findall(f".//{{{rel_ns}}}Relationship") == []


def test_pptx_inspect_and_sanitize_notes_hidden_slides_comments(leaky_pptx_path: Path) -> None:
    """Sanitize .pptx: strip speaker notes, hidden slides, and comments while keeping visible slides."""
    report = inspect_file(leaky_pptx_path)
    categories = {f.category for f in report.findings}
    assert RiskCategory.SPEAKER_NOTES in categories
    assert RiskCategory.HIDDEN_SLIDE in categories
    assert RiskCategory.COMMENTS in categories

    cert = sanitize_file(leaky_pptx_path)
    with zipfile.ZipFile(cert.output_path, "r") as zf:
        names = set(zf.namelist())
        assert "ppt/notesSlides/notesSlide1.xml" not in names
        assert "ppt/slides/slide2.xml" not in names
        assert "ppt/comments/comment1.xml" not in names
        assert "ppt/commentAuthors.xml" not in names
        assert "ppt/slides/slide1.xml" in names

        pres_xml = ET.fromstring(zf.read("ppt/presentation.xml"))
        p_ns = "http://schemas.openxmlformats.org/presentationml/2006/main"
        sld_ids = pres_xml.findall(f".//{{{p_ns}}}sldId")
        assert len(sld_ids) == 1

        slide1_rels = ET.fromstring(zf.read("ppt/slides/_rels/slide1.xml.rels"))
        rel_ns = "http://schemas.openxmlformats.org/package/2006/relationships"
        assert slide1_rels.findall(f".//{{{rel_ns}}}Relationship") == []


def test_pptx_all_slides_hidden_raises_clear_error(tmp_path: Path) -> None:
    """Refuse to produce an invalid presentation with zero visible slides."""
    bad_pptx = tmp_path / "all_hidden.pptx"
    bad_pptx.write_bytes(make_leaky_pptx_bytes(all_hidden=True))
    with pytest.raises(SanitizationError, match="visible"):
        sanitize_file(bad_pptx)
