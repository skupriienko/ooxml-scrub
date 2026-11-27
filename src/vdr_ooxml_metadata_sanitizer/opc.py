"""Open Packaging Conventions (ISO/IEC 29500-2) security guards, XML parsing, and graph integrity."""

from __future__ import annotations

import io
import posixpath
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from vdr_ooxml_metadata_sanitizer.models import LeakFinding, OoxmlFormat, RiskCategory, Severity

MAX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
MAX_COMPRESSION_RATIO = 100.0

CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"
REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
OFFICE_REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
S_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
W15_NS = "http://schemas.microsoft.com/office/word/2012/wordml"
P_NS = "http://schemas.openxmlformats.org/presentationml/2006/main"
A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"
CP_NS = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
DC_NS = "http://purl.org/dc/elements/1.1/"
DCTERMS_NS = "http://purl.org/dc/terms/"
EP_NS = "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"

_NAMESPACES: dict[str, str] = {
    "": S_NS,
    "r": OFFICE_REL_NS,
    "w": W_NS,
    "w15": W15_NS,
    "p": P_NS,
    "a": A_NS,
    "cp": CP_NS,
    "dc": DC_NS,
    "dcterms": DCTERMS_NS,
}
for _prefix, _uri in _NAMESPACES.items():
    if _prefix:
        ET.register_namespace(_prefix, _uri)


class SecurityViolationError(ValueError):
    """Raised when an archive violates Zip-Slip, ZIP bomb, or XXE/DOCTYPE security checks."""


class SanitizationError(ValueError):
    """Raised when sanitization cannot produce a valid OOXML package."""


def validate_archive_entry_path(entry_name: str) -> str:
    """Validate an archive member path against Zip-Slip traversal, absolute paths, and drive prefixes."""
    if not entry_name:
        raise SecurityViolationError("Empty archive entry path is forbidden (Zip-Slip)")
    if entry_name.startswith("/") or entry_name.startswith("\\") or "\\" in entry_name:
        raise SecurityViolationError(f"Unsafe Zip-Slip path with slash/backslash: {entry_name!r}")
    if ":" in entry_name:
        raise SecurityViolationError(f"Unsafe Zip-Slip drive prefix in path: {entry_name!r}")
    parts = entry_name.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise SecurityViolationError(f"Unsafe Zip-Slip traversal segment in path: {entry_name!r}")
    return entry_name


def assert_no_xxe(xml_bytes: bytes, part_path: str) -> None:
    """Reject <!DOCTYPE or <!ENTITY declarations before invoking xml.etree.ElementTree."""
    lowered = xml_bytes.lower()
    if b"<!doctype" in lowered or b"<!entity" in lowered:
        raise SecurityViolationError(f"XXE / DOCTYPE declaration forbidden in {part_path}")


def parse_xml_safe(xml_bytes: bytes, part_path: str) -> ET.Element:
    """Parse XML bytes after verifying absence of XXE/DOCTYPE declarations."""
    assert_no_xxe(xml_bytes, part_path)
    try:
        return ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        raise SanitizationError(f"Malformed XML in {part_path}: {exc}") from exc


def serialize_xml(root: ET.Element, *, default_namespace: str | None = None) -> bytes:
    """Serialize an ElementTree root element to UTF-8 XML bytes."""
    if default_namespace is not None:
        ET.register_namespace("", default_namespace)
    result: bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    return result


def read_opc_package(
    source: bytes | Path,
    *,
    max_uncompressed_bytes: int = MAX_UNCOMPRESSED_BYTES,
    max_ratio: float = MAX_COMPRESSION_RATIO,
) -> dict[str, bytes]:
    """Read and validate an OOXML ZIP archive into an in-memory part map."""
    raw = source.read_bytes() if isinstance(source, Path) else source
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw), "r")
    except zipfile.BadZipFile as exc:
        raise SecurityViolationError(f"Invalid ZIP/OOXML container: {exc}") from exc

    parts: dict[str, bytes] = {}
    total_uncompressed = 0
    with zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = validate_archive_entry_path(info.filename)
            total_uncompressed += info.file_size
            if total_uncompressed > max_uncompressed_bytes:
                raise SecurityViolationError(
                    f"ZIP bomb guard: uncompressed size {total_uncompressed} exceeds limit {max_uncompressed_bytes}"
                )
            if info.file_size > 65_536:
                comp = max(info.compress_size, 1)
                ratio = info.file_size / comp
                if ratio > max_ratio:
                    raise SecurityViolationError(
                        f"ZIP bomb guard: compression ratio {ratio:.1f}:1 exceeds {max_ratio:.1f}:1 in {name}"
                    )
            data = zf.read(info.filename)
            if len(data) > max_uncompressed_bytes:
                raise SecurityViolationError(f"ZIP bomb guard: extracted size exceeds {max_uncompressed_bytes}")
            if name.endswith((".xml", ".rels")):
                assert_no_xxe(data, name)
            parts[name] = data
    return parts


def inspect_archive(
    path: Path,
    *,
    max_uncompressed_bytes: int = MAX_UNCOMPRESSED_BYTES,
    max_ratio: float = MAX_COMPRESSION_RATIO,
) -> dict[str, bytes]:
    """Read and security-validate an archive from disk."""
    return read_opc_package(path, max_uncompressed_bytes=max_uncompressed_bytes, max_ratio=max_ratio)


def write_opc_package(parts: dict[str, bytes]) -> bytes:
    """Write an in-memory part map to a deterministic OPC ZIP archive."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(parts.keys()):
            zf.writestr(name, parts[name])
    return buf.getvalue()


def detect_ooxml_format(parts: dict[str, bytes], filename: str = "") -> OoxmlFormat:
    """Detect whether an OPC package is .xlsx, .docx, or .pptx."""
    if "xl/workbook.xml" in parts:
        return OoxmlFormat.XLSX
    if "word/document.xml" in parts:
        return OoxmlFormat.DOCX
    if "ppt/presentation.xml" in parts:
        return OoxmlFormat.PPTX
    suffix = Path(filename).suffix.lower()
    if suffix == ".xlsx":
        return OoxmlFormat.XLSX
    if suffix == ".docx":
        return OoxmlFormat.DOCX
    if suffix == ".pptx":
        return OoxmlFormat.PPTX
    raise SanitizationError("Unsupported or unrecognized OOXML package (expected .xlsx, .docx, or .pptx)")


def _owner_dir_for_rels(rels_path: str) -> str:
    """Return the OPC base directory for resolving relative Targets inside a .rels part."""
    if rels_path == "_rels/.rels":
        return ""
    parent = posixpath.dirname(rels_path)
    if parent.endswith("/_rels"):
        return parent[: -len("/_rels")]
    if parent == "_rels":
        return ""
    return parent


def resolve_rel_target(rels_path: str, target: str) -> str:
    """Resolve an OPC relationship Target relative to its .rels owner directory."""
    if target.startswith("/"):
        return posixpath.normpath(target.lstrip("/"))
    base = _owner_dir_for_rels(rels_path)
    joined = f"{base}/{target}" if base else target
    return posixpath.normpath(joined)


def prune_opc_graph(parts: dict[str, bytes], removed_parts: set[str]) -> list[str]:
    """Remove deleted parts from [Content_Types].xml and all *.rels parts to maintain OPC integrity."""
    modified: list[str] = []

    # Remove .rels files whose owner part was deleted
    for rels_path in list(parts.keys()):
        if not rels_path.endswith(".rels") or rels_path == "_rels/.rels":
            continue
        base = _owner_dir_for_rels(rels_path)
        rels_filename = posixpath.basename(rels_path)
        owner_part = f"{base}/{rels_filename[:-5]}" if base else rels_filename[:-5]
        if owner_part in removed_parts:
            parts.pop(rels_path, None)
            removed_parts.add(rels_path)

    # Prune [Content_Types].xml Overrides
    if "[Content_Types].xml" in parts:
        ct_root = parse_xml_safe(parts["[Content_Types].xml"], "[Content_Types].xml")
        changed = False
        for override in list(ct_root.findall(f"{{{CT_NS}}}Override")):
            part_name = override.attrib.get("PartName", "").lstrip("/")
            if part_name in removed_parts:
                ct_root.remove(override)
                changed = True
        if changed:
            parts["[Content_Types].xml"] = serialize_xml(ct_root, default_namespace=CT_NS)
            modified.append("[Content_Types].xml")

    # Prune all remaining *.rels files
    for rels_path in sorted(list(parts.keys())):
        if not rels_path.endswith(".rels"):
            continue
        rels_root = parse_xml_safe(parts[rels_path], rels_path)
        changed = False
        for rel in list(rels_root.findall(f"{{{REL_NS}}}Relationship")):
            if rel.attrib.get("TargetMode") == "External":
                continue
            target = rel.attrib.get("Target", "")
            resolved = resolve_rel_target(rels_path, target)
            if resolved in removed_parts:
                rels_root.remove(rel)
                changed = True
        if changed:
            parts[rels_path] = serialize_xml(rels_root, default_namespace=REL_NS)
            modified.append(rels_path)

    return modified


def scrub_doc_props(parts: dict[str, bytes], *, sanitize: bool) -> tuple[list[LeakFinding], set[str], list[str]]:
    """Inspect and optionally scrub docProps/core.xml, docProps/app.xml, and docProps/custom.xml."""
    findings: list[LeakFinding] = []
    removed: set[str] = set()
    modified: list[str] = []

    if "docProps/core.xml" in parts:
        core_root = parse_xml_safe(parts["docProps/core.xml"], "docProps/core.xml")
        core_tags = {
            f"{{{DC_NS}}}creator": "Author",
            f"{{{CP_NS}}}lastModifiedBy": "LastModifiedBy",
            f"{{{DC_NS}}}description": "Description",
            f"{{{CP_NS}}}keywords": "Keywords",
            f"{{{CP_NS}}}revision": "Revision",
        }
        core_changed = False
        for tag, label in core_tags.items():
            elem = core_root.find(tag)
            if elem is not None and elem.text and elem.text.strip():
                findings.append(
                    LeakFinding(
                        rule_id="OPC-PROPS-CORE",
                        category=RiskCategory.DOCUMENT_PROPERTIES,
                        severity=Severity.MEDIUM,
                        part_path="docProps/core.xml",
                        summary=f"Core property {label} contains identifying metadata",
                        risk_prevented="Prevents author, partner, and revision history leakage",
                        remediation=f"Clear {label} in docProps/core.xml",
                        sample_excerpt=elem.text.strip()[:80],
                    )
                )
                if sanitize:
                    elem.text = ""
                    core_changed = True
        if sanitize and core_changed:
            parts["docProps/core.xml"] = serialize_xml(core_root)
            modified.append("docProps/core.xml")

    if "docProps/app.xml" in parts:
        app_root = parse_xml_safe(parts["docProps/app.xml"], "docProps/app.xml")
        app_changed = False
        for field in ("Company", "Manager", "HyperlinkBase"):
            elem = app_root.find(f"{{{EP_NS}}}{field}")
            if elem is not None and elem.text and elem.text.strip():
                findings.append(
                    LeakFinding(
                        rule_id="OPC-PROPS-APP",
                        category=RiskCategory.DOCUMENT_PROPERTIES,
                        severity=Severity.MEDIUM,
                        part_path="docProps/app.xml",
                        summary=f"Extended property {field} exposes organization or UNC path",
                        risk_prevented="Prevents firm name, manager, and internal UNC path exposure",
                        remediation=f"Clear {field} in docProps/app.xml",
                        sample_excerpt=elem.text.strip()[:80],
                    )
                )
                if sanitize:
                    elem.text = ""
                    app_changed = True
        if sanitize and app_changed:
            parts["docProps/app.xml"] = serialize_xml(app_root, default_namespace=EP_NS)
            modified.append("docProps/app.xml")

    if "docProps/custom.xml" in parts:
        findings.append(
            LeakFinding(
                rule_id="OPC-PROPS-CUSTOM",
                category=RiskCategory.DOCUMENT_PROPERTIES,
                severity=Severity.HIGH,
                part_path="docProps/custom.xml",
                summary="Custom document properties part present",
                risk_prevented="Prevents internal deal codes and DMS classification tags from leaking",
                remediation="Delete docProps/custom.xml and prune OPC references",
            )
        )
        if sanitize:
            parts.pop("docProps/custom.xml", None)
            removed.add("docProps/custom.xml")

    return findings, removed, modified
