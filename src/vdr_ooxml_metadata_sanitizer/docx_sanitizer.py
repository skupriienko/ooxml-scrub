"""WordprocessingML (.docx, ISO/IEC 29500-1 Section 17) inspector and sanitizer."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from vdr_ooxml_metadata_sanitizer.models import LeakFinding, RiskCategory, Severity
from vdr_ooxml_metadata_sanitizer.opc import REL_NS, W_NS, parse_xml_safe, serialize_xml

REVISION_CHANGE_TAGS = (
    f"{{{W_NS}}}rPrChange",
    f"{{{W_NS}}}pPrChange",
    f"{{{W_NS}}}sectPrChange",
    f"{{{W_NS}}}tblPrChange",
    f"{{{W_NS}}}trPrChange",
    f"{{{W_NS}}}tcPrChange",
)


def _remove_elements_by_tag(root: ET.Element, target_tags: set[str]) -> int:
    """Remove all descendant elements matching target_tags and return count removed."""
    removed = 0
    for parent in root.iter():
        for child in list(parent):
            if child.tag in target_tags:
                parent.remove(child)
                removed += 1
    return removed


def _unwrap_ins_elements(root: ET.Element) -> int:
    """Unwrap <w:ins> elements in-place, preserving accepted child runs."""
    unwrapped = 0
    ins_tag = f"{{{W_NS}}}ins"
    for parent in root.iter():
        children = list(parent)
        for child in children:
            if child.tag == ins_tag:
                idx = list(parent).index(child)
                inner_children = list(child)
                parent.remove(child)
                for offset, inner in enumerate(inner_children):
                    parent.insert(idx + offset, inner)
                unwrapped += 1
    return unwrapped


def _remove_hidden_runs(root: ET.Element) -> int:
    """Remove <w:r> elements containing <w:vanish/> or <w:webHidden/>."""
    removed = 0
    r_tag = f"{{{W_NS}}}r"
    vanish_tag = f"{{{W_NS}}}vanish"
    web_hidden_tag = f"{{{W_NS}}}webHidden"
    for parent in root.iter():
        for child in list(parent):
            if child.tag == r_tag and (
                child.find(f".//{vanish_tag}") is not None or child.find(f".//{web_hidden_tag}") is not None
            ):
                parent.remove(child)
                removed += 1
    return removed


def process_docx(parts: dict[str, bytes], *, sanitize: bool) -> tuple[list[LeakFinding], set[str], list[str]]:
    """Inspect and optionally sanitize a WordprocessingML (.docx) package."""
    findings: list[LeakFinding] = []
    removed_parts: set[str] = set()
    modified_parts: list[str] = []

    doc_path = "word/document.xml"
    doc_root = parse_xml_safe(parts[doc_path], doc_path)

    # 1. Tracked changes: <w:del>, <w:ins>, *Change
    del_elems = doc_root.findall(f".//{{{W_NS}}}del")
    ins_elems = doc_root.findall(f".//{{{W_NS}}}ins")
    change_count = sum(len(doc_root.findall(f".//{tag}")) for tag in REVISION_CHANGE_TAGS)
    if del_elems or ins_elems or change_count:
        del_texts = [t.text for t in doc_root.findall(f".//{{{W_NS}}}delText") if t.text]
        findings.append(
            LeakFinding(
                rule_id="DOCX-TRACKED-CHANGES",
                category=RiskCategory.TRACKED_CHANGES,
                severity=Severity.CRITICAL,
                part_path=doc_path,
                summary=(
                    f"Tracked changes detected ({len(del_elems)} deletions, "
                    f"{len(ins_elems)} insertions, {change_count} formatting revisions)"
                ),
                risk_prevented="Prevents deleted negotiation fallbacks and redline history from leaking",
                remediation="Delete <w:del>, unwrap <w:ins>, and strip *Change formatting revision tags",
                sample_excerpt="; ".join(del_texts)[:80] if del_texts else None,
            )
        )

    # 2. Hidden text (<w:vanish/> / <w:webHidden/>)
    vanish_count = len(doc_root.findall(f".//{{{W_NS}}}vanish")) + len(doc_root.findall(f".//{{{W_NS}}}webHidden"))
    if vanish_count:
        findings.append(
            LeakFinding(
                rule_id="DOCX-HIDDEN-TEXT",
                category=RiskCategory.HIDDEN_TEXT,
                severity=Severity.HIGH,
                part_path=doc_path,
                summary=f"Hidden text runs detected ({vanish_count} vanish/webHidden markers)",
                risk_prevented="Prevents invisible text blocks from being extracted by buyers",
                remediation="Remove runs with <w:vanish/> or <w:webHidden/>",
            )
        )

    # 3. Comment range markers
    comment_marker_tags = {
        f"{{{W_NS}}}commentRangeStart",
        f"{{{W_NS}}}commentRangeEnd",
        f"{{{W_NS}}}commentReference",
    }
    marker_count = sum(len(doc_root.findall(f".//{tag}")) for tag in comment_marker_tags)
    if marker_count:
        findings.append(
            LeakFinding(
                rule_id="DOCX-COMMENT-MARKERS",
                category=RiskCategory.COMMENTS,
                severity=Severity.HIGH,
                part_path=doc_path,
                summary=f"Comment anchor markers detected ({marker_count} markers)",
                risk_prevented="Prevents orphaned comment anchors and Word repair prompts",
                remediation="Remove commentRangeStart, commentRangeEnd, and commentReference tags",
            )
        )

    if sanitize and (del_elems or ins_elems or change_count or vanish_count or marker_count):
        _remove_elements_by_tag(doc_root, {f"{{{W_NS}}}del", *REVISION_CHANGE_TAGS, *comment_marker_tags})
        _unwrap_ins_elements(doc_root)
        _remove_hidden_runs(doc_root)
        parts[doc_path] = serialize_xml(doc_root, default_namespace=W_NS)
        modified_parts.append(doc_path)

    # 4. word/comments*.xml and word/people.xml
    for part_name in sorted(list(parts.keys())):
        if (part_name.startswith("word/comments") and part_name.endswith(".xml")) or part_name == "word/people.xml":
            findings.append(
                LeakFinding(
                    rule_id="DOCX-COMMENTS-PART",
                    category=RiskCategory.COMMENTS,
                    severity=Severity.CRITICAL,
                    part_path=part_name,
                    summary=f"Word comments or people part {part_name} present",
                    risk_prevented="Prevents internal legal review comments and author identities from leaking",
                    remediation=f"Delete {part_name}",
                )
            )
            if sanitize:
                parts.pop(part_name, None)
                removed_parts.add(part_name)
        elif part_name.startswith("customXml/"):
            findings.append(
                LeakFinding(
                    rule_id="DOCX-CUSTOM-XML",
                    category=RiskCategory.CUSTOM_XML,
                    severity=Severity.MEDIUM,
                    part_path=part_name,
                    summary=f"Custom XML part {part_name} present",
                    risk_prevented="Prevents embedded DMS/CRM metadata from leaking",
                    remediation=f"Delete {part_name}",
                )
            )
            if sanitize:
                parts.pop(part_name, None)
                removed_parts.add(part_name)

    # 5. word/settings.xml (<w:rsids>, <w:attachedTemplate>) & word/_rels/settings.xml.rels
    settings_path = "word/settings.xml"
    if settings_path in parts:
        settings_root = parse_xml_safe(parts[settings_path], settings_path)
        rsids = settings_root.findall(f".//{{{W_NS}}}rsids")
        attached = settings_root.findall(f".//{{{W_NS}}}attachedTemplate")
        if rsids:
            findings.append(
                LeakFinding(
                    rule_id="DOCX-RSIDS",
                    category=RiskCategory.TRACKED_CHANGES,
                    severity=Severity.MEDIUM,
                    part_path=settings_path,
                    summary="Revision Save IDs (<w:rsids>) present in word/settings.xml",
                    risk_prevented="Prevents editing session fingerprinting",
                    remediation="Strip <w:rsids> from word/settings.xml",
                )
            )
        if attached:
            findings.append(
                LeakFinding(
                    rule_id="DOCX-ATTACHED-TEMPLATE",
                    category=RiskCategory.EXTERNAL_LINK,
                    severity=Severity.HIGH,
                    part_path=settings_path,
                    summary="External attachedTemplate reference in word/settings.xml",
                    risk_prevented="Prevents internal law-firm NAS/UNC template path disclosure",
                    remediation="Strip <w:attachedTemplate> and external attachedTemplate relationship",
                )
            )
        if sanitize and (rsids or attached):
            _remove_elements_by_tag(settings_root, {f"{{{W_NS}}}rsids", f"{{{W_NS}}}attachedTemplate"})
            parts[settings_path] = serialize_xml(settings_root, default_namespace=W_NS)
            modified_parts.append(settings_path)

    settings_rels_path = "word/_rels/settings.xml.rels"
    if settings_rels_path in parts:
        srels_root = parse_xml_safe(parts[settings_rels_path], settings_rels_path)
        srels_changed = False
        for rel in list(srels_root.findall(f"{{{REL_NS}}}Relationship")):
            rel_type = rel.attrib.get("Type", "")
            if rel_type.endswith("/attachedTemplate") or rel.attrib.get("TargetMode") == "External":
                findings.append(
                    LeakFinding(
                        rule_id="DOCX-EXTERNAL-TEMPLATE-REL",
                        category=RiskCategory.EXTERNAL_LINK,
                        severity=Severity.HIGH,
                        part_path=settings_rels_path,
                        summary="External attachedTemplate relationship in word/_rels/settings.xml.rels",
                        risk_prevented="Prevents internal UNC/file:// template paths from leaking",
                        remediation="Remove external attachedTemplate relationship",
                        sample_excerpt=rel.attrib.get("Target", "")[:80],
                    )
                )
                if sanitize:
                    srels_root.remove(rel)
                    srels_changed = True
        if sanitize and srels_changed:
            parts[settings_rels_path] = serialize_xml(srels_root, default_namespace=REL_NS)
            modified_parts.append(settings_rels_path)

    return findings, removed_parts, modified_parts
