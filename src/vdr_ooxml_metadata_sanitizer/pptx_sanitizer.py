"""PresentationML (.pptx, ISO/IEC 29500-1 Section 19) inspector and sanitizer."""

from __future__ import annotations

from vdr_ooxml_metadata_sanitizer.models import LeakFinding, RiskCategory, Severity
from vdr_ooxml_metadata_sanitizer.opc import (
    OFFICE_REL_NS,
    P_NS,
    REL_NS,
    SanitizationError,
    parse_xml_safe,
    resolve_rel_target,
    serialize_xml,
)


def process_pptx(parts: dict[str, bytes], *, sanitize: bool) -> tuple[list[LeakFinding], set[str], list[str]]:
    """Inspect and optionally sanitize a PresentationML (.pptx) package."""
    findings: list[LeakFinding] = []
    removed_parts: set[str] = set()
    modified_parts: list[str] = []

    pres_path = "ppt/presentation.xml"
    pres_rels_path = "ppt/_rels/presentation.xml.rels"
    pres_root = parse_xml_safe(parts[pres_path], pres_path)

    rid_to_target: dict[str, str] = {}
    if pres_rels_path in parts:
        pres_rels_root = parse_xml_safe(parts[pres_rels_path], pres_rels_path)
        for rel in pres_rels_root.findall(f"{{{REL_NS}}}Relationship"):
            rid_to_target[rel.attrib.get("Id", "")] = resolve_rel_target(pres_rels_path, rel.attrib.get("Target", ""))

    # 1. Hidden slides (<p:sld show="0">)
    sld_id_lst = pres_root.find(f"{{{P_NS}}}sldIdLst")
    visible_slides = 0
    pres_changed = False
    if sld_id_lst is not None:
        for sld_id in list(sld_id_lst.findall(f"{{{P_NS}}}sldId")):
            rid = sld_id.attrib.get(f"{{{OFFICE_REL_NS}}}id", "")
            slide_part = rid_to_target.get(rid, "")
            is_hidden = False
            if slide_part in parts:
                slide_root = parse_xml_safe(parts[slide_part], slide_part)
                if slide_root.attrib.get("show") == "0":
                    is_hidden = True
            if is_hidden:
                findings.append(
                    LeakFinding(
                        rule_id="PPTX-HIDDEN-SLIDE",
                        category=RiskCategory.HIDDEN_SLIDE,
                        severity=Severity.CRITICAL,
                        part_path=slide_part,
                        summary=f"Hidden slide {slide_part} (show='0') detected",
                        risk_prevented="Prevents internal valuation risks or backup slides from leaking",
                        remediation="Remove hidden slide part, sldId entry, and OPC relationships",
                    )
                )
                if sanitize:
                    sld_id_lst.remove(sld_id)
                    pres_changed = True
                    parts.pop(slide_part, None)
                    removed_parts.add(slide_part)
            else:
                visible_slides += 1

    if sanitize and visible_slides == 0:
        raise SanitizationError("Cannot sanitize presentation: at least one visible slide must remain")

    if sanitize and pres_changed:
        parts[pres_path] = serialize_xml(pres_root, default_namespace=P_NS)
        modified_parts.append(pres_path)

    # 2. Speaker notes (ppt/notesSlides/notesSlide*.xml) and comments
    for part_name in sorted(list(parts.keys())):
        if part_name.startswith("ppt/notesSlides/") and part_name.endswith(".xml"):
            findings.append(
                LeakFinding(
                    rule_id="PPTX-SPEAKER-NOTES",
                    category=RiskCategory.SPEAKER_NOTES,
                    severity=Severity.HIGH,
                    part_path=part_name,
                    summary=f"Speaker notes part {part_name} present",
                    risk_prevented="Prevents confidential presenter talking points from leaking",
                    remediation=f"Delete {part_name} and prune slide notesSlide relationships",
                )
            )
            if sanitize:
                parts.pop(part_name, None)
                removed_parts.add(part_name)
        elif (
            part_name.startswith("ppt/comments/") and part_name.endswith(".xml")
        ) or part_name == "ppt/commentAuthors.xml":
            findings.append(
                LeakFinding(
                    rule_id="PPTX-COMMENTS",
                    category=RiskCategory.COMMENTS,
                    severity=Severity.HIGH,
                    part_path=part_name,
                    summary=f"Presentation comments or author identity part {part_name} present",
                    risk_prevented="Prevents internal deck review comments and author names from leaking",
                    remediation=f"Delete {part_name}",
                )
            )
            if sanitize:
                parts.pop(part_name, None)
                removed_parts.add(part_name)

    return findings, removed_parts, modified_parts
