"""SpreadsheetML (.xlsx, ISO/IEC 29500-1 Section 18) inspector and sanitizer."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from vdr_ooxml_metadata_sanitizer.models import LeakFinding, RiskCategory, Severity
from vdr_ooxml_metadata_sanitizer.opc import (
    OFFICE_REL_NS,
    REL_NS,
    S_NS,
    SanitizationError,
    parse_xml_safe,
    resolve_rel_target,
    serialize_xml,
)

EXTERNAL_FORMULA_RE = re.compile(r"\[[0-9]+\]")


def process_xlsx(parts: dict[str, bytes], *, sanitize: bool) -> tuple[list[LeakFinding], set[str], list[str]]:
    """Inspect and optionally sanitize a SpreadsheetML (.xlsx) package."""
    findings: list[LeakFinding] = []
    removed_parts: set[str] = set()
    modified_parts: list[str] = []

    wb_path = "xl/workbook.xml"
    wb_rels_path = "xl/_rels/workbook.xml.rels"
    wb_root = parse_xml_safe(parts[wb_path], wb_path)

    rel_targets: dict[str, str] = {}
    wb_rels_root: ET.Element | None = None
    if wb_rels_path in parts:
        wb_rels_root = parse_xml_safe(parts[wb_rels_path], wb_rels_path)
        for rel in wb_rels_root.findall(f"{{{REL_NS}}}Relationship"):
            rid = rel.attrib.get("Id", "")
            target = rel.attrib.get("Target", "")
            rel_targets[rid] = resolve_rel_target(wb_rels_path, target)

    # 1. Hidden and veryHidden worksheets
    sheets_elem = wb_root.find(f"{{{S_NS}}}sheets")
    removed_sheet_names: set[str] = set()
    visible_count = 0
    wb_changed = False

    if sheets_elem is not None:
        for sheet in list(sheets_elem.findall(f"{{{S_NS}}}sheet")):
            state = sheet.attrib.get("state", "visible")
            name = sheet.attrib.get("name", "")
            rid = sheet.attrib.get(f"{{{OFFICE_REL_NS}}}id", "")
            if state in {"hidden", "veryHidden"}:
                target_part = rel_targets.get(rid, wb_path)
                findings.append(
                    LeakFinding(
                        rule_id="XLSX-HIDDEN-SHEET",
                        category=RiskCategory.HIDDEN_WORKSHEET,
                        severity=Severity.CRITICAL,
                        part_path=target_part,
                        summary=f"Worksheet '{name}' has state='{state}'",
                        risk_prevented=(
                            "Prevents confidential comp tables, side letters, or payroll sheets from leaking"
                        ),
                        remediation=f"Remove '{name}' worksheet part, workbook entry, and OPC relationships",
                        sample_excerpt=name,
                    )
                )
                removed_sheet_names.add(name)
                if sanitize:
                    sheets_elem.remove(sheet)
                    wb_changed = True
                    if target_part in parts:
                        parts.pop(target_part, None)
                        removed_parts.add(target_part)
            else:
                visible_count += 1

    if sanitize and visible_count == 0:
        raise SanitizationError("Cannot sanitize workbook: at least one visible worksheet must remain")

    # 2. Scrub definedNames referencing removed sheets or external [n]! workbooks
    defined_names = wb_root.find(f"{{{S_NS}}}definedNames")
    if defined_names is not None:
        for dn in list(defined_names.findall(f"{{{S_NS}}}definedName")):
            dn_text = dn.text or ""
            dn_name = dn.attrib.get("name", "")
            refs_removed = any(f"{sname}!" in dn_text or f"'{sname}'!" in dn_text for sname in removed_sheet_names)
            refs_external = bool(EXTERNAL_FORMULA_RE.search(dn_text))
            if refs_removed or refs_external:
                findings.append(
                    LeakFinding(
                        rule_id="XLSX-DEFINED-NAME",
                        category=RiskCategory.EXTERNAL_LINK if refs_external else RiskCategory.HIDDEN_WORKSHEET,
                        severity=Severity.HIGH,
                        part_path=wb_path,
                        summary=f"Defined name '{dn_name}' references removed or external sheet",
                        risk_prevented="Prevents formula reference leakage and broken Excel repair dialogs",
                        remediation=f"Remove definedName '{dn_name}' from xl/workbook.xml",
                        sample_excerpt=dn_text[:80],
                    )
                )
                if sanitize:
                    defined_names.remove(dn)
                    wb_changed = True

    # 3. External workbook links & <externalReferences>
    ext_refs = wb_root.find(f"{{{S_NS}}}externalReferences")
    if ext_refs is not None:
        findings.append(
            LeakFinding(
                rule_id="XLSX-EXT-REFS",
                category=RiskCategory.EXTERNAL_LINK,
                severity=Severity.HIGH,
                part_path=wb_path,
                summary="Workbook contains <externalReferences> to external files",
                risk_prevented="Prevents local filesystem paths and external workbook names from leaking",
                remediation="Remove <externalReferences> from xl/workbook.xml",
            )
        )
        if sanitize:
            wb_root.remove(ext_refs)
            wb_changed = True

    for part_name in sorted(list(parts.keys())):
        if part_name.startswith("xl/externalLinks/"):
            findings.append(
                LeakFinding(
                    rule_id="XLSX-EXT-LINK-PART",
                    category=RiskCategory.EXTERNAL_LINK,
                    severity=Severity.HIGH,
                    part_path=part_name,
                    summary=f"External link part {part_name} present",
                    risk_prevented="Prevents external file path and cached external cell leakage",
                    remediation=f"Delete {part_name}",
                )
            )
            if sanitize:
                parts.pop(part_name, None)
                removed_parts.add(part_name)

    # Neutralize external [n]! formulas in remaining worksheets while preserving <v> cached values
    for part_name in sorted(list(parts.keys())):
        if part_name.startswith("xl/worksheets/") and part_name.endswith(".xml"):
            ws_root = parse_xml_safe(parts[part_name], part_name)
            ws_changed = False
            for cell in ws_root.findall(f".//{{{S_NS}}}c"):
                formula = cell.find(f"{{{S_NS}}}f")
                if formula is not None and formula.text and EXTERNAL_FORMULA_RE.search(formula.text):
                    findings.append(
                        LeakFinding(
                            rule_id="XLSX-EXT-FORMULA",
                            category=RiskCategory.EXTERNAL_LINK,
                            severity=Severity.HIGH,
                            part_path=part_name,
                            summary=f"Cell {cell.attrib.get('r', '?')} contains external workbook formula",
                            risk_prevented="Prevents #REF! errors and external workbook filename disclosure",
                            remediation="Strip <f> external formula while preserving cached <v> value",
                            sample_excerpt=formula.text[:80],
                        )
                    )
                    if sanitize:
                        cell.remove(formula)
                        ws_changed = True
            if sanitize and ws_changed:
                parts[part_name] = serialize_xml(ws_root, default_namespace=S_NS)
                modified_parts.append(part_name)

    # 4. calcChain.xml removal and <calcPr fullCalcOnLoad="1"/>
    if "xl/calcChain.xml" in parts and sanitize:
        parts.pop("xl/calcChain.xml", None)
        removed_parts.add("xl/calcChain.xml")
        calc_pr = wb_root.find(f"{{{S_NS}}}calcPr")
        if calc_pr is None:
            calc_pr = ET.SubElement(wb_root, f"{{{S_NS}}}calcPr")
        calc_pr.attrib["fullCalcOnLoad"] = "1"
        wb_changed = True

    if sanitize and wb_changed:
        parts[wb_path] = serialize_xml(wb_root, default_namespace=S_NS)
        modified_parts.append(wb_path)

    # 5. PivotTable cache records & saveData="0" / refreshOnLoad="1"
    for part_name in sorted(list(parts.keys())):
        if part_name.startswith("xl/pivotCache/pivotCacheRecords") and part_name.endswith(".xml"):
            findings.append(
                LeakFinding(
                    rule_id="XLSX-PIVOT-RECORDS",
                    category=RiskCategory.PIVOT_CACHE,
                    severity=Severity.CRITICAL,
                    part_path=part_name,
                    summary=f"PivotTable historical cache records {part_name} present",
                    risk_prevented="Prevents deleted source rows and customer PII inside PivotTable cache from leaking",
                    remediation="Delete pivotCacheRecords*.xml and set saveData='0' on pivotCacheDefinition",
                )
            )
            if sanitize:
                parts.pop(part_name, None)
                removed_parts.add(part_name)
        elif part_name.startswith("xl/pivotCache/pivotCacheDefinition") and part_name.endswith(".xml"):
            if sanitize:
                pdef_root = parse_xml_safe(parts[part_name], part_name)
                pdef_root.attrib["saveData"] = "0"
                pdef_root.attrib["refreshOnLoad"] = "1"
                parts[part_name] = serialize_xml(pdef_root, default_namespace=S_NS)
                modified_parts.append(part_name)

    # 6. Comments, threaded comments, persons, printer settings, customXml
    for part_name in sorted(list(parts.keys())):
        if (
            (part_name.startswith("xl/comments") and part_name.endswith(".xml"))
            or part_name.startswith("xl/threadedComments/")
            or part_name == "xl/persons/person.xml"
        ):
            findings.append(
                LeakFinding(
                    rule_id="XLSX-COMMENTS-PII",
                    category=RiskCategory.COMMENTS,
                    severity=Severity.HIGH,
                    part_path=part_name,
                    summary=f"Spreadsheet comments or employee identity part {part_name} present",
                    risk_prevented="Prevents internal review comments and analyst email/displayName PII leakage",
                    remediation=f"Delete {part_name} and prune OPC references",
                )
            )
            if sanitize:
                parts.pop(part_name, None)
                removed_parts.add(part_name)
        elif part_name.startswith("xl/printerSettings/"):
            findings.append(
                LeakFinding(
                    rule_id="XLSX-PRINTER-UNC",
                    category=RiskCategory.PRINTER_SETTINGS,
                    severity=Severity.MEDIUM,
                    part_path=part_name,
                    summary=f"Binary printer settings {part_name} may embed internal UNC print server paths",
                    risk_prevented="Prevents internal Windows print server and network topology leakage",
                    remediation=f"Delete {part_name}",
                )
            )
            if sanitize:
                parts.pop(part_name, None)
                removed_parts.add(part_name)
        elif part_name.startswith("customXml/"):
            findings.append(
                LeakFinding(
                    rule_id="XLSX-CUSTOM-XML",
                    category=RiskCategory.CUSTOM_XML,
                    severity=Severity.MEDIUM,
                    part_path=part_name,
                    summary=f"Custom XML part {part_name} present",
                    risk_prevented="Prevents hidden DMS/CRM metadata payloads from leaking",
                    remediation=f"Delete {part_name}",
                )
            )
            if sanitize:
                parts.pop(part_name, None)
                removed_parts.add(part_name)

    return findings, removed_parts, modified_parts
