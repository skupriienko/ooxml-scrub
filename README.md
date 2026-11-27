# VDR OOXML Metadata Sanitizer

Deterministic, non-destructive pre-upload metadata and hidden-content sanitizer for `.xlsx`, `.docx`, and `.pptx` files entering Virtual Data Rooms (`Intralinks`, `Datasite`, `Box`, `SharePoint`), built strictly to **ECMA-376 5th Edition / ISO/IEC 29500-1..4:2016**.

## Key Capabilities
- **Open Packaging Conventions (`ISO/IEC 29500-2`) Security Guards:** Rejects Zip-Slip (`..`, leading `/`, `\`, drive prefixes), ZIP bombs (`100 MB` cap, `<= 100:1` ratio), and XML XXE/Billion Laughs (`<!DOCTYPE` / `<!ENTITY`) prior to parsing, while maintaining strict `[Content_Types].xml` and `*.rels` graph integrity.
- **SpreadsheetML (`.xlsx`, `ISO/IEC 29500-1 §18`):** Strips `hidden` and `veryHidden` worksheets (requiring `>= 1` visible sheet), scrubs `<definedName>` leaks, removes `calcChain.xml` and sets `<calcPr fullCalcOnLoad="1"/>`, neutralizes external `[n]!` formulas while preserving cached `<v>` values, strips `pivotCacheRecords*.xml` and resets `saveData="0"` + `refreshOnLoad="1"`, and removes comments, threaded comments, `person.xml`, `printerSettings*.bin`, and `customXml/*`.
- **WordprocessingML (`.docx`, `ISO/IEC 29500-1 §17`):** Deletes `<w:del>` subtrees, unwraps `<w:ins>` preserving accepted runs, strips `*Change` formatting revisions and `<w:rsids>`, removes `comments*.xml`, `people.xml`, `<w:vanish/>`/`<w:webHidden/>` runs, and external `attachedTemplate` relationships.
- **PresentationML (`.pptx`, `ISO/IEC 29500-1 §19`):** Strips `notesSlide*.xml`, `<p:sld show="0">` hidden slides (requiring `>= 1` visible slide), `comments/comment*.xml`, and `commentAuthors.xml`.
- **Document Properties & SHA-256 Certificate:** Scrubs `docProps/core.xml`, `docProps/app.xml`, deletes `docProps/custom.xml`, never overwrites source files (`<stem>.sanitized.<ext>`), and emits a `SanitizationCertificate` JSON + SQLite WAL WORM audit record.

## Quickstart

```bash
# Inspect without modifying
vdr-ooxml-sanitizer inspect deal_model.xlsx --sarif

# Non-destructive sanitize + SHA-256 certificate
vdr-ooxml-sanitizer sanitize deal_model.xlsx --certificate cert.json

# Launch strict-CSP Web UI & FastAPI server
vdr-ooxml-sanitizer serve --host 127.0.0.1 --port 8081
```
