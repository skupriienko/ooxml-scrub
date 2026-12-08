# `ooxml-scrub` Technical Specification

Version: `1.0.1`  
Standard Scope: ECMA-376 5th Edition / ISO/IEC 29500-1..4:2016 (`.xlsx`, `.docx`, `.pptx`)

## 1. OPC & Security Guards (`ISO/IEC 29500-2`)

- **Zip-Slip Guard:** Rejects archive member paths containing `..`, leading `/`, `\`, or Windows drive prefixes (`C:`).
- **ZIP Bomb Guard:** Caps uncompressed archive expansion at `100 MB` and compression ratio at `<= 100:1`.
- **XXE / Billion Laughs Guard:** Scans XML parts for `<!DOCTYPE` and `<!ENTITY` before `ElementTree` parsing.
- **Graph Integrity:** Updates `[Content_Types].xml`, `_rels/.rels`, and part-level `*.rels` whenever parts are removed.
- **Rust Guard (`rust/Cargo.toml`):** `#![forbid(unsafe_code)]` crate `ooxml-scrub-guard` (`ooxml_scrub_guard`) mirrors Zip-Slip, XXE, and leak-signature checks.

## 2. Format Sanitization Rules

- **`.xlsx` (`ISO/IEC 29500-1 §18`):** Removes `hidden` / `veryHidden` sheets (requires `>= 1` visible sheet), scrubs `<definedName>` leaks, deletes `calcChain.xml`, sets `<calcPr fullCalcOnLoad="1"/>`, neutralizes external `[n]!` formulas while preserving cached `<v>`, strips `pivotCacheRecords*.xml` (with `saveData="0"` + `refreshOnLoad="1"`), comments, threaded comments, `person.xml`, `printerSettings*.bin`, and `customXml/*`.
- **`.docx` (`ISO/IEC 29500-1 §17`):** Deletes `<w:del>` subtrees, unwraps `<w:ins>` preserving accepted runs, removes `*Change` formatting revisions, `<w:rsids>`, `comments*.xml`, `people.xml`, `<w:vanish/>` / `<w:webHidden/>` runs, and external `attachedTemplate` relationships.
- **`.pptx` (`ISO/IEC 29500-1 §19`):** Removes `notesSlide*.xml`, `<p:sld show="0">` hidden slides (requires `>= 1` visible slide), `comments/comment*.xml`, and `commentAuthors.xml`.
- **Document Properties:** Scrubs `docProps/core.xml`, `docProps/app.xml`, and deletes `docProps/custom.xml`.

## 3. Non-Destructive Output & Audit

- Never overwrites source files; defaults to `<stem>.sanitized.<ext>`.
- Emits `SanitizationCertificate` JSON (input/output SHA-256, findings, timestamp) and appends to SQLite WAL WORM storage (`BEFORE UPDATE` / `BEFORE DELETE` triggers).

## 4. CLI & HTTP/MCP Surface

- `ooxml-scrub inspect <file> [--json | --sarif]`
- `ooxml-scrub sanitize <file> [--output <path>] [--certificate <path>] [--json]`
- `ooxml-scrub serve [--host 127.0.0.1] [--port 8081]` (FastAPI + strict-CSP Web UI + `POST /mcp`)
- `ooxml-scrub verify-license [<license_key>]`
- `ooxml-scrub benchmark`
