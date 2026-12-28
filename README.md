# ooxml-scrub

![Version](https://img.shields.io/badge/version-1.0.1-blue?style=flat-square)
[![License: Dual](https://img.shields.io/badge/License-Apache--2.0%20%2F%20Commercial-blue.svg?style=flat-square)](LICENSE)

**Stop deal-room leaks before upload.** "Save As" leaves `veryHidden` Excel sheets, PivotTable record caches, Word `<w:delText>` tracked deletions, `<w:vanish/>` hidden text, PowerPoint speaker notes, and author metadata intact inside `.xlsx`, `.docx`, and `.pptx` files. `ooxml-scrub` strips them deterministically without overwriting originals.

## The Problem
Standard Office "Save As" workflows leave hidden XML parts, revision histories, comments, external formula links, and author metadata embedded inside `.xlsx`, `.docx`, and `.pptx` ZIP/OPC archives, causing sensitive deal-room leaks upon upload.

```text
  deal_model.xlsx / .docx / .pptx
                |
                v
  +-----------------------------+
  |   ooxml-scrub-guard (Rust)  |
  |  (Zip-Slip | XXE | Bomb)    |
  +--------------+--------------+
                 v
   Sanitized Copy + SanitizationCertificate
```

## Quickstart

Run the bundled example:

```bash
python examples/sanitize_deal_room_files.py
```

CLI verification:

```bash
ooxml-scrub inspect deal_model.xlsx --sarif
ooxml-scrub sanitize deal_model.xlsx --certificate cert.json
ooxml-scrub benchmark
ooxml-scrub serve --host 127.0.0.1 --port 8081
```

Python API:

```python
from ooxml_scrub import inspect_bytes, sanitize_bytes

report = inspect_bytes(raw_bytes, filename="deal_model.xlsx")
clean_bytes, cert = sanitize_bytes(raw_bytes, filename="deal_model.xlsx")
```

## Technical Architecture & Specialist Reference

- **OPC Security Guards (`ISO/IEC 29500-2`):** Blocks Zip-Slip (`..`, leading `/`, `\`, drive prefixes), ZIP bombs (`100 MB` cap, `<= 100:1` ratio), and `<!DOCTYPE` / `<!ENTITY` XXE payloads while preserving `[Content_Types].xml` and `*.rels` graph integrity.
- **Format Sanitizers (`ISO/IEC 29500-1`):**
  - `.xlsx`: Removes `hidden`/`veryHidden` sheets (`>=1` visible required), `<definedName>` leaks, `calcChain.xml`, external `[n]!` formulas (preserving cached `<v>`), `pivotCacheRecords*.xml`, comments, and `customXml/*`.
  - `.docx`: Deletes `<w:del>`, unwraps `<w:ins>`, strips `*Change` revisions, `<w:rsids>`, comments, `<w:vanish/>`/`<w:webHidden/>`, and external `attachedTemplate` rels.
  - `.pptx`: Strips `notesSlide*.xml`, `<p:sld show="0">` hidden slides (`>=1` visible required), and comments.
- **Rust Guard (`rust/Cargo.toml`):** `#![forbid(unsafe_code)]` crate `ooxml-scrub-guard` (`ooxml_scrub_guard`) for Zip-Slip, XXE, and leak-signature checks.
- **Audit & HTTP/MCP:** Non-destructive `<stem>.sanitized.<ext>` output, `SanitizationCertificate` JSON, SQLite WAL WORM vault, and FastAPI `POST /mcp`.
- **Full Specification:** See [docs/spec.md](docs/spec.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/ARCHITECTURE_AND_USAGE.md](docs/ARCHITECTURE_AND_USAGE.md), and [docs/COMPETITIVE_RESEARCH.md](docs/COMPETITIVE_RESEARCH.md).

## Competitive Comparison Matrix

| Dimension | Ad-Hoc XML Scripts | Office "Inspect Document" GUI | `ooxml-scrub` |
| :--- | :--- | :--- | :--- |
| Zip-Slip / XXE / Bomb Guards | Rarely | Partial | Yes (`ooxml-scrub-guard` Rust) |
| Non-Destructive Audit Cert | No | No | Yes (`SanitizationCertificate` JSON) |
| CI/CD SARIF & MCP | No | No (manual GUI) | Yes (`--sarif`, `POST /mcp`) |
| **5. Onboarding** | Minutes (local) | Weeks–months | Weeks–months |
| **6. Offline Privacy** | 100% local | Cloud upload | Cloud upload |
## When NOT to Use

- Do not use `ooxml-scrub` on legacy binary Office formats (`.xls`, `.doc`, `.ppt`) or password-encrypted OOXML containers.
- Do not use it when you need live Excel formula recalculation—external formula links are neutralized to their cached `<v>` values.

## License

Dual-licensed under Apache-2.0 (`LICENSE`) and Commercial Enterprise Terms (`LICENSE-COMMERCIAL.md`).

## Maintainer

Serhii Kupriienko (@skupriienko) — https://github.com/skupriienko · https://skupriienko.github.io/
