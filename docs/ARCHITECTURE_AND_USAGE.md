# Architecture & Usage (5-Layer Proposal Rationale)

## 1. CS / OS / Protocol Fundamentals
OOXML files (`.xlsx`, `.docx`, `.pptx`) are ZIP containers governed by **ECMA-376 5th Edition / ISO/IEC 29500-2** Open Packaging Conventions (OPC). Every part inside the archive is typed in `[Content_Types].xml` and linked via directed edges in `_rels/.rels` and part-level `_rels/*.rels`. Removing a part without updating both `[Content_Types].xml` and its incoming `.rels` edges breaks the OPC graph and triggers Office repair dialogs.

## 2. Threat Model / Failure Mode
- **Confidentiality Leaks:** `veryHidden` worksheets, PivotTable `pivotCacheRecords*.xml` caches, Word `<w:delText>` tracked deletions, `<w:vanish/>` hidden runs, and PowerPoint `notesSlide*.xml` speaker notes survive naive "Save As" workflows.
- **Formula Corruption (`#REF!`):** Blindly deleting external links breaks dependent cells unless cached `<v>` values are preserved when `<f>` external formulas are stripped.
- **Parser Attacks:** Untrusted VDR uploads can contain Zip-Slip traversal paths (`../`), high-ratio ZIP bombs, or XML `<!DOCTYPE` / `<!ENTITY` XXE payloads.

## 3. Engineering Trade-off & Design Choice
- **Direct OPC + XML Manipulation vs. LibreOffice/Excel Headless:** Headless Office conversions alter formatting, recalculate volatile formulas, and introduce heavy OS dependencies. Direct OPC/XML sanitization preserves visual layout, cached `<v>` values, and runs deterministically in milliseconds.
- **Non-Destructive Output + WORM Vault:** Source files are never overwritten (`<stem>.sanitized.<ext>`). Every sanitization emits a `SanitizationCertificate` recorded in an append-only SQLite WAL vault (`BEFORE UPDATE`/`DELETE` triggers).
- **Strict-CSP Zero-Build Web UI:** Serving static HTML5, CSS, and vanilla JS with `default-src 'self'` and zero `innerHTML` eliminates supply-chain and XSS risks in air-gapped VDR environments.

## 4. Language Runtime & Stdlib Implementation
- **Python 3.11+ Stdlib:** Uses `zipfile.ZipFile` for bounded in-memory extraction, `xml.etree.ElementTree` gated by pre-parse `<!DOCTYPE`/`<!ENTITY` byte scanning, `hashlib.sha256` for cryptographic attestation, `hmac.compare_digest` for Paddle webhook verification, and `sqlite3` with `contextlib.closing` + `PRAGMA journal_mode=WAL` for WORM audit storage.
- **Rust 2021 Guard (`vdr-ooxml-guard`):** Zero-dependency `rust/src/lib.rs` provides a memory-safe Zip-Slip path validator, case-insensitive XXE byte scanner, and OOXML leak signature scanner.

## 5. SDK / Package Use Cases & Edge Cases
- **All-Hidden Guard:** Refuses to sanitize `.xlsx` or `.pptx` files where every worksheet or slide is hidden, preventing invalid empty workbooks/decks.
- **CLI & CI/CD Integration:** `vdr-ooxml-sanitizer inspect <file> --sarif` emits SARIF v2.1.0 for automated VDR pre-upload gates.
- **MCP Integration:** `POST /mcp` exposes `inspect_ooxml` and `sanitize_ooxml` over JSON-RPC 2.0 for AI-assisted deal room workflows.
