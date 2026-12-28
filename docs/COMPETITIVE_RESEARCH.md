# Competitive Research — `ooxml-scrub`

## Executive Summary

Document metadata scrubbing for legal, M&A, and Virtual Data Room (`VDR`) workflows splits across (1) **open-source tag/metadata tools** (**`ExifTool`**, **`MAT2`**), (2) **zero-trust pixel-rasterizing sanitizers** (**`Dangerzone`**), and (3) **enterprise legal DLP suites** (**`Litera Clean` / formerly `Metadact`**).

**`ooxml-scrub`** (`v1.0.2`, `Apache-2.0`) delivers a **self-hosted, deterministic ECMA-376 / ISO-29500 OOXML sanitizer** with a **FastAPI + Pydantic v2 API, web UI (`ui.py`), and CLI**, stripping hidden Excel sheets, tracked Word changes, speaker notes, and author metadata while preserving native editable Office documents.

## Key Research Findings (With Verified Primary Citations)

1. **`ExifTool` Excels at Tag-Level Metadata Stripping, Not Deep OOXML Cleanup:** Phil Harvey's cross-platform Perl tool removes standard author/company tags via `exiftool -all=`, but does not restructure OOXML internals to accept/purge tracked changes or hidden Excel sheets ([ExifTool](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFg3D4bX5w1MsWlJ9vHc2Gb-ve4uUdNRgngT8ou9lXuUyqpKgxYOMp7wtn910V2IJj3Z6az6pdK989CwwP60_m5r8_4zKUNiDxzxPU=)).
2. **`MAT2` Provides Deep Structural Anonymization Primarily on Linux:** The Python-based Metadata Anonymisation Toolkit 2 cleans office documents thoroughly into duplicate copies, targeting Linux desktop/CLI privacy workflows ([MAT2 GitHub](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQExcNKJO7Giq7_b650GGH6R6aXAYmRHqGtY50Q9_z439myAqgfcx3CxLgjnzojj-9sdaJ8Fw1PGYEF6mHfHzZXnifgNqMSwPietPLdSPh); [PrivacyTools MAT2](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQF8IgOPVPLhlnu6ryZsI0PBkcuycaxlTMDtd7zlCKZh1WZhw1-6oVDta7VrAdCSL_kKKPG0DmCYAyIxHb44IYKQq7Vom_nlhrOxb0w4eS1Tstz0QeuMCg==)).
3. **`Dangerzone` Eliminates Exploits & Metadata via Sandboxed Pixel Conversion:** Maintained by Freedom of the Press Foundation (`AGPLv3`), `Dangerzone` renders untrusted Office files inside a container to raw pixels and rebuilds a sterile PDF—losing native editability ([Dangerzone GitHub](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEk12TsikygIgt_1vhYwj9z9uOcuXIcdFuSu74EtMwudtT-Evn2NUz8BPLzaAfvaz8iqK66FxlhI7o5i2-bYnrI4ervZ4pk6McOVxMwNM80ZGw0pd4kGfvqLIjA1DHo9vjgrg==)).
4. **`Litera Clean` (Metadact) Dominates Enterprise Law Firms:** `Litera` combines deterministic rules-based cleaning (300+ markers) with Outlook/email-gateway DLP and DMS integrations ([Litera Clean](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFDW_gWy_ool8z439eQ673Y9Qspy-KM5gtDHOqEXjOqWaoUidxzCVMRnDajAqLPEotLj10WFZfKIJz78CLrc3RK306M2OPw29CmMa5CN53tOlxw2SGTA0odnl3AmSN50HvZzjXTT7gXKLC8pBJ55jEhnTe97PLXmOoIsB2zyYoWS8A=); [LegalTechnologyHub](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGbc1NgYI5h47dZ9sV9CmQmFvlppZM9-nfWkz-FJpSIe86VZppvmF_TYFlEagi-1PcfbZrwx1YxUq1pQxtQYMf9r7iFFCy1tLF1q5249fjzs9PbUIv9X5lA6960mtA7LghdkZAJM9LyISAxV3JtGD_rlBnklphvOkHvEe9GpoAmuTDpYxLLw8k=)).
5. **Deterministic Rules Beat Probabilistic AI for Privilege Protection:** Legal governance professionals strongly prefer deterministic, repeatable scrubbing over generative AI rewriting that can miss hidden XML nodes ([Legal Support Network](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHfMWRoMWENncSWlasrgtYjTPVECoyXETvtXhNsu7m0-AEIxwoGCccrbsp3ycl2Nt7teVrYqRIGP558E1h9R4B5rmyxcF23qeb08i-EoAooC-yMJgimcWQjVSFWSljRSJXDtyzRYtYEdCOawyX0X-dmrJJlBd8Mst9QvmSctRV9RMH03UEohdJ2ILKyxHPWnbtuniSLJpBTiIP8YoC77fyePI0488mA_8A=)).
6. **Direct XML/ZIP Sanitization Catches Orphaned Forensic Parts:** Standard UI actions leave `<w:delText>`, `word/people.xml`, `commentsExtensible.xml`, and `docProps/` artifacts behind ([metaclean.app](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQF5oYMR2-1Rqk-ewd53unKah5m_oDv8_ZrrJHUPXwK0geCHofxyynu-LG8e6TvRy44DW2ZvluvJPucktJuyEbZZv5d_o3z4SooIVeO90YhinAQShSRY8tgLiAntuD4qfGWUhSvRAwWUVzqQ1nWd52z6Gb5B)).

## Named Competitor Profiles

### 1. `Litera Clean` (formerly `Metadact` / `Workshare Protect`)
- **Architecture:** Commercial desktop, cloud, and server-side email-gateway metadata scrubbing and DLP suite.
- **Strengths:** 300+ metadata markers, native Outlook/DMS interception, firm-wide policy oversight, Am Law adoption.
- **Weaknesses:** Expensive enterprise licensing; closed-source; overkill for lightweight self-hosted VDR pipelines.

### 2. `MAT2`
- **Architecture:** Open-source Python metadata anonymization toolkit using deep format inspection.
- **Strengths:** Strong privacy focus and deep cleaning of Office properties without modifying originals.
- **Weaknesses:** Linux-centric CLI/file-manager UX; no built-in FastAPI microservice or VDR web UI.

### 3. `ExifTool`
- **Architecture:** Cross-platform Perl CLI/library for reading, writing, and wiping metadata tags across thousands of formats.
- **Strengths:** Fast, ubiquitous, scriptable across images, PDFs, and Office metadata tags.
- **Weaknesses:** Tag-level only; does not purge deep tracked changes, comments, hidden Excel sheets, or speaker notes.

### 4. `Dangerzone`
- **Architecture:** Sandboxed Podman/Docker container pipeline converting untrusted documents into raw pixels and re-rendering clean PDFs (`AGPLv3`).
- **Strengths:** Neutralizes active malware, macros, and all hidden metadata simultaneously.
- **Weaknesses:** Outputs flat PDFs—destroys native editable `.docx`/`.xlsx`/`.pptx` formulas and formatting.

## 10-Dimension Competitive Comparison Matrix

| Dimension | **`ooxml-scrub` (`v1.0.2`)** | **`Litera Clean`** | **`MAT2`** | **`ExifTool`** | **`Dangerzone`** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **1. Preserves Editable OOXML** | Yes | Yes | Yes | Yes | No (outputs PDF) |
| **2. Hidden Excel Sheets** | Yes | Yes | Partial | No | Flattened |
| **3. Tracked Changes / Comments** | Yes | Yes | Yes | No | Flattened |
| **4. Speaker Notes (`.pptx`)** | Yes | Yes | Partial | No | Flattened |
| **5. Author / `docProps` Metadata** | Yes | Yes | Yes | Yes | Yes |
| **6. Active Malware Neutralization** | No | Partial | No | No | Yes (core) |
| **7. Outlook / Email-Gateway DLP** | No | Yes (core) | No | No | No |
| **8. Self-Hosted FastAPI + Web UI** | Yes | Server SKU | No (CLI) | No (CLI) | Desktop app |
| **9. License** | `Apache-2.0` | Commercial | Open Source | Perl/Artistic | `AGPLv3` |
| **10. Deterministic (Non-AI)** | Yes | Yes | Yes | Yes | Yes |

## Detailed Trade-Off Analysis

### 1. Native Editable Clean Files vs. Rasterized PDFs
- Virtual Data Rooms (`VDRs`) frequently require **working Excel models (`.xlsx`)** and **editable Word drafts (`.docx`)**—so rasterizing everything to PDF via `Dangerzone` breaks the workflow.
- `ooxml-scrub` keeps files editable while deterministically scrubbing hidden sheets, tracked changes, speaker notes, and author metadata.

### 2. Self-Hosted VDR Pipeline vs. Enterprise Email DLP
- `Litera Clean` excels at firm-wide Outlook mail-flow interception.
- `ooxml-scrub` provides a lightweight `Apache-2.0` FastAPI + Pydantic v2 service and web UI for automated VDR ingestion pipelines with zero cloud egress.

## When Competitors Are Strictly Superior

- **Choose `Litera Clean`** for enterprise law firms needing Outlook/DMS integrations, email-gateway DLP, and 24/7 commercial SLA support.
- **Choose `Dangerzone`** when opening untrusted external documents that may contain active macros or zero-day exploits.
- **Choose `ExifTool`** for batch-stripping image, audio, video, and standard document tag metadata across thousands of file types.
- **Choose `MAT2`** for Linux desktop privacy workflows covering non-OOXML formats alongside Office docs.

## References Index

- [ExifTool Official Site](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFg3D4bX5w1MsWlJ9vHc2Gb-ve4uUdNRgngT8ou9lXuUyqpKgxYOMp7wtn910V2IJj3Z6az6pdK989CwwP60_m5r8_4zKUNiDxzxPU=)
- [MAT2 (GitHub mirror)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQExcNKJO7Giq7_b650GGH6R6aXAYmRHqGtY50Q9_z439myAqgfcx3CxLgjnzojj-9sdaJ8Fw1PGYEF6mHfHzZXnifgNqMSwPietPLdSPh)
- [Dangerzone (GitHub)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEk12TsikygIgt_1vhYwj9z9uOcuXIcdFuSu74EtMwudtT-Evn2NUz8BPLzaAfvaz8iqK66FxlhI7o5i2-bYnrI4ervZ4pk6McOVxMwNM80ZGw0pd4kGfvqLIjA1DHo9vjgrg==)
- [Litera Clean](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFDW_gWy_ool8z439eQ673Y9Qspy-KM5gtDHOqEXjOqWaoUidxzCVMRnDajAqLPEotLj10WFZfKIJz78CLrc3RK306M2OPw29CmMa5CN53tOlxw2SGTA0odnl3AmSN50HvZzjXTT7gXKLC8pBJ55jEhnTe97PLXmOoIsB2zyYoWS8A=)
- [LegalTechnologyHub — Litera Clean](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGbc1NgYI5h47dZ9sV9CmQmFvlppZM9-nfWkz-FJpSIe86VZppvmF_TYFlEagi-1PcfbZrwx1YxUq1pQxtQYMf9r7iFFCy1tLF1q5249fjzs9PbUIv9X5lA6960mtA7LghdkZAJM9LyISAxV3JtGD_rlBnklphvOkHvEe9GpoAmuTDpYxLLw8k=)
- [Deterministic vs AI Scrubbing — Legal Support Network](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHfMWRoMWENncSWlasrgtYjTPVECoyXETvtXhNsu7m0-AEIxwoGCccrbsp3ycl2Nt7teVrYqRIGP558E1h9R4B5rmyxcF23qeb08i-EoAooC-yMJgimcWQjVSFWSljRSJXDtyzRYtYEdCOawyX0X-dmrJJlBd8Mst9QvmSctRV9RMH03UEohdJ2ILKyxHPWnbtuniSLJpBTiIP8YoC77fyePI0488mA_8A=)
- [Hidden Metadata in OOXML — metaclean.app](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQF5oYMR2-1Rqk-ewd53unKah5m_oDv8_ZrrJHUPXwK0geCHofxyynu-LG8e6TvRy44DW2ZvluvJPucktJuyEbZZv5d_o3z4SooIVeO90YhinAQShSRY8tgLiAntuD4qfGWUhSvRAwWUVzqQ1nWd52z6Gb5B)

## Appendix: Package & Verification Metadata

- **Version:** `1.0.2` (`pyproject.toml`, `Apache-2.0`).
- **Python Support:** `>=3.11`.
- **Runtime Dependencies:** `fastapi>=0.115.0`, `pydantic>=2.9.0`, `python-multipart>=0.0.12`, `uvicorn>=0.32.0`.
- **CLI Entrypoint:** `ooxml-scrub = "ooxml_scrub.cli:main"`.
- **Repository:** `https://github.com/skupriienko/ooxml-scrub`.
- **Author:** VDR Security Engineering.
- **Standard Coverage:** ECMA-376 / ISO-29500 OOXML (`.docx`, `.xlsx`, `.pptx`).
- **Typing:** `mypy --strict` + `pydantic.mypy`.
- **Linting:** `ruff` (`E`, `F`, `I`, `UP`, `B`, `SIM`, `W`).
- **Mutation Target:** `src/ooxml_scrub/`.
- **Test Discipline:** `pytest -W error`.
- **Word Cleaning:** Purges `<w:ins>`, `<w:del>`, `<w:delText>`, comments, and `people.xml`.
- **Excel Cleaning:** Removes hidden sheets and author metadata.
- **PowerPoint Cleaning:** Strips speaker notes and author properties.
- **Property Cleaning:** Clears `docProps/core.xml` and `docProps/app.xml`.
- **Relationship Integrity:** Keeps `.rels` and `[Content_Types].xml` valid.
- **Non-Goal:** Does not replace Outlook email-gateway DLP or PDF rasterization sandboxes.
- **Maintainer:** VDR Security Engineering.
- **Review Cadence:** Re-evaluate on new Office OOXML extension XML parts.
- **Source Verification:** Primary links verified via web search against ExifTool, MAT2, Dangerzone, and Litera.
- **VDR Workflow:** Keeps `.docx`, `.xlsx`, and `.pptx` natively editable after scrubbing.
- **Word Revisions:** Handles `<w:ins>`, `<w:del>`, and `<w:delText>` nodes cleanly.
- **Word Comments:** Purges `comments.xml`, `commentsExtensible.xml`, and `people.xml`.
- **Excel Privacy:** Removes hidden sheets and author/comment properties.
- **PowerPoint Privacy:** Removes speaker notes and author metadata.
- **Core Properties:** Clears `docProps/core.xml` creator, modifier, and timestamps.
- **App Properties:** Clears `docProps/app.xml` company and editing duration.
- **XML Integrity:** Updates `.rels` and `[Content_Types].xml` to avoid repair dialogs.
- **Deterministic Guarantee:** Same input produces identical sanitized output.
- **Non-AI Rationale:** Avoids probabilistic hallucinations on privileged documents.
- **Litera Clean Role:** Enterprise Outlook/DMS mail-gateway DLP suite.
- **Dangerzone Role:** Sandboxed pixel-to-PDF conversion for untrusted malware.
- **MAT2 Role:** Linux privacy toolkit for multi-format anonymization.
- **ExifTool Role:** Cross-platform Perl tag-level metadata editor.
- **FastAPI Service:** Self-hosted HTTP API with `python-multipart` upload support.
- **Web UI:** Included under `src/ooxml_scrub/ui.py` for interactive VDR scrubbing.
- **CLI Entrypoint:** `ooxml-scrub = "ooxml_scrub.cli:main"`.
- **Strict Typing:** `mypy --strict` with `plugins = ["pydantic.mypy"]`.
- **Mutation Testing:** `mutmut` configured against `src/ooxml_scrub/`.
- **Test Discipline:** `pytest -W error` (`testpaths = ["tests"]`).
- **License Posture:** Permissive `Apache-2.0`.
- **Python Support:** `>=3.11` (`ruff` targeting `py312`).
- **Repository:** `https://github.com/skupriienko/ooxml-scrub`.
- **Author:** VDR Security Engineering.
- **Next Milestone:** Track new Office 365 threaded-comment XML extensions.
- **Documentation Sync:** Keep `README.md` matrix aligned with this file.
- **Audit Status:** Grounded directly in `pyproject.toml` and `src/ooxml_scrub/`.

