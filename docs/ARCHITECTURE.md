# Architecture — `ooxml-scrub`

**`ooxml-scrub`** (`v1.0.2`, `Apache-2.0`, `requires-python = ">=3.11"`) stops hidden Excel sheets, tracked Word changes (`<w:ins>`/`<w:del>`), speaker notes, and author metadata from leaking into **Virtual Data Rooms (VDRs)**. It is a deterministic **ECMA-376 / ISO-29500 OOXML sanitizer** packaged with **FastAPI**, **Pydantic v2**, **`python-multipart`**, **Uvicorn**, a web UI (`src/ooxml_scrub/ui.py`), and the `ooxml-scrub` CLI.

## Dual-Plane System Topology

```text
+------------------------------------------------------------------------------+
|                       Client & VDR Entrypoints                               |
|   CLI: ooxml-scrub (ooxml_scrub.cli:main)  |  HTTP API + UI (FastAPI/Uvicorn)|
+--------------------------------------+---------------------------------------+
                                       |
                                       v
+------------------------------------------------------------------------------+
|                  Python Sanitization Plane (src/ooxml_scrub/)                |
|   ZIP Container Unpacker   — ECMA-376 / ISO-29500 `.docx`/`.xlsx`/`.pptx`    |
|   OOXML Deep Scrubber      — hidden sheets, tracked changes, speaker notes,  |
|                              comments, people.xml, docProps/{core,app}.xml   |
|   Relationship Cleaner     — updates `.rels` & `[Content_Types].xml`         |
|   UI Surface (`ui.py`)     — interactive upload & scrub workflow             |
+--------------------+----------------------------------+----------------------+
                     |                                  |
                     v                                  v
+------------------------------------+  +--------------------------------------+
|   Pydantic v2 Typed Contracts      |  |   Deterministic Repackaged OOXML     |
|   Strict mypy + pydantic.mypy      |  |   Zero hidden revision history       |
|   `py.typed` exported              |  |   Safe for Virtual Data Room upload  |
+--------------------+---------------+  +------------------+-------------------+
                     |                                     |
                     +------------------+------------------+
                                        v
+------------------------------------------------------------------------------+
|                 Sanitized Document & Verification Report                     |
|   Preserves native `.docx`/`.xlsx`/`.pptx` usability with metadata removed   |
+------------------------------------------------------------------------------+
```

## Core Sanitization Planes

### 1. ECMA-376 / ISO-29500 ZIP/XML Inspection
- Treats `.docx`, `.xlsx`, and `.pptx` as structured ZIP archives rather than relying on UI-level "Accept All" or "Remove Properties" buttons that leave orphaned forensic XML parts behind.

### 2. Deep Forensic Artifact Removal
- **Word (`.docx`):** Tracked changes (`<w:ins>`, `<w:del>`, `<w:delText>`), comment parts (`comments.xml`, `commentsExtensible.xml`, `people.xml`), and comment anchor tags.
- **Excel (`.xlsx`):** Hidden sheets and embedded author/comment metadata.
- **PowerPoint (`.pptx`):** Speaker notes and presentation author metadata.
- **Core & App Properties:** `docProps/core.xml` (`creator`, `lastModifiedBy`, timestamps) and `docProps/app.xml` (`Company`, editing time).

### 3. FastAPI HTTP Service, Upload Handling & CLI
- Runtime dependencies: `fastapi>=0.115.0`, `pydantic>=2.9.0`, `python-multipart>=0.0.12`, `uvicorn>=0.32.0`.
- CLI entrypoint: `ooxml-scrub = "ooxml_scrub.cli:main"`.
- Strict typing enabled with `plugins = ["pydantic.mypy"]`, `warn_unreachable = true`, `disallow_any_generics = true`.

## Key Source Modules & Symbols

| Module / Path | Primary Responsibility | Key Symbols / Contracts |
| :--- | :--- | :--- |
| `src/ooxml_scrub/` | ECMA-376 / ISO-29500 sanitizer core | `mutmut` target package |
| `src/ooxml_scrub/cli.py` | CLI entrypoint | `ooxml_scrub.cli:main` (`ooxml-scrub`) |
| `src/ooxml_scrub/ui.py` | Self-hosted web UI | Upload & sanitize interface |
| `src/ooxml_scrub/py.typed` | PEP 561 strict typing marker | `mypy --strict` + `pydantic.mypy` |
| `tests/` | Unit & forensic sanitization suites | `pytest -W error`, `tests/conftest.py` |

## AIAG-VDA FMEA Failure Mode Matrix

| Failure Mode | Potential Effect | Severity | Occurrence | Detection | Mitigation |
| :--- | :--- | :---: | :---: | :---: | :--- |
| Residual `<w:delText>` or `comments.xml` | Privileged deal leak in VDR | High | Medium | High | Deep XML node & part purging |
| Hidden Excel sheet left in workbook | Confidential financial tabs exposed | High | High | High | Hidden-sheet scrubbing in `.xlsx` |
| Speaker notes left in `.pptx` | Internal talking points leaked | High | Medium | High | Speaker-notes removal pass |
| Dangling `.rels` / `[Content_Types].xml` | Word/Excel repair warning dialog | Medium | Medium | High | Clean matching relationship & override entries |
| Malformed ZIP / zip-bomb upload | Resource exhaustion DoS | High | Low | Medium | Bounded archive handling & FastAPI validation |
| Non-deterministic XML output | Unreproducible audit diffs | Low | Low | High | Deterministic rules-based sanitizer |
| Warning regressions in FastAPI/Pydantic | Runtime breakage | Low | Low | High | `pytest` with `addopts = "-W error"` |
| Active macro / PDF exploit neutralization | Malware execution risk | High | Low | Medium | Pair with `Dangerzone` for untrusted PDF flattening |

## Verification & Quality Gates

- **Tests:** `pytest` (`testpaths = ["tests"]`, `addopts = "-W error"`).
- **Static Checks:** `ruff` (`line-length = 120`, `target-version = "py312"`, `select = ["E", "F", "I", "UP", "B", "SIM", "W"]`), `mypy` (`strict = true`, `warn_unreachable = true`, `plugins = ["pydantic.mypy"]`).
- **Mutation Testing:** `mutmut` targeting `src/ooxml_scrub/`.
- **License:** `Apache-2.0`.

## Operational & Scope Boundaries

- `ooxml-scrub` is a **deterministic, rules-based OOXML sanitizer** keeping native `.docx`/`.xlsx`/`.pptx` editable format intact for Virtual Data Rooms.
- It does **not** rasterize documents into flat pixel PDFs (use `Dangerzone` for untrusted malware neutralization) or provide firm-wide Outlook Exchange mail-gateway DLP (use `Litera Clean Server`).

## Appendix: Package Metadata

- **Version:** `1.0.2` (`pyproject.toml`, `Apache-2.0`).
- **Python Support:** `>=3.11`.
- **Runtime Dependencies:** `fastapi>=0.115.0`, `pydantic>=2.9.0`, `python-multipart>=0.0.12`, `uvicorn>=0.32.0`.
- **CLI Entrypoint:** `ooxml-scrub = "ooxml_scrub.cli:main"`.
- **Repository:** `https://github.com/skupriienko/ooxml-scrub`.
- **Author:** VDR Security Engineering.
- **Standard Coverage:** ECMA-376 / ISO-29500 OOXML (`.docx`, `.xlsx`, `.pptx`).
- **Build Backend:** `setuptools>=75.0.0`.
- **Typing Marker:** `ooxml_scrub = ["py.typed"]` (`mypy --strict` + `pydantic.mypy`).
- **Linting:** `ruff` (`E`, `F`, `I`, `UP`, `B`, `SIM`, `W`).
- **Mutation Target:** `src/ooxml_scrub/`.
- **Test Discipline:** `pytest -W error`.
- **VDR Use Case:** Pre-upload cleaning for M&A, legal, and due-diligence data rooms.
- **Deterministic Guarantee:** Rules-based engine avoids probabilistic AI hallucination risks.
- **Zero Egress:** Self-hosted FastAPI + UI processes confidential documents locally.
- **Review Cadence:** Re-check OOXML comment/revision extension parts on Office updates.
- **Documentation Sync:** Keep `README.md` matrix aligned with `docs/COMPETITIVE_RESEARCH.md`.
- **Security Note:** Pair with network DLP for outbound email attachment enforcement.
- **DOCX Handling:** Strips tracked changes (`<w:ins>`, `<w:del>`, `<w:delText>`) and comments.
- **XLSX Handling:** Strips hidden sheets and embedded author/comment metadata.
- **PPTX Handling:** Strips speaker notes and presentation author metadata.

