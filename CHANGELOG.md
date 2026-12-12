# Changelog

## [1.0.2] - 2026-12-12

### Changed
- Standardized CI matrix, packaging floors, 5-tier smoke tests, and release hygiene.

## [1.0.1] - 2026-12-08

- Renamed repository and distribution package from `vdr-ooxml-metadata-sanitizer` (`vdr_ooxml_metadata_sanitizer`) to `ooxml-scrub` (`ooxml_scrub`).
- Updated CLI entrypoint to `ooxml-scrub` and Rust guard crate to `ooxml-scrub-guard` (`ooxml_scrub_guard`).
- Added `examples/sanitize_deal_room_files.py` and `docs/spec.md`.
- Updated `pyproject.toml` with `[project.urls]` and `[tool.mutmut]`.
