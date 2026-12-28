//! Zero-dependency Zip-Slip path guard, XXE/DOCTYPE byte scanner, and OOXML leak signature scanner.

/// Errors returned by the OOXML security guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardError {
    EmptyPath,
    PathTraversal(String),
    DrivePrefix(String),
    XxeDetected,
}

/// Validates an archive entry path against Zip-Slip traversal, absolute paths, backslashes, and drive prefixes.
pub fn validate_archive_path(path: &str) -> Result<&str, GuardError> {
    if path.is_empty() {
        return Err(GuardError::EmptyPath);
    }
    if path.starts_with('/') || path.starts_with('\\') || path.contains('\\') {
        return Err(GuardError::PathTraversal(path.to_string()));
    }
    if path.contains(':') {
        return Err(GuardError::DrivePrefix(path.to_string()));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(GuardError::PathTraversal(path.to_string()));
        }
    }
    Ok(path)
}

/// Scans raw XML bytes case-insensitively for `<!DOCTYPE` or `<!ENTITY` before XML parsing.
pub fn scan_xxe_bytes(xml_bytes: &[u8]) -> Result<(), GuardError> {
    if contains_ascii_case_insensitive(xml_bytes, b"<!doctype")
        || contains_ascii_case_insensitive(xml_bytes, b"<!entity")
    {
        return Err(GuardError::XxeDetected);
    }
    Ok(())
}

/// Scans an OOXML part path or XML slice for common metadata/hidden-content leak signatures.
pub fn scan_ooxml_leak_signatures(part_path: &str, xml_bytes: &[u8]) -> Vec<&'static str> {
    let mut hits = Vec::new();
    if part_path.starts_with("xl/pivotCache/pivotCacheRecords") {
        hits.push("XLSX_PIVOT_CACHE_RECORDS");
    }
    if part_path.starts_with("xl/externalLinks/") {
        hits.push("XLSX_EXTERNAL_LINK");
    }
    if part_path.starts_with("xl/printerSettings/") {
        hits.push("XLSX_PRINTER_SETTINGS");
    }
    if part_path.starts_with("ppt/notesSlides/") {
        hits.push("PPTX_SPEAKER_NOTES");
    }
    if contains_ascii_case_insensitive(xml_bytes, b"state=\"veryHidden\"")
        || contains_ascii_case_insensitive(xml_bytes, b"state='veryHidden'")
        || contains_ascii_case_insensitive(xml_bytes, b"state=\"hidden\"")
        || contains_ascii_case_insensitive(xml_bytes, b"state='hidden'")
    {
        hits.push("XLSX_HIDDEN_WORKSHEET");
    }
    if contains_ascii_case_insensitive(xml_bytes, b"<w:del ")
        || contains_ascii_case_insensitive(xml_bytes, b"<w:del>")
    {
        hits.push("DOCX_TRACKED_DELETION");
    }
    if contains_ascii_case_insensitive(xml_bytes, b"<w:vanish")
        || contains_ascii_case_insensitive(xml_bytes, b"<w:webHidden")
    {
        hits.push("DOCX_HIDDEN_TEXT");
    }
    hits
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zip_slip_guard_rejects_traversal_and_accepts_clean_paths() {
        assert_eq!(validate_archive_path("xl/workbook.xml"), Ok("xl/workbook.xml"));
        assert!(validate_archive_path("../evil.xml").is_err());
        assert!(validate_archive_path("/etc/passwd").is_err());
        assert!(validate_archive_path("C:\\secret.xml").is_err());
        assert!(validate_archive_path("xl\\workbook.xml").is_err());
    }

    #[test]
    fn test_xxe_scanner_blocks_doctype_and_entity() {
        assert!(scan_xxe_bytes(b"<Types/>").is_ok());
        assert_eq!(
            scan_xxe_bytes(b"<?xml version='1.0'?><!DoCtYpE foo><Types/>"),
            Err(GuardError::XxeDetected)
        );
        assert_eq!(
            scan_xxe_bytes(b"<!ENTITY xxe SYSTEM 'file:///etc/passwd'>"),
            Err(GuardError::XxeDetected)
        );
    }

    #[test]
    fn test_ooxml_leak_signature_scanner() {
        let hits = scan_ooxml_leak_signatures(
            "xl/workbook.xml",
            b"<sheet name='Secret' state='veryHidden'/>".as_slice(),
        );
        assert!(hits.contains(&"XLSX_HIDDEN_WORKSHEET"));

        let docx_hits = scan_ooxml_leak_signatures(
            "word/document.xml",
            b"<w:p><w:del w:id='1'><w:r><w:delText>$95M</w:delText></w:r></w:del></w:p>",
        );
        assert!(docx_hits.contains(&"DOCX_TRACKED_DELETION"));
    }
}
