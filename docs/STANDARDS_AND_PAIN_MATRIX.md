# Standards & VDR Leak Pain Matrix

| Format | Standard Reference | Leak Vector | VDR / M&A Risk Prevented | Sanitization Action |
| :--- | :--- | :--- | :--- | :--- |
| **OPC** | `ISO/IEC 29500-2` | Zip-Slip, ZIP Bombs, XXE | Arbitrary file write, DoS, SSRF/file read | Reject traversal, `<= 100 MB` / `<= 100:1`, reject `<!DOCTYPE`/`<!ENTITY` |
| **OPC** | `ISO/IEC 29500-2` | Dangling `.rels` / `[Content_Types].xml` | Excel/Word/PowerPoint repair dialogs in VDR | Prune `Override` and `Relationship` targets atomically |
| **`.xlsx`** | `ISO/IEC 29500-1 §18` | `hidden` & `veryHidden` sheets | Confidential cap tables, layoff lists, side letters | Remove `<sheet>` + worksheet XML + `definedName` + `calcChain.xml` |
| **`.xlsx`** | `ISO/IEC 29500-1 §18` | External `[n]!` links | Internal file paths & `#REF!` broken models | Strip `externalLinks/*` & `<f>` while preserving `<v>` cached values |
| **`.xlsx`** | `ISO/IEC 29500-1 §18` | `pivotCacheRecords*.xml` | Deleted source rows & customer PII in Pivot cache | Delete `pivotCacheRecords*.xml`, set `saveData="0" refreshOnLoad="1"` |
| **`.xlsx`** | `ISO/IEC 29500-1 §18` | Comments, `person.xml`, `printerSettings` | Analyst emails, internal notes, UNC printer paths | Delete comments, threadedComments, `person.xml`, `*.bin`, `customXml/*` |
| **`.docx`** | `ISO/IEC 29500-1 §17` | `<w:del>`, `<w:ins>`, `*Change`, `<w:rsids>` | Deleted negotiation fallbacks & redline history | Delete `<w:del>`, unwrap `<w:ins>`, strip `*Change` & `<w:rsids>` |
| **`.docx`** | `ISO/IEC 29500-1 §17` | Comments, `<w:vanish/>`, `attachedTemplate` | Invisible text, partner comments, NAS template paths | Delete `comments*.xml`, `people.xml`, hidden runs, external rels |
| **`.pptx`** | `ISO/IEC 29500-1 §19` | `notesSlide*.xml`, `show="0"` slides | Speaker talking points & hidden risk slides | Delete notes slides, hidden slides (`>= 1` visible), comments |
| **All** | `ISO/IEC 29500-2` | `docProps/core.xml`, `app.xml`, `custom.xml` | Author, Company, Manager, HyperlinkBase, DealCode | Scrub core/app fields, delete `docProps/custom.xml` |
