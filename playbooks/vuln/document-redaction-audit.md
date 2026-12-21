---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 12
single_source_claims: 9
uncited_claims: 3
confidence: low
from_proposal: 20261205-221340.json
---

# Auditing document redaction and sanitisation features

## When it applies
- Reviewing redaction or sanitisation features in PDF tools, web apps or document pipelines, especially ones built on lightweight libraries (pdf-lib, PDFKit, jsPDF) [f44a5031af7879af-vuln]

## Root cause in one sentence
The tool draws an opaque shape (drawRectangle or an annotation) after the text in the content stream. The text operators (Tj/TJ inside BT/ET) and glyph data stay intact, so the text is hidden only visually [f44a5031af7879af-vuln].

## Investigation path
1. **Copy-paste test first**: open the output in Chrome's PDF viewer, Ctrl+A, Ctrl+C, paste into a text editor. If the hidden text appears, the redaction only covers it [f44a5031af7879af-vuln].
2. **Reproduce the naive approach yourself** (a pdf-lib drawRectangle over text) to see the overlay mechanism [f44a5031af7879af-vuln].
3. **Inspect the raw content streams**: look for Tj/TJ operators still carrying the redacted strings, and check the execution order of the text and the rectangle [f44a5031af7879af-vuln].
4. **Check whether the tool removes text surgically from the stream.** That approach is brittle: kerning arrays split words, font subsetting and ToUnicode change mappings, and wrong byte offsets break the xref table. Look for leftover fragments [f44a5031af7879af-vuln].
5. **Recognise a secure design**: redacted pages are rasterised (pdf.js to canvas at about 200 DPI), filled with fillRect, embedded as images (embedJpg), and clean pages are copied as vector pages (copyPages) [f44a5031af7879af-vuln].
6. **Quick triage signal**: compare file sizes. Rasterised pages grow noticeably; cover-only redaction barely changes the size [f44a5031af7879af-vuln].
7. **Browser-side tools**: check for canvas elements or buffers left in the DOM after export that still hold the original render [f44a5031af7879af-vuln].

## Variant hypotheses
- Redaction in other vector formats (SVG, DOCX, XPS) that also separate rendering from data
- Annotations, metadata, the document outline, form fields and incremental-update revisions that keep the original text

## Pitfalls
- Visual inspection is not verification [f44a5031af7879af-vuln].
- Rasterising removes the text layer, but the source page is not checked for OCR-recoverable residue or metadata. Check those separately (open question).

## Sources
- f44a5031af7879af-vuln: https://hackernoon.com/why-your-redacted-pdf-is-an-optical-illusion-the-copy-paste-trap-ghost-text-and-true-pixel-dest
