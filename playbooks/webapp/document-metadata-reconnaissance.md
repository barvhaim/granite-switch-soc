---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 66
single_source_claims: 35
uncited_claims: 31
confidence: low
from_proposal: 20261130-095940.json
---

# Document Metadata Reconnaissance via Sitemap Enumeration

Publicly accessible document repositories often expose internal organizational details through embedded metadata in PDFs and Office documents. When combined with sitemap enumeration enabling bulk harvesting, single instances of metadata leakage scale to systematic information disclosure affecting thousands of files. Metadata reveals internal usernames, workstation identifiers, filesystem paths, organizational structure, and template GUIDs without requiring any authentication.

## When this applies

- Government document portals and public sector websites
- Corporate document libraries and knowledge bases
- Academic and research paper repositories
- Any public website serving PDFs, DOCX, XLSX, PPTX files
- Document management systems with published sitemaps
- Content management systems (WordPress, Drupal, SharePoint) with document storage

## Triage signals

- Published sitemap.xml or sitemap index files
- URLs to PDF or Office document files in sitemap entries
- Document download features or document libraries
- Large numbers of enumerable document URLs (hundreds to thousands)
- Public-facing document repositories requiring no authentication
- Predictable document URL patterns (sequential IDs, date-based paths)

## Investigation path

### Enumerate document inventory via sitemap

1. **Target domain** → Visit /sitemap.xml and /sitemap_index.xml *(via HTTP GET request)* → Discover sitemap structure and sub-sitemaps [1b54c8c2ecb76704]
2. **Sitemap index discovered** → Parse all sub-sitemap URLs *(via sitemap parser or manual extraction)* → Extract complete list of published URLs including document links; in research case, discovered 44 sub-sitemaps containing 80,000+ URLs [1b54c8c2ecb76704]
3. **Complete URL list** → Filter for document file extensions *(via grep or scripting)* → Identify PDF, DOCX, XLSX, PPTX URLs; research case yielded 15,000+ PDFs and 700+ DOCX files [1b54c8c2ecb76704]

### Extract and analyze metadata

4. **List of document URLs** → Download sample files (10-50 documents) *(via curl, wget, or browser)* → Obtain representative sample across different document types and date ranges [1b54c8c2ecb76704]
5. **Sample documents downloaded** → Extract metadata fields using exiftool or similar *(via exiftool -a file.pdf)* → Extract all available metadata fields including Author, Creator, Producer, Title, Subject, Company, Template [1b54c8c2ecb76704]
6. **Extracted metadata** → Parse author field patterns looking for internal usernames *(via manual analysis and pattern matching)* → Look for email-format usernames, workstation naming conventions (NAME@W######), or short alphanumeric identifiers [1b54c8c2ecb76704]
7. **PDF metadata fields** → Extract XMP metadata packets separately *(via exiftool -X -a file.pdf or PDF-specific tools)* → XMP packets may contain additional fields like dc:title with filesystem paths not visible in standard metadata [1b54c8c2ecb76704]
8. **XMP metadata** → Search for filesystem path patterns *(via grep for C:/, /Users/, /home/)* → Paths reveal usernames via directory structure (C:/Users/<name>/, /Users/<name>/, /home/<name>/) [1b54c8c2ecb76704]
9. **DOCX files** → Extract docProps/app.xml and docProps/core.xml *(via unzip document.docx or archive tool)* → Parse for Company fields, Template references, and lastModifiedBy attributes [1b54c8c2ecb76704]
10. **Complete metadata inventory** → Assess scale and systematic nature *(via aggregate analysis across all samples)* → Document unique usernames, workstation patterns, organizational identifiers, template GUIDs; evaluate if this is single-file anomaly or systematic publishing failure [1b54c8c2ecb76704]

### Determine root cause and scope

11. **Systematic metadata presence across samples** → Check for evidence of sanitization attempts *(via comparing documents from different time periods)* → If metadata is consistently present across years and document types, publishing pipeline has no sanitization [1b54c8c2ecb76704]
12. **Files with unusual metadata** → Flag anomalies like filesystem paths in dc:title or temp directory paths *(via metadata review)* → These indicate zero pre-publication review and strengthen case for systematic failure [1b54c8c2ecb76704]

## Common vulnerable patterns

- **Sitemap-enabled bulk enumeration**: Published sitemaps convert single-file metadata leaks into systematic harvesting surface affecting thousands of documents [1b54c8c2ecb76704]
- **No metadata sanitization**: Documents published exactly as saved by authoring applications with no ingest stripping or template hygiene [1b54c8c2ecb76704]
- **Workstation identifier disclosure**: Author fields in format NAME@W###### expose both usernames and internal workstation naming conventions [1b54c8c2ecb76704]
- **Filesystem path leakage**: XMP metadata and title fields contain local paths (C:/Users/<name>/, /Users/<name>/) revealing usernames and directory structure [1b54c8c2ecb76704]
- **Template and organizational metadata**: DOCX Company fields and template GUIDs reveal internal organizational structure and document pipelines [1b54c8c2ecb76704]

## Proof of impact

- **Scale of exposure**: Document number of files with metadata (e.g., 15,000 PDFs across 44 sitemaps) [1b54c8c2ecb76704]
- **Username directory**: Show count of unique internal usernames extracted from metadata
- **Workstation patterns**: Demonstrate workstation naming convention discovery (W######) with example range
- **Filesystem paths**: Include examples of full local paths leaked via XMP or title fields
- **Organizational structure**: Show template GUIDs, Company fields, or department identifiers revealing internal org structure
- **Systematic vs isolated**: Emphasize this is publishing pipeline failure, not individual author mistake [1b54c8c2ecb76704]
- **Bulk harvestability**: Highlight that sitemap enumeration makes this a directory-scale issue, not single-file disclosure [1b54c8c2ecb76704]

## Detection ideas

**For defenders:**

```heuristic
Monitor for bulk sequential access to document URLs from single source IPs, especially when access pattern matches sitemap structure enumeration (e.g., sequential document IDs, systematic traversal of sitemap sub-indices). Alert when single IP downloads 100+ documents in short timeframe with metadata-extraction user-agents. [1b54c8c2ecb76704]
```

```heuristic
Implement pre-publication metadata sanitization in document publishing pipelines: strip Author, Creator, Title, Subject, Company fields and XMP packets before making documents public. Alert when documents bypass sanitization and retain metadata.
```

**For testing:**

1. Check for sitemap.xml and enumerate all document URLs
2. Download 10-50 sample documents across document types
3. Run exiftool -a on each sample
4. Grep for filesystem paths, usernames, and workstation identifiers
5. Extract DOCX internal XML for Company and template metadata
6. Assess if metadata is systematic across samples
7. Document scale (number of affected files) and unique disclosed values

## Pitfalls

- Bulk downloading may trigger rate limiting or alerting; throttle requests and use realistic user-agents
- Not all metadata fields are sensitive; focus on usernames, paths, workstation IDs, and organizational identifiers
- Single-file metadata leak may be classified as informational; emphasis on scale and sitemap enumeration increases severity [1b54c8c2ecb76704]
- Programs may argue content is intentionally public; frame issue as "envelope metadata" vs "document content" [1b54c8c2ecb76704]
- Some metadata may be outdated (years old); include date range analysis to show current relevance
- Testing with real employee names may be sensitive; consider redacting specific usernames in public reports

## Related techniques

- Google dorking for filetype:pdf site:target.com with metadata extraction
- Wayback Machine document archive analysis for historical metadata
- Certificate transparency log mining for document server infrastructure
- Social engineering using discovered usernames

## Takeaways

- Always start document portal reconnaissance with the sitemap—published sitemaps convert single-file bugs into systematic enumerable surfaces and multiply severity instantly [1b54c8c2ecb76704]
- On any public document portal, fetch a sample PDF and DOCX and run metadata extraction (exiftool -a or equivalent) as first-order reconnaissance before testing application logic [1b54c8c2ecb76704]
- Look for Author fields with workstation patterns like NAME@HOSTNAME or NAME@W######—these expose both usernames and internal naming conventions, more valuable than bare usernames [1b54c8c2ecb76704]
- Extract XMP metadata packets from PDFs separately from standard fields; dc:title being a filesystem path is a strong signal that no publication review happened [1b54c8c2ecb76704]
- For DOCX files, check docProps/app.xml and docProps/core.xml for Company fields and template references (.dotx GUIDs)—these reveal internal organizational structure [1b54c8c2ecb76704]
- Scale determines severity: a single username in metadata is informational, but 15,000 files with predictable URLs and a public sitemap is a bulk-harvestable directory worth reporting [1b54c8c2ecb76704]
- The root cause is absence of sanitization in the publishing pipeline—look for evidence files are published exactly as saved (local paths, temp filenames as titles) to demonstrate lack of ingest controls [1b54c8c2ecb76704]
- When writing up information disclosure, emphasize the difference between 'content meant to be public' and 'envelope metadata never meant to be public'—programs understand this framing better [1b54c8c2ecb76704]

## Real-world cases

- Government portal metadata leakage: Researcher enumerated 15,000+ PDFs and 700+ DOCX files via published sitemap containing 80,000+ URLs across 44 sub-sitemaps. Extracted internal usernames (short alphanumeric format), workstation identifiers (NAME@W######), filesystem paths (C:/Users/<name>/), and template GUIDs from metadata fields. Files were intentionally public but metadata was not sanitized during publication. Accepted as Medium severity, paid 250 CHF. [1b54c8c2ecb76704]

## Open questions

- Were the internal template GUIDs unique enough to identify specific departmental workflows or document pipelines? [1b54c8c2ecb76704]
- Did the workstation naming scheme (W######) reveal anything about organizational size or structure through the numbering range? [1b54c8c2ecb76704]
- How many years of metadata accumulation were present across the 15,000 file corpus? [1b54c8c2ecb76704]
- Were any of the exposed usernames privileged accounts or could they be correlated with public-facing staff directories? [1b54c8c2ecb76704]

## Sources

- [1b54c8c2ecb76704](https://infosecwriteups.com/the-metadata-nobody-reads-how-a-government-portal-leaked-internal-usernames-across-15-000-91194827019b)