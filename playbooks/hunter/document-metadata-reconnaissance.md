---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 34
single_source_claims: 25
uncited_claims: 9
confidence: low
from_proposal: 20261212-035503.json
---

# Document metadata reconnaissance: sitemap enumeration enabling bulk harvesting of internal usernames, workstation IDs, filesystem paths

## When it applies
- Government, public sector, or enterprise document portals serving large PDF/DOCX estates with publicly exposed sitemaps requiring no authentication [1b54c8c2ecb76704-hunter].
- Attackers enumerate sitemap.xml/sitemap_index.xml to build a complete URL inventory, then systematically harvest metadata (author fields, XMP packets, docProps) from thousands of documents [1b54c8c2ecb76704-hunter].
- Distinct from single-file metadata leakage: the key is bulk harvestability via sitemap that transforms individual low-severity disclosures into an enumerable reconnaissance surface [1b54c8c2ecb76704-hunter].

## Triage signals
- Single-source IP fetching >100 documents/hour from public document repositories with non-browser user-agents (curl, python-requests, wget) or missing referers [1b54c8c2ecb76704-hunter].
- Sequential GET requests to PDF/DOCX paths matching sitemap structure, especially from IPs not matching known crawler fingerprints (GoogleBot, archive.org) [1b54c8c2ecb76704-hunter].
- Discovery of internal patterns in published documents: usernames (alphanumeric <8 chars, name@workstation format), workstation naming schemes (W######), local filesystem paths (C:/Users/, /Users/, \\internal\\), template GUIDs [1b54c8c2ecb76704-hunter].
- XMP dc:title fields containing temporary filesystem paths instead of document titles [1b54c8c2ecb76704-hunter].

## Investigation path
1. **Government document portal website** → Accessed and enumerated published sitemap index *(via Public sitemap.xml)* → Discovered 44 sub-sitemaps exposing 80,000+ URLs including 15,000+ PDFs and 700+ DOCX files, all enumerable without authentication. This transformed a potential single-file issue into a bulk-harvestable corpus [1b54c8c2ecb76704-hunter].
2. **List of enumerated document URLs from sitemap** → Automated metadata extraction from downloaded documents *(via PDF and DOCX file metadata (author fields, XMP packets, docProps))* → Extracted internal staff account names (alphanumeric identifiers), workstation naming patterns (NAME@W######), local filesystem paths (C:/Users/<name>/..., /Users/<name>/...), internal .dotx template GUIDs, and company identifiers. One PDF had XMP dc:title field containing a temporary filesystem path instead of a document title [1b54c8c2ecb76704-hunter].
3. **DOCX file metadata** → Inspected for tracked changes, comments, and recoverable deleted text *(via DOCX internal structure)* → Found no tracked changes or hidden content beyond metadata; all DOCX files contained Company field and internal template GUIDs but were otherwise clean [1b54c8c2ecb76704-hunter].
4. **Aggregate metadata corpus** → Analysis of patterns across 15,000+ files *(via Collected metadata inventory)* → The systematic nature of the leak created an enumerable directory of internal infrastructure: account naming conventions, workstation numbering schemes, and template systems. Scale elevated severity from individual low-severity disclosures to medium-severity reconnaissance surface [1b54c8c2ecb76704-hunter].

## Detection ideas
- **Query (reconstructed)**: Detects bulk document harvesting behavior. Tune threshold based on legitimate crawler traffic. High false positive risk from legitimate archiving/indexing services; baseline known good crawlers (GoogleBot, archive.org) and focus on anomalous patterns. Will break if attacker uses realistic browser user-agent and rate-limits requests [1b54c8c2ecb76704-hunter].
```query
# Hunt for outbound requests systematically fetching document URLs from your org's sitemap
# Data source: Web proxy logs, CDN logs
# Look for:
# - Sequential GET requests to PDF/DOCX paths matching sitemap structure
# - Single source IP fetching >100 documents in <1 hour
# - User-agent patterns: curl, python-requests, wget without typical browser headers
# - Referer header empty or missing on bulk document fetches

index=web_proxy OR index=cdn_logs
| where http_method="GET" 
| where uri_path matches "\.(pdf|docx)$"
| stats dc(uri_path) as unique_docs, count by src_ip, user_agent, time_window=1h
| where unique_docs > 100
| where user_agent matches "(curl|python|wget|libwww)" OR user_agent=""
| table src_ip, user_agent, unique_docs, count
```
- **Heuristic (reconstructed)**: Preventive control for publishing pipeline. Requires integration at document management system ingest point. Most effective implemented as automated gate in CMS/DAM workflow rather than post-hoc detection [1b54c8c2ecb76704-hunter].
```heuristic
BEFORE publication workflow:
1. Enumerate all documents staged for publication
2. Extract metadata from each file using exiftool -a -G1 or equivalent
3. Flag any file containing:
   - Author field matching internal username pattern (e.g., alphanumeric <8 chars, or name@workstation format)
   - XMP or docProps containing local filesystem paths (C:/Users/, /Users/, \\internal\\)
   - Company/Template fields containing non-public identifiers
   - dc:title matching filesystem path patterns
4. Quarantine flagged files for sanitization before publish
5. Run exiftool -all= to strip all metadata, preserve sanitized copy for publication
```
- **Query (reconstructed)**: Exposure hunting query to find existing metadata leaks in your published document estate. Run as one-time audit or periodic check. Regex patterns should be tuned to your org's username/workstation naming conventions. No runtime telemetry dependency [1b54c8c2ecb76704-hunter].
```query
# Exposure hunt: find already-published documents on your estate that contain metadata leakage
# Run locally against document repository or via web scraping your own published docs
# Requires: exiftool installed, list of public document URLs

#!/bin/bash
# For each document URL in sitemap:
for url in $(curl -s https://your-org.com/sitemap.xml | grep -oP '(?<=<loc>)[^<]+\.pdf|docx'); do
  curl -s "$url" -o /tmp/doc.tmp
  exiftool -Author -Creator -Company -XMP:All /tmp/doc.tmp | grep -iE '(C:/Users/|/Users/|@W[0-9]{4,}|\\\\|<internal_domain>)' && echo "LEAK: $url"
done
```

## Pitfalls
- To detect bulk document metadata harvesting: monitor for single-source IPs fetching >100 documents/hour from public document repositories with non-browser user-agents or missing referers; baseline legitimate crawlers first to reduce false positives [1b54c8c2ecb76704-hunter].
- Sitemap enumeration is the key enabler: when hunting for exposed data at scale, always check for sitemap.xml/sitemap_index.xml first—it transforms single-file disclosures into corpus-level reconnaissance by providing the complete URL inventory without authentication [1b54c8c2ecb76704-hunter].
- Preventive metadata stripping is more effective than detection: integrate exiftool -all= (or equivalent) as an automated gate in the document publishing pipeline before files reach the web server; strip on ingest, not on incident [1b54c8c2ecb76704-hunter].
- Aggregate risk changes severity: a single PDF author field is low-severity; 15,000 files with predictable URLs and a public index is medium-severity reconnaissance. When scoping document metadata issues, always assess whether the leak is systematic and bulk-harvestable [1b54c8c2ecb76704-hunter].
- Document metadata exposes multiple reconnaissance layers: usernames enable credential attacks, workstation naming reveals infrastructure conventions, filesystem paths leak organizational structure, and template GUIDs map internal document systems—treat all as OSINT surface [1b54c8c2ecb76704-hunter].
- Exposure hunting for this class: periodically scrape your own published documents and run metadata extraction looking for internal patterns (local paths, @workstation suffixes, internal domain names); this is a point-in-time audit with no telemetry dependency [1b54c8c2ecb76704-hunter].
- User-agent and rate are weak signals: attackers can trivially use realistic browser strings and slow their requests; focus behavioral detection on the sitemap->sequential document fetch pattern rather than individual request characteristics [1b54c8c2ecb76704-hunter].
- Always start reconnaissance with sitemap.xml/sitemap_index.xml enumeration—published sitemaps instantly convert single-file issues into systematic enumerable surfaces [1b54c8c2ecb76704-hunter].
- When writing detections for bulk document harvesting, consider flagging metadata-extraction user-agents specifically (exiftool, metadata parsers) in addition to generic curl/wget [1b54c8c2ecb76704-hunter].
- For exposure hunting on your own estate, extract and parse XMP metadata packets separately from standard PDF fields using exiftool -a -G1—dc:title and other XMP fields leak filesystem paths that standard metadata dumps might miss [1b54c8c2ecb76704-hunter].
- When assessing DOCX files, check docProps/app.xml and docProps/core.xml specifically for Company fields and .dotx template GUIDs—these provide exact internal file paths to target during forensic extraction [1b54c8c2ecb76704-hunter].

## Sources
- 1b54c8c2ecb76704-hunter: https://infosecwriteups.com/the-metadata-nobody-reads-how-a-government-portal-leaked-internal-usernames-across-15-000-91194827019b?source=rss----7b722bfd1b8d---4
