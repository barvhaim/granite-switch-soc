---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 19
single_source_claims: 19
uncited_claims: 0
confidence: low
from_proposal: 20261129-123218.json
---

# Credential-phishing page kit analysis (cloud-hosted HTML, Telegram exfiltration, in-browser recon)

## When it applies
- A phishing email (e.g., a password-expiry lure) links to a single HTML page on a user-content host (storage.googleapis.com, S3, Azure Blob) with the recipient's email in the URL fragment. [e56d2b7cb05958b9]
- You need to know what the kit collects and where the data goes, not just block the URL. [e56d2b7cb05958b9]

## Triage signals
- URL shape: `storage.googleapis.com/<bucket>/<path>/<file>.html#<email>`. [e56d2b7cb05958b9]
- The login form is personalised with the victim's domain, and the background is fetched from a screenshot service (thum.io) rendering the victim domain. [e56d2b7cb05958b9]
- Several layers of URL-encoding and JS obfuscation in the source. [e56d2b7cb05958b9]

## Investigation path
1. **Pull the URL and fragment from the email**; the fragment shows how the page is personalised. [e56d2b7cb05958b9]
2. **Load the page live (in isolation) with several victim domains in the fragment.** Template rendering and the screenshot background worked for some domains and failed for others (it failed for isc.sans.edu), which shows scope and logic. [e56d2b7cb05958b9]
3. **Deobfuscate fully** (strip URL-encoding, unpack JS) before drawing conclusions. The interesting behaviour sat beyond the credential capture. [e56d2b7cb05958b9]
4. **List the exfiltration message field by field.** This kit was multi-language and sent password, public IP, geolocation, browser info, language, timestamp and an "MX Record" field to the Telegram Bot API. When you find a bot token, extract the full message template. [e56d2b7cb05958b9]
5. **Look for in-browser recon calls:** fetch() to `dns.google/resolve` (or `cloudflare-dns.com/dns-query`) with type=MX for the victim domain. It identifies the victim's mail provider at harvest time, skips traditional DNS monitoring, and points to follow-on targeting by provider (BEC, ATO). [e56d2b7cb05958b9]
6. **Enumerate siblings on the host:** other objects under the same bucket and path prefix may be variants of the same campaign. [e56d2b7cb05958b9]

## Detection ideas
- Browser or proxy requests to `dns.google/resolve?...type=MX` (or other DoH endpoints with MX/TXT/SOA) from page JavaScript. [e56d2b7cb05958b9]
- HTML on storage.googleapis.com that references `api.telegram.org` and DoH endpoints. [e56d2b7cb05958b9]
- URL pattern with `@` inside the fragment on cloud-storage HTML; requests to thum.io carrying your own domain as a parameter. [e56d2b7cb05958b9]

## Pitfalls
- The page can look generic until you deobfuscate it; you'd miss the recon and exfil logic. [e56d2b7cb05958b9]
- DoH lookups don't appear in resolver logs; you need proxy or browser telemetry. [e56d2b7cb05958b9]
- Single-diary source with no attribution; MX collection is documented in other kits (e.g., Morphing Meerkat), so it doesn't prove a family. [e56d2b7cb05958b9]

## Open questions
- Which mail providers does the operator prioritise, and are the collected MX records feeding BEC? [e56d2b7cb05958b9]
- What other pages sit in the same bucket path? [e56d2b7cb05958b9]

## Sources
- e56d2b7cb05958b9-threat: https://isc.sans.edu/diary/rss/33526
