---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 13
single_source_claims: 13
uncited_claims: 0
confidence: low
from_proposal: 20261205-171113.json
---

# Public cloud storage bucket exposure (GCS listing and object access)

## When it applies
- Suspected or reported public exposure of a storage bucket, especially a CMS or blog asset bucket that may hold pre-release (draft) material. [d2cb83934b42fabd]
- One source, a known misconfiguration class (Google Cloud blog bucket, 2020). [d2cb83934b42fabd]

## Fast external verification (do this before anything elaborate)
1. Get the bucket names from public asset URLs on the site (`storage.googleapis.com/<bucket>/...`). [d2cb83934b42fabd]
2. Request the bucket root anonymously over HTTPS. `AccessDenied` ("Anonymous caller does not have storage.objects.list access") means listing is blocked. An XML `ListBucketResult` means it is publicly listable. [d2cb83934b42fabd]
3. Try every endpoint form: `storage.googleapis.com/<b>`, `<b>.storage.googleapis.com`, `storage.cloud.google.com/<b>`, `sandbox.google.com/storage/<b>`. [d2cb83934b42fabd]
4. Test object reads separately from listing. A bucket that blocks list may still serve objects whose names are known (`storage.objects.get`). [d2cb83934b42fabd]
5. Read the listing for keys, `LastModified` and `Generation`. Compare upload times with the site's publication dates to find draft or unreleased content and measure how much lead time the exposure gave. [d2cb83934b42fabd]

## Root cause and internal pivots
- Misconfiguration: `roles/storage.objectViewer` or `roles/storage.legacyBucketReader` granted to `allUsers` (or `allAuthenticatedUsers`). [d2cb83934b42fabd]
- In GCP audit, look for `storage.setIamPolicy` events whose bindings add `allUsers`/`allAuthenticatedUsers`. That marks the start of exposure. Then check data-access logs, if enabled, for anonymous reads. [d2cb83934b42fabd]

## Detection ideas
- Alert on `storage.setIamPolicy` adding public members to production buckets. [d2cb83934b42fabd]
- Run a periodic org-wide scan of bucket IAM for public members holding viewer, legacy reader or admin roles. [d2cb83934b42fabd]

## Pitfalls
- Listing alone leaks metadata that helps recon even when objects are protected. [d2cb83934b42fabd]
- GCP's default is to deny public listing. One IAM change exposes everything, so history matters more than current state. [d2cb83934b42fabd]

## Sources
- d2cb83934b42fabd: https://websecblog.com/vulns/public-google-cloud-blog-bucket/
