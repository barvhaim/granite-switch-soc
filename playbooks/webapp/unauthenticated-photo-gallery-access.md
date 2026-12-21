---
agent: webapp
version: 2
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 32
single_source_claims: 23
uncited_claims: 9
confidence: medium
from_proposal: 20261129-131327.json
---

# Unauthenticated Photo Gallery, File and Cloud Bucket Access

When testing photo galleries, file sharing, CMS/blog image storage or document management, check whether direct file URLs work without authentication. Open them in an incognito window, and test whether the backing cloud bucket can be listed anonymously [29d88c37ff5e0bbb, d2cb83934b42fabd].

## When this applies

- Photo gallery platforms (wedding photographers, event photography, photo printing services)
- Document sharing, file storage and hosting services
- Blogs/CMS that serve images from cloud buckets (GCS, S3, Azure Blob). Draft and scheduled posts upload images before publication [d2cb83934b42fabd]
- Industries with shared platform providers where one vulnerable SaaS affects many downstream businesses

## Triage signals

- URL patterns like `/uploads/`, `/media/`, `/photos/`, `/galleries/`, `wp-content/uploads/`
- Image URLs pointing at `storage.googleapis.com/<bucket>/` or `<bucket>.s3.amazonaws.com` [d2cb83934b42fabd]
- Several buckets from the same organisation (prod/publish naming) [d2cb83934b42fabd]
- Short generic domain names (ask, call, chat, get, hello) that suggest template cloning

## Investigation path

1. **Collect file URLs in an authenticated session** via DevTools
2. **Open them in incognito.** If the content loads, access control is missing [29d88c37ff5e0bbb]
3. **Check URL predictability** (sequential IDs, timestamps) [29d88c37ff5e0bbb]
4. **Check caching.** Missing `Cache-Control: no-store, private` leaves files in the browser cache after logout [29d88c37ff5e0bbb]
5. **Enumerate third-party scripts** with DOM access to file URLs [29d88c37ff5e0bbb]
6. **Test sibling domains** via crt.sh/WHOIS [29d88c37ff5e0bbb]
7. **Extract bucket names** from public image URLs and try anonymous listing on every GCS format: `storage.googleapis.com/<b>/`, `<b>.storage.googleapis.com/`, `storage.cloud.google.com/<b>/`, `sandbox.google.com/storage/<b>/` [d2cb83934b42fabd]
8. **Compare sibling buckets.** One returning `AccessDenied ... storage.objects.list` while another returns `ListBucketResult` means the second is the misconfigured one [d2cb83934b42fabd]
9. **Test object reads separately from listing.** A bucket that refuses listing may still serve known filenames (other specialists' note) [d2cb83934b42fabd]
10. **Show impact with metadata only.** Compare LastModified/Generation timestamps against publish dates to show unpublished/draft assets exist. Open as few objects as needed [d2cb83934b42fabd]

## Detection ideas

**For defenders:**

- Alert on direct file requests to sensitive directories that lack session cookies
- Monitor for sequential file ID enumeration from one source IP
- GCP audit logs: `storage.setIamPolicy` adding `allUsers`/`allAuthenticatedUsers` [d2cb83934b42fabd]

## Pitfalls

- Browser-safe values (reCAPTCHA site keys, Stripe `pk_`, Supabase `anon`) are not secrets [229ca1cd91c40cc8]
- Some platforms intentionally allow public galleries; check the terms [29d88c37ff5e0bbb]
- A bucket that is meant to be public (published images) is not a bug. The finding is **listing** that exposes unpublished content. Name the root cause as `roles/storage.objectViewer` or `roles/storage.legacyBucketReader` granted to `allUsers` [d2cb83934b42fabd]
- Test only buckets that belong to in-scope assets, not third-party ones the program merely uses.

## Takeaways

- On gallery platforms, check `Cache-Control` on sensitive image responses [29d88c37ff5e0bbb]
- In shared-SaaS industries, test cross-customer access by ID manipulation [29d88c37ff5e0bbb]
- On secrets found on short generic domains, check sibling domains [229ca1cd91c40cc8]
- CMS/blog buckets are high-value because they hold draft content with business impact [d2cb83934b42fabd]

## Real-world cases

- 22 of 26 Polish photography web apps exposed customer photos without authentication [29d88c37ff5e0bbb]
- One operator cloned a Slack webhook across 13 domains [229ca1cd91c40cc8]
- Google Cloud blog bucket `gweb-cloudblog-publish` was anonymously listable and exposed draft-post images, while The Keyword's bucket denied listing (Google VRP, rewarded 2019; amount not stated) [d2cb83934b42fabd]

## Sources

- [29d88c37ff5e0bbb](https://niebezpiecznik.pl/post/wiele-podmiotow-z-branzy-foto-udostepnia-dane-osobowe-klientow-bez-logowania-trzeba-w-koncu-cos-z-tym-zrobic/)
- [229ca1cd91c40cc8](https://cyble.com/blog/secret-exposure-across-ai-built-websites/)
- [d2cb83934b42fabd](https://websecblog.com/vulns/public-google-cloud-blog-bucket/)
