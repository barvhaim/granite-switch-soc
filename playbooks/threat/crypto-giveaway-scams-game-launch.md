---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 52
single_source_claims: 31
uncited_claims: 21
confidence: low
from_proposal: 20261130-034901.json
---

# High-profile launch scam campaigns: credential phishing, affiliate marketing, fake mobile apps, wallet drainers, and dropshipping fraud

## When it applies
- Major product launches (games, hardware, software) creating hype and high pricing that scammers exploit.
- Investigations of multi-vector scam campaigns targeting consumers around anticipated releases.
- Crypto wallet drainer investigations tied to product launch themes.
- Fake mobile app distribution (sideloaded APKs) using game/product branding.
- Dropshipping fraud using AI-generated product images for merchandise tied to popular brands.

## Triage signals
- Sites offering 'free' access to unreleased or high-priced products requiring sign-in, surveys, offer completions, or wallet connections. [4b63bcecbf231dbb]
- Cloned OAuth sign-in pages hosted on non-provider domains with spoofed browser tab titles. [4b63bcecbf231dbb]
- Content lockers promising downloads/codes after completing surveys, app installs, or subscriptions, with affiliate tracking parameters in redirect URLs. [4b63bcecbf231dbb]
- Fake social proof: hard-coded activity feeds, counters, chat messages in page source showing 'live' activity that doesn't change across sessions. [4b63bcecbf231dbb]
- Android APK packages with names matching unreleased games/products, signed by non-publisher certificates, containing advertising SDKs and anti-analysis techniques. [4b63bcecbf231dbb]
- Web pages requesting cryptocurrency wallet connections (WalletConnect, MetaMask, Trust Wallet, 560+ options) for product purchases from non-official distributors. [4b63bcecbf231dbb]
- E-commerce product listings with AI generation watermarks (OpenAI, Midjourney metadata) in product images, recently created shops, wire transfer or crypto payment methods. [4b63bcecbf231dbb]

## Investigation path
1. **When a major launch creates hype, map the scam landscape across monetization models.** Search for sites offering free access, discounted keys, early downloads, or merchandise tied to the product. Cluster findings by monetization type: credential phishing for account access, affiliate funnels for survey/install commissions, fake mobile apps for ad revenue, wallet drainers for crypto theft, dropshipping fraud for payment collection. Each targets a different victim action. [4b63bcecbf231dbb]

2. **For credential phishing sites, test the sign-in flow to identify cloned OAuth pages.** Click through the 'Get the game' or similar button and observe: (a) Does the page reload with a random ID in the URL? (b) Is the sign-in form hosted on the same domain instead of redirecting to `accounts.google.com` or legitimate OAuth endpoints? (c) Does the browser tab title spoof 'Sign in – Google Accounts' but the address bar reveals a phishing domain? (d) Is there no actual OAuth integration? This pattern confirms credential phishing. [4b63bcecbf231dbb]

3. **For fake code generator sites, follow the funnel through questionnaires and sponsored offers.** Track: (a) Location-based redirects to affiliate tracking links tagged with the site name. (b) Affiliate tracking parameters in backend requests. (c) Whether promised codes/files ever arrive after completing surveys/app installs. (d) Fake live activity feeds, counters, and chat messages in page source—check if these are static HTML/JavaScript, not real-time data. This reveals affiliate marketing fraud. [4b63bcecbf231dbb]

4. **For anonymous key shops, examine checkout process and site metadata.** Check: (a) Shop creation date (recently registered around launch window?). (b) Payment methods offered (wire transfer, crypto = hard-to-reverse). (c) Business information (placeholder emails, default regions, missing verification). (d) Review counts (suspiciously high for new stores?). This fingerprints high-risk non-delivery fraud. [4b63bcecbf231dbb]

5. **For download sites promising game files or companion packs, click download buttons and observe redirects.** Look for: (a) Redirect to content locker requiring offer completion (surveys, app installs, subscriptions) before download. (b) File upload dates showing impossible future dates—fabricated metadata. (c) Affiliate tracking in redirect URLs. (d) No actual download provided after offer completion. This confirms file-sharing affiliate fraud. [4b63bcecbf231dbb]

6. **For fake mobile game APKs, download and analyze the package.** Prioritize checks: (a) Package name patterns (e.g., `com.gta6.*`) and signing certificates (individual developer vs. publisher cert). (b) First-seen dates predating official announcements (e.g., March 2024 for April 2026 console launch). (c) Reuse across multiple filenames (1,700+ uploads under 90+ names signals mass distribution). (d) Advertising SDK dominance in manifest and bytecode. (e) Anti-analysis techniques (debugger/ADB checks, obfuscated methods). (f) Permissions and API calls for device fingerprinting (SIM operator, installed apps, running processes). (g) Community reputation scores (malicious flags from sandbox voters). [4b63bcecbf231dbb]

7. **For crypto wallet drainer sites, examine wallet connection flows.** Check: (a) Number of supported wallets (560+ = drainer signature; legitimate stores support few mainstream options). (b) Payment method (crypto-only or primary?). (c) Domain registration date (recent?). (d) Publisher relationship (site unrelated to known game distributor?). (e) Transaction approval requests—do they exceed stated payment amounts? Always inspect transaction details in wallet UI before signing. [4b63bcecbf231dbb]

8. **For dropshipping merchandise fraud, verify product images with AI detection tools.** Run product photos through AI content verification tools to check for generation watermarks (OpenAI, Midjourney, Stable Diffusion metadata). Cross-check: (a) Reverse image search to see if same image appears on multiple unrelated shops. (b) Site age and payment methods (new sites offering wire/crypto = higher risk). (c) Verified business information (missing or generic?). [4b63bcecbf231dbb]

9. **When official announcements specify platforms and release dates, use these as ground truth for scam detection.** Example: Rockstar announced GTA 6 for PlayStation 5 and Xbox Series X|S only; any site offering Android/iOS versions, PC pre-orders before official announcements, or free access is fraudulent. Official platform lists contradict scam claims. [4b63bcecbf231dbb]

10. **Investigate infrastructure clusters to link seemingly independent scam sites.** Look for: (a) Domain registration dates around announcement or launch window. (b) Shared templates (HTML/CSS/JS fingerprints). (c) Common affiliate tracking tags. (d) Overlapping payment processors. (e) Related APK package names or signing certificates. (f) Traffic acquisition methods (paid ads on which platforms, SEO for which keywords, social media networks). [4b63bcecbf231dbb]

## Detection ideas
- **Credential phishing:** Flag sites offering 'free' or early access to high-profile products where the Continue with Google (or OAuth) button reloads the same domain instead of redirecting to legitimate OAuth endpoints. Check URL bar for non-provider domains hosting sign-in forms with provider branding. [4b63bcecbf231dbb]
- **Fake mobile apps:** Identify Android APKs with package names matching unreleased products (e.g., `com.productname.*`) that: (a) are signed by non-publisher certificates, (b) contain advertising SDK references in manifest/bytecode, (c) include anti-analysis techniques (debugger checks, obfuscated methods), (d) query device identifiers and installed apps. Cross-reference package signature with known publisher certificates. [4b63bcecbf231dbb]
- **Crypto wallet drainers:** Flag web pages requesting wallet connections for product purchases when: (a) site is not a known distributor (Steam, Epic, etc.), (b) cryptocurrency payment is only or primary method, (c) site uses product branding but domain is recently registered or unrelated to publisher. Alert on wallet approval requests exceeding stated payment amounts. [4b63bcecbf231dbb]
- **Affiliate marketing fraud:** Detect content locker behavior—sites promising file downloads but redirecting to intermediate pages requiring 'offer completion' (surveys, app installs, subscriptions) before delivery. Look for affiliate tracking parameters in redirect URLs and file metadata showing impossible future upload dates. [4b63bcecbf231dbb]
- **Dropshipping fraud:** Flag e-commerce product listings where primary product images contain AI generation watermarks (OpenAI, Midjourney, Stable Diffusion metadata) and the shop: (a) was recently created, (b) lacks verified business information, (c) offers only wire transfer or crypto payment, or (d) has suspiciously high review counts for a new store. [4b63bcecbf231dbb]
- **Fake social proof:** Inspect page source for hard-coded activity feeds, counters, and chat messages that claim to be 'live' but do not change across sessions or page reloads. Static HTML/JavaScript masquerading as real-time data. [4b63bcecbf231dbb]

## Response checks
- Report credential phishing domains to hosting providers, domain registrars, and abuse contacts for OAuth providers (Google, Microsoft, etc.).
- Report fake mobile APKs to app distribution platforms and mobile security vendors. Submit samples to VirusTotal, Google Play Protect, and sandbox services.
- Report wallet drainer sites to hosting providers, domain registrars, and cryptocurrency wallet vendors (MetaMask, Trust Wallet, Coinbase Wallet).
- Report affiliate marketing fraud to the affiliate networks identified in tracking parameters. Request termination of fraudulent publisher accounts.
- Report dropshipping fraud to payment processors (Stripe, PayPal, etc.) and e-commerce platforms (Shopify, WooCommerce) for merchant account suspension.
- Coordinate with social media platforms (YouTube, X, Instagram, TikTok) and search engines (Google, Bing) to remove scam ads and demote scam sites in search results.
- Publish consumer advisories with screenshots and domain lists to warn potential victims around high-profile launch windows.

## Pitfalls
- Hash count alone is misleading. The APK appeared under 90+ different names and was uploaded 1,700+ times—tracking repackaging scale helps measure distribution reach, but each upload may have different signatures. Cluster by package name, certificate, and behavioral fingerprints. [4b63bcecbf231dbb]
- Cloned OAuth pages can be detected by checking whether the login form is hosted on the legitimate provider's domain. Always verify the URL bar before entering credentials, even if the tab title and page styling look correct. [4b63bcecbf231dbb]
- Content lockers promising free codes or downloads are affiliate marketing funnels. They track visitor location, redirect to geo-targeted offer walls, and earn commissions from completed surveys, app installs, or subscription sign-ups. The promised file or code never arrives. [4b63bcecbf231dbb]
- Fake social proof (live activity feeds, counters, chat messages) embedded in scam page source can be identified by inspecting the DOM or observing that 'live' elements do not change across sessions or page reloads. [4b63bcecbf231dbb]
- When analyzing suspicious APKs, do not rely on file reputation alone—the sample had 0% detection on VirusTotal initially. Use behavioral analysis: advertising SDK dominance, anti-analysis techniques, permissions/API calls for device fingerprinting, community reputation scores. [4b63bcecbf231dbb]
- Crypto wallet drainer sites follow a predictable pattern: offer a product for crypto payment, prompt wallet connection, request transaction approval. The approval can grant permission to move tokens beyond the stated amount. Always inspect transaction details in wallet UI before signing. [4b63bcecbf231dbb]
- Dropshipping scams using AI-generated product images can be identified by running photos through AI detection tools to check for generation watermarks. Reverse image search to see if same image appears on multiple unrelated shops. [4b63bcecbf231dbb]
- For high-profile launch scams, investigate infrastructure clusters but do not assume all scam sites are operated by the same actor. Different monetization models (credential phishing vs. affiliate marketing vs. wallet drainers) may indicate separate operators exploiting the same theme. Cluster by infrastructure patterns and TTPs, not only by product branding. [4b63bcecbf231dbb]

## Open questions
- What are the specific scam domain names hosting the Google phishing pages, fake code generators, and APK distribution networks for this campaign?
- Which affiliate networks are these content lockers using, and can their tracking parameters be fingerprinted?
- What is the full infrastructure overlap between the multiple 'free code' sites using the same template?
- What advertising networks are embedded in the fake game APKs, and do they have known ties to other ad fraud operations?
- How are these scam sites acquiring traffic—paid ads on which platforms, SEO for which keywords, or social media promotion on which networks?
- What is the payment processor or merchant account behind the fake key shops accepting card, PayPal, wire, and crypto?
- Are there domain registration patterns (registrar, NS, creation date clusters) linking the different scam categories together?
- What is the conversion rate and revenue model for each scam type (phishing, affiliate lockers, APK distribution, wallet drainers, dropshipping)?
- Has the fake game APK received any updates since initial appearance, and what do later versions contain?

## Sources
- 4b63bcecbf231dbb-threat: https://www.malwarebytes.com/blog/scams/2026/11/gta-6-scams-could-cost-you-your-account-money-or-crypto