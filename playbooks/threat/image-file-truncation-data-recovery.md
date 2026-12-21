---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 49
single_source_claims: 30
uncited_claims: 19
confidence: low
from_proposal: 20261121-020526.json
---

# Data recovery from improperly truncated image files (aCropalypse CVE-2023-21036 pattern)

## When it applies
- Privacy incident investigations where users report sensitive data visible in cropped/edited images they shared.
- Forensic analysis of screenshot editing tools, image cropping applications, or file-overwrite bugs.
- Security assessments of mobile OS screenshot utilities (Android, iOS) or desktop image editors.
- Investigations of file-handling API misuse leading to incomplete truncation (parseMode, fopen, FileOutputStream without O_TRUNC).
- Cases involving PNG files with trailing data beyond the IEND chunk.

## Triage signals
- PNG files larger than expected for their visible dimensions, especially after cropping operations. [4478fb9de217cdfe]
- PNG files containing zlib-compressed data beyond the IEND chunk (use `pngcheck` or hex editor to verify). [4478fb9de217cdfe]
- User reports of sensitive information (addresses, credentials, personal data) visible in shared cropped screenshots despite being outside the visible crop area. [4478fb9de217cdfe]
- Android screenshot editing applications using `parseMode('w')` instead of `parseMode('wt')` or file operations missing O_TRUNC flag. [4478fb9de217cdfe]
- Applications that overwrite files without explicit truncation when the new content is shorter than the original. [4478fb9de217cdfe]

## Investigation path
1. **When you receive a report of sensitive data visible in a cropped image, verify the file contains trailing data.** Use `pngcheck -v <file>` or a hex editor to examine the PNG structure. Look for data after the IEND chunk (bytes `49 45 4E 44 AE 42 60 82` in hex). If additional IDAT chunks or zlib streams exist beyond IEND, the file was improperly truncated. [4478fb9de217cdfe]
2. **Extract and analyze the trailing data to understand compression format.** For PNG files, trailing data is typically zlib-compressed IDAT chunks from the original image. Check if compression uses dynamic Huffman coding (most common in PNG) or static Huffman coding. Dynamic Huffman is easier to exploit because the Huffman tree is re-specified at each block boundary (~16KB intervals), providing synchronization points. [4478fb9de217cdfe]
3. **Develop or use a bit-offset enumeration tool to locate zlib block boundaries in the trailing data.** Key insight: zlib blocks are bit-aligned, not byte-aligned, so you must test all 8 possible bit-offsets within each byte. For each bit-offset:
   - Check for dynamic Huffman block signature (specific bit patterns indicating block start)
   - Attempt zlib decompression starting at that offset
   - Apply plausibility checks: does the decompressed data resemble image data (reasonable byte value distribution, patterns consistent with pixels)?
   [4478fb9de217cdfe]
4. **Pre-initialize the zlib decompression window with dummy data to handle missing backreferences.** Zlib's LZ77 compression uses a 32KB sliding window—if the missing portion of the file contained data that later blocks reference via backreferences, decompression will fail or produce corrupt output. Workaround: initialize the window with 32KB of a repeated dummy byte (e.g., 'X' or 0x00). This allows decompression to proceed; missing backreferences will produce uniform grey or colored blocks in the recovered image, but the rest of the data will be intelligible. [4478fb9de217cdfe]
5. **Iterate through candidate bit-offsets and reconstruct partial images.** For each candidate offset that produces plausible decompressed data:
   - Reconstruct the PNG IDAT chunk structure
   - Rebuild a valid PNG file with the recovered data
   - Visually inspect the recovered image for readable content
   - Regions with missing backreferences will appear as uniform colored blocks (grey if dummy byte was 0x00), but surrounding regions may contain the original screenshot content.
   [4478fb9de217cdfe]
6. **Assess real-world impact by scraping or analyzing shared images from common platforms.** For privacy bugs like aCropalypse, check where users commonly share cropped screenshots: Discord, Slack, Telegram, Twitter, forums. Write a scraper to collect your own or test users' shared images, then run the recovery tool against them to identify actual exposure. The researcher found multiple vulnerable images in personal Discord history, including a worst-case postal address exposure from an eBay screenshot. [4478fb9de217cdfe]
7. **For root cause analysis, patch-diff the vendor's fix if available.** In the aCropalypse case, Google's patch showed the bug was `parseMode('w')` instead of `parseMode('wt')`. The 't' suffix was required to set the O_TRUNC flag due to undocumented API behavior changes between Android versions. When investigating file truncation bugs, audit for:
   - `fopen()` modes missing truncation flags
   - `FileOutputStream` calls without explicit truncation
   - File mode parameters like 'w', 'r+', 'w+' that may have surprising defaults
   - Wrappers around file APIs (parseMode, custom file handlers) that don't propagate truncation flags correctly
   [4478fb9de217cdfe]
8. **Check for cross-format applicability.** aCropalypse affected PNG specifically, but similar bugs may affect other formats. Test JPEG (check for trailing data after EOI marker 0xFFD9), WebP, BMP. Any format that uses block-based compression with re-synchronization points is potentially exploitable via the same technique. [4478fb9de217cdfe]

## Detection ideas
- **File integrity check for trailing data in image files.** For PNG: flag files with data beyond IEND chunk. For JPEG: flag files with data beyond EOI marker (0xFFD9). For WebP: flag files with data beyond the final chunk's declared size. [4478fb9de217cdfe]
- **Anomalous file size patterns after editing operations.** Alert when a cropped or edited image file is larger than the original, or when file size does not decrease proportionally to the reduction in visible dimensions. [4478fb9de217cdfe]
- **Code audit pattern: search for file mode parameters that may be missing truncation flags.** Grep for: `fopen.*["']w["']`, `parseMode\(["']w["']\)`, `FileOutputStream(?!.*TRUNCATE)`, `open.*O_WRONLY(?!.*O_TRUNC)`. [4478fb9de217cdfe]
- **Runtime detection for file operations that overwrite without truncating.** Monitor filesystem APIs for patterns where a write operation opens an existing file, writes less data than the original file size, and closes without truncating. This is difficult at scale but feasible in targeted endpoint monitoring. [4478fb9de217cdfe]

## Response checks
- **Immediately audit all file-writing code paths in affected applications for truncation flag usage.** Ensure `O_TRUNC`, `parseMode('wt')`, or equivalent truncation mechanisms are used when overwriting files. Test with files of varying sizes to confirm truncation works correctly. [4478fb9de217cdfe]
- **For applications with confirmed truncation bugs, publish a security advisory with steps for users to identify and remove affected files.** Users should delete or re-crop any screenshots edited with the vulnerable version. Provide a detection script or tool users can run on their own image libraries. [4478fb9de217cdfe]
- **Coordinate with platforms where affected images were shared** (Discord, Slack, Twitter, forums) to assess exposure. Request takedown or re-upload of vulnerable images if users report sensitive data leakage. [4478fb9de217cdfe]
- **Build or deploy automated scanning tools to detect trailing data in shared images.** Scan user-uploaded images for data beyond format-defined end markers; flag or quarantine files with trailing content for review. [4478fb9de217cdfe]
- **Rotate or invalidate any credentials, addresses, or sensitive data that may have been exposed in shared images.** Treat any image shared via chat platforms or public forums as potentially compromised if it was edited with a vulnerable tool. [4478fb9de217cdfe]

## Pitfalls
- **Compression format knowledge is the investigation bottleneck.** Without understanding DEFLATE, LZ77, Huffman coding, and zlib block structure, you cannot build a recovery tool. Invest in learning low-level format manipulation for zlib, PNG IDAT chunks, and similar formats. This is a force multiplier for future similar bugs. [4478fb9de217cdfe]
- **Not all truncated zlib streams are recoverable.** Static Huffman coding or formats without periodic re-synchronization points (every ~16KB in PNG) are much harder to exploit. General-case recovery is nearly impossible without the Huffman tree from the file start. Dynamic Huffman with frequent re-sync is the recoverable case. [4478fb9de217cdfe]
- **Pre-computing bit-shifted versions of the data stream (all 8 possible bit alignments within a byte) rather than trying to manipulate bits during parsing** is an implementation optimization that dramatically speeds up bit-offset enumeration. Build this into your tool from the start. [4478fb9de217cdfe]
- **Patch-diffing closed-source Android code when full source isn't available is difficult.** Focus on issue tracker bug reports (Google Issue Tracker, vendor bug trackers) that describe behavior changes—they often reveal the exact API calls involved in security bugs without requiring source code access. [4478fb9de217cdfe]
- **The recovered image will not be perfect.** Missing backreferences produce uniform colored blocks (grey, black, white depending on dummy byte used). This is expected behavior, not a tool failure. The goal is to recover enough of the original content to assess privacy impact, not to restore the original image pixel-perfect. [4478fb9de217cdfe]
- **Scraping chat platforms for vulnerable images requires caution.** Only scrape your own data or test accounts you control. Do not scrape other users' images without consent and legal authorization. For VRP submissions, use your own Discord/Telegram history as proof-of-concept. [4478fb9de217cdfe]

## Open questions
- What is the full scope of applications and Android versions affected beyond Google Pixel 7 Pro screenshot cropping? [4478fb9de217cdfe]
- Were any other file formats (JPEG, WebP, BMP) similarly affected by the parseMode API misuse in Android? [4478fb9de217cdfe]
- How many users were actually impacted and exploited in the wild before disclosure? [4478fb9de217cdfe]
- What other Android OEM implementations (Samsung, Xiaomi, OnePlus) might have similar file truncation bugs? [4478fb9de217cdfe]
- Can this technique be applied to video files with block-based compression (H.264, VP9) if trailing data exists? [4478fb9de217cdfe]

## Sources
- 4478fb9de217cdfe-threat: https://www.da.vidbuchanan.co.uk/blog/exploiting-acropalypse.html
