---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 7
claims: 47
single_source_claims: 36
uncited_claims: 4
confidence: medium
from_proposal: 20261206-034111.json
---

# SaaS / cloud platform feature abuse: authorization gaps, sandbox escapes and insecure defaults

## When it applies
- You are assessing or triaging a report that a SaaS or cloud platform feature (API endpoint, sharing flow, scripting sandbox, theming or compilation feature, media pipeline, AI app builder) leaks data or lets one user act on another's resources.
- You are hunting for your organization's exposure through these platform bug classes, or through shadow apps built on AI app builders.
- Key mindset: these cases are vulnerability research on the platform itself, not intrusions with a CloudTrail trail. The investigation is a series of controlled experiments with your own test accounts and test data, followed by a check of what the customer-visible logs can and cannot show. [cbb2bfaff8c95bd8-cloud, 717e9648586a797a-cloud, 8eeaa5e81881cd50-cloud]

## Patterns and how to test them
### 1. Opaque identifiers acting as bearer tokens (Gmail attachmentId)
- Signal: calling an enumeration endpoint repeatedly (`users.messages.get`) returns a different ID each time for the same object, and old IDs keep working. That points to an association table rather than a fixed mapping, and is worth testing for authorization. [cbb2bfaff8c95bd8-cloud]
- Test: feed IDs into the retrieval endpoint (`users.messages.attachments.get`) using other mailboxes' messageId/attachmentId pairs. Then change one parameter at a time to an invalid value (messageId = `foo`) to see which parameters actually drive authorization. In the Gmail case only attachmentId mattered. [cbb2bfaff8c95bd8-cloud]
- Check how long IDs stay valid: IDs over a year old still worked, which stretches the exposure window past OAuth revocation. [cbb2bfaff8c95bd8-cloud]
- Impact path: third-party OAuth apps with gmail.readonly or gmail.modify that stored IDs could keep reading attachments after their consent was revoked. Review historical OAuth grants. Google patched this in January 2023. [cbb2bfaff8c95bd8-cloud]

### 2. One service granting permissions in another (Classroom to Drive ownership)
- The Classroom `writesubmission` call carries a Drive file ID in plaintext. Swapping in a victim's file ID failed when tried directly. [717e9648586a797a-cloud]
- It succeeded after the victim was added as a member (teacher) of an attacker-controlled classroom: submitting the victim's file ID transferred ownership to every teacher, including the attacker. [717e9648586a797a-cloud]
- Lesson: when a direct IDOR fails, change the relationship context (shared workspace, org, invitation) and retry. Features that grant permissions automatically across a service boundary are high-value targets. [717e9648586a797a-cloud]

### 3. The same user ID across authenticated and anonymous sessions (Docs /bind)
- The real-time collaboration channel (`/bind`) exposed the same per-product userId whether the user was signed in or appeared as an "Anonymous Animal". An attacker who had collected the ID in a shared document could recognise the victim in a public one. Reversing the ID to an email was not possible, so this was limited to targeted tracking. [c8b5c15895d49bcd-cloud]
- Test: capture IDs in an authenticated context first, then visit public resources and check whether the same IDs leak. Check whether IDs are scoped per product. [c8b5c15895d49bcd-cloud]

### 4. Sandbox escape at a language boundary (Apps Script on Rhino)
- `getClass()` was reachable on enumeration objects (e.g. `Utilities.Charset`). Most Class methods were blocked by a whitelist, but methods returning arrays got through. Calling JS `shift()` on the converted array unwrapped the objects inside, and `Logger.log` serialized them, leaking internal Google service names. [a0f76a5737627360-cloud]
- Test in any scripting or serverless sandbox: reflection APIs (`getClass`, `__class__`, `type`), the points where Java and JS (or other) objects convert, methods that return collections, and logging or serialization as the way data gets out. [a0f76a5737627360-cloud]

### 5. Server-side compilation of user content (Apigee portal SCSS)
- The documentation showed portal themes accept SCSS, which means a server-side compiler. Then `@import '/etc/shadow'` failed to compile and printed the file contents in the error message. That is file read as root through error output. [51350417275aac6d-cloud]
- Test any feature that compiles or transforms user input (SCSS/LESS, templates): include directives, absolute paths and traversal, and whether errors echo file contents. Lead from the web-app specialist: try remote-URL imports for SSRF to metadata, and look for Drupal `settings.php` on Apigee portals. [51350417275aac6d-cloud]

### 6. Resource amplification in managed media pipelines (YouTube MP4 timescale)
- A mismatch between the declared timescale (MDHD) and the frame timestamps let a 4 MB file claim 15 hours, getting past the 12-hour limit, which was checked against metadata. A 3-hour claim produced 825 MB of output (about 20,600%) because the transcoder enforces a constant frame rate. A 750-day claim projects to terabytes. [301535f8e66257f4-cloud]
- Google paid $0, saying the transcoders eventually give up. The visible effect was jobs stuck in processing ("Processing abandoned"), not crashes. [301535f8e66257f4-cloud]
- Test: compare duration taken from metadata with the actual frame count, measure the output/input ratio during processing, and find which component times out first and whether jobs can be queued faster than that. [301535f8e66257f4-cloud]

### 7. Insecure defaults in AI app builders (Grok-built apps)
- Finding them: builder apps live on predictable subdomains, and passive DNS (or certificate transparency, a hunter lead) lists them. Claroc found 37,571 apps; 35,578 (94.7%) loaded without sign-in, about 1 in 10 held internal or personal data, and about 2% were rated high or critical. One source. [8eeaa5e81881cd50-cloud]
- The default sharing setting was "Anyone with the link". In the generated auth code, every Google or X user who signed in was added to the authorized team before the permission check, so any account could view, edit and delete data. Some apps had plaintext passwords embedded. [8eeaa5e81881cd50-cloud]
- Reproduce with your own test apps on the default settings. Load each app's first page without auth. Then sign in with an uninvited account and try reading, editing and deleting. [8eeaa5e81881cd50-cloud]

## Investigation path (generic)
1. Read the platform documentation for features that imply server-side processing, automatic permission grants, or opaque references. [51350417275aac6d-cloud, 717e9648586a797a-cloud]
2. Use an intercepting proxy on the feature's API calls. Note every resource ID and which parameters look like they drive authorization. [717e9648586a797a-cloud, cbb2bfaff8c95bd8-cloud]
3. Swap parameters one at a time across your own accounts, including garbage values. Record which swaps fail and which succeed; the failures map the RBAC logic. [cbb2bfaff8c95bd8-cloud, 717e9648586a797a-cloud]
4. If direct swaps fail, set up a relationship (membership, share, invite) and repeat. [717e9648586a797a-cloud]
5. Check data lifetime: do old IDs or tokens survive deletion or revocation? [cbb2bfaff8c95bd8-cloud]
6. For exposure hunting in your own org: query DNS logs and passive DNS/CT for AI-builder domains, and admin logs for OAuth consents to builder apps. Then for each app, check passive DNS first-seen, app access logs, data operations, and embedded credentials. [8eeaa5e81881cd50-cloud]
7. Before writing detections, establish what the customer-visible audit logs record. In most of these cases the key parameters (attachmentId, file_id, /bind userId) may not be logged. [cbb2bfaff8c95bd8-cloud, 717e9648586a797a-cloud, c8b5c15895d49bcd-cloud]

## Detection ideas (all reconstructed, not validated)
- Workspace: a Drive ownership change from user A to user B where B teaches a classroom A recently joined, and the transfer came through a submission rather than a share. Also flag ADD_MEMBER followed within 24 h by a submission referencing the new member's files. [717e9648586a797a-cloud]
- Gmail API: `attachments.get` by an OAuth app or service account against many mailboxes, or with attachmentIds the caller never received from `messages.get`. [cbb2bfaff8c95bd8-cloud]
- Apps Script: repeated `getClass()` calls followed by array methods and `Logger.log` of unusual object types. [a0f76a5737627360-cloud]
- Compilation services: errors containing filesystem paths or file contents; `@import` of absolute paths, /etc, /proc or metadata IPs. [51350417275aac6d-cloud]
- Media pipelines: output/input ratio above 1000% (catch it early in the job), claimed duration over the limit yet accepted, and jobs far above duration percentiles. [301535f8e66257f4-cloud]
- AI builders: more than 100 unique subdomain lookups to one builder domain from one source per day; corporate-domain users signing in to builder apps owned by outsiders; and in generated code, scan for user-add calls placed before permission checks, or string-literal passwords. [8eeaa5e81881cd50-cloud]
- Builder domains to put in DNS hunts (hunter list): lovable.app, replit.app, vercel.app, bolt.new, base44.com, plus the Grok domain. [8eeaa5e81881cd50-cloud]

## Pitfalls
- Most of these sources are bug-bounty write-ups from 2016–2024, and the bugs are patched. Reuse the testing method, not the specific bug. [a0f76a5737627360-cloud, 51350417275aac6d-cloud, cbb2bfaff8c95bd8-cloud]
- Authorization on the enumeration endpoint does not mean the retrieval endpoint checks it again. [cbb2bfaff8c95bd8-cloud]
- Hard-to-guess subdomains or links are not access control; passive DNS indexes them. [8eeaa5e81881cd50-cloud]
- A sign-in button does not mean authorization. AI-generated auth code may let in anyone who signs in. [8eeaa5e81881cd50-cloud]
- A vendor saying "it eventually times out" does not rule out resource abuse that can be queued. [301535f8e66257f4-cloud]
- Never treat hosting on Google or Cloudflare as a sign of benign content.
- Test only with accounts and data you own.

## Open questions
- Do Workspace audit logs record the attachmentId or file_id parameters, so these bugs could be detected after the fact? [cbb2bfaff8c95bd8-cloud, 717e9648586a797a-cloud]
- Did the Classroom attack need the teacher role, or did student membership work too? [717e9648586a797a-cloud]
- Do AWS MediaConvert, Azure Media Services or the GCP Transcoder API check duration against frames? [301535f8e66257f4-cloud]
- Is there a builder-side log showing when an app's sharing changed, and who accessed exposed apps before disclosure? [8eeaa5e81881cd50-cloud]

## Sources
- cbb2bfaff8c95bd8-cloud: https://material.security/blog/how-material-security-uncovered-a-vulnerability-in-gmail-api
- 717e9648586a797a-cloud: https://secreltyhiddenwriteups.blogspot.com/2024/07/leaking-all-users-google-drive-files.html
- c8b5c15895d49bcd-cloud: https://feed.bugs.xdavidhu.me/bugs/0003
- a0f76a5737627360-cloud: https://www.ezequiel.tech/p/500-getclass.html
- 51350417275aac6d-cloud: https://offensi.com/2019/01/31/lfi-in-apigee-portals/
- 301535f8e66257f4-cloud: https://realkeyboardwarrior.github.io/security/2021/10/11/hacking-youtube.html
- 8eeaa5e81881cd50-cloud: https://thehackernews.com/2026/11/over-35000-grok-built-apps-exposed.html
