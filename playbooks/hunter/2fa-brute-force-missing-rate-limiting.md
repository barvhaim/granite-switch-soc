---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 35
single_source_claims: 28
uncited_claims: 7
confidence: low
from_proposal: 20261212-035503.json
---

# 2FA brute-force via missing rate limiting (CVE-2026-123002: Gitea)

## When it applies
- Authentication systems with 2FA/TOTP/OTP endpoints that accept unlimited code attempts without rate limiting, account lockout, or attempt counters [b9567dc154186996-hunter].
- Attackers with stolen passwords who brute-force the entire six-digit TOTP keyspace (1,000,000 codes) at high request rates (500-800 req/s) [b9567dc154186996-hunter].
- Example: Gitea versions up to 28.3.0 allowed unlimited TOTP attempts at sign-in, password reset, and Basic authentication endpoints [b9567dc154186996-hunter].

## Triage signals
- High volume of POST requests to 2FA/OTP verification endpoints from single session cookie within short time window (>10 requests in 5 minutes) [b9567dc154186996-hunter].
- Pre-patch versions emit NO application logs on 2FA failure, so detection must rely on reverse proxy/web server access logs [b9567dc154186996-hunter].
- Measured throughput of ~800 requests/second to 2FA endpoints, achievable in ~11 minutes at 500 req/s for full keyspace [b9567dc154186996-hunter].
- Attack assumes compromised password obtained via phishing, credential stuffing from breach dumps, or social engineering; password used to reach 2FA prompt before brute-force [b9567dc154186996-hunter].

## Investigation path
1. **Instance with 2FA enabled and a known/stolen password** → Submit valid password to POST /user/login *(via Web authentication flow)* → Server validates password, writes twofaUid to session, and redirects to /user/two_factor without rate limiting established [b9567dc154186996-hunter].
2. **Session cookie with twofaUid after password validation** → Send 500 consecutive wrong TOTP codes to POST /user/two_factor *(via 2FA endpoint)* → All 500 invalid codes accepted and processed without lockout, counter, or log entries; session remains valid [b9567dc154186996-hunter].
3. **Confirmed lack of attempt counting** → Review source code in routers/web/auth/2fa.go *(via Source repository)* → TwoFactorPost failure path only calls RenderWithErrDeprecated with no counter increment, no lockout logic, and no logging on failure [b9567dc154186996-hunter].
4. **Route registration for /two_factor group** → Check middleware registration in routers/ *(via Source code)* → Route group registered with only web.Bind, no throttling middleware, no web-layer rate limiter inherited [b9567dc154186996-hunter].
5. **Known vulnerability in sign-in flow** → Test password reset and Basic auth with X-Gitea-OTP header *(via Password reset flow and API authentication endpoints)* → Same missing rate limit exists at three entry points: sign-in, password reset, and Basic auth API; scratch-token endpoint also affected at ~246 req/s [b9567dc154186996-hunter].
6. **Measured throughput of ~800 requests/second** → Calculate attack feasibility with 1,000,000 code keyspace and TOTP skew of 1 (3 valid codes) *(via Mathematical analysis)* → Expected 333,333 attempts needed (1M/3), achievable in ~11 minutes at 500 req/s; 50% success in 7.7 minutes; existing CAPTCHA only on password step, fail2ban sees no log entries [b9567dc154186996-hunter].

## Detection ideas
- **Heuristic (reconstructed)**: Key on session ID rather than source IP to catch distributed attacks. Pre-patch versions emit NO application logs on 2FA failure, so detection must rely on reverse proxy/web server access logs. Post-patch versions will naturally block after 5 attempts [b9567dc154186996-hunter].
```heuristic
Alert on high volume of POST requests to /user/two_factor, /user/two_factor/scratch, or password reset 2FA endpoints from single session cookie within short time window. Baseline: legitimate users make 1-3 attempts maximum. Threshold: >10 POST requests to these endpoints with same session ID within 5 minutes.
```
- **KQL (reconstructed)**: Detects rapid POST request patterns to 2FA endpoints. Adjust RequestCount threshold based on environment. For Gitea instances behind proxies, ensure X-Forwarded-For is logged as c_ip [b9567dc154186996-hunter].
```kql
let suspiciousEndpoints = dynamic(["/user/two_factor", "/user/two_factor/scratch"]);
W3CIISLog
| where csUriStem has_any (suspiciousEndpoints)
| where csMethod == "POST"
| extend SessionID = extract(@"session=([^;]+)", 1, csCookie)
| where isnotempty(SessionID)
| summarize RequestCount = count(), TimeSpan = datetime_diff('minute', max(TimeGenerated), min(TimeGenerated)) by SessionID, csUriStem, c_ip
| where RequestCount > 10 and TimeSpan < 5
| project SessionID, csUriStem, c_ip, RequestCount, TimeSpan
```
- **Sigma (reconstructed)**: Requires web server logs with session tracking. False positives are rare in legitimate use; most users succeed within 1-2 attempts [b9567dc154186996-hunter].
```sigma
title: Gitea 2FA Brute Force Attempt
id: a7b9c8d1-2e3f-4a5b-8c9d-1e2f3a4b5c6d
status: experimental
description: Detects potential brute-force attempts against Gitea 2FA endpoints via high volume of POST requests
author: sandiyochristan
date: 2026/11/15
logsource:
  category: webserver
  product: gitea
detection:
  selection:
    cs-method: 'POST'
    cs-uri-stem|contains:
      - '/user/two_factor'
      - '/user/two_factor/scratch'
  timeframe: 5m
  condition: selection | count(cs-uri-stem) by session_id > 10
falsepositives:
  - Users with misconfigured authenticator apps may generate multiple attempts
  - Clock skew issues causing legitimate retries
level: high
tags:
  - attack.credential_access
  - attack.t1110
  - cve.2026.123002
```
- **SPL (reconstructed)**: Splunk query for reverse proxy logs. Tracks attempts per session and flags anomalous volumes. The unique_ips field helps identify distributed vs single-source attacks [b9567dc154186996-hunter].
```spl
index=web sourcetype=nginx:plus:kv OR sourcetype=access_combined
| search uri_path IN ("/user/two_factor", "/user/two_factor/scratch") method=POST
| rex field=cookie "session=(?<session_id>[^;]+)"
| bin _time span=5m
| stats count as attempts, dc(src_ip) as unique_ips, earliest(_time) as first_seen, latest(_time) as last_seen by session_id, uri_path
| where attempts > 10
| eval attack_duration=tostring(last_seen-first_seen, "duration")
| table session_id, uri_path, attempts, unique_ips, attack_duration, first_seen, last_seen
```

## Pitfalls
- To detect 2FA brute-force when application logs are absent, query reverse proxy access logs for high-frequency POST requests to authentication endpoints keyed by session ID, not source IP; attackers rotate IPs but cannot rotate the session until they succeed [b9567dc154186996-hunter].
- When building detections for authentication bypass, audit all authentication paths (web UI, API, password reset flows, recovery codes) separately; this vulnerability existed at three distinct endpoints with identical missing controls [b9567dc154186996-hunter].
- For Gitea CVE-2026-123002 specifically, versions ≤28.3.0 emit NO log entries on 2FA failure; pre-patch detection depends entirely on web server access logs showing POST volume to /user/two_factor and /user/two_factor/scratch; post-28.4.0 the lockout makes exploitation infeasible [b9567dc154186996-hunter].
- A threshold of >10 POST requests to 2FA endpoints from one session in 5 minutes is a reasonable starting point; legitimate users rarely exceed 3 attempts; baseline your environment and tighten if possible to reduce attacker dwell time [b9567dc154186996-hunter].
- The attack requires a stolen password first, so layer this detection with credential-stuffing and phishing indicators; successful 2FA brute-force after a password compromise may appear as two separate events in different log sources [b9567dc154186996-hunter].
- Key rate-limit counters on account identifiers rather than IP addresses when designing authentication controls; distributed botnets trivially bypass IP-based limits but cannot escape per-account ceilings [b9567dc154186996-hunter].
- Absence of code is harder to detect in reviews than buggy code; when auditing authentication flows, specifically look for missing attempt counters, missing log statements in failure branches, and missing lockout logic—what isn't there matters as much as what is [b9567dc154186996-hunter].
- Test all three authentication flows separately in real telemetry: sign-in, password reset, and API with X-Gitea-OTP header – rate-limit absence can differ by path; hunt each endpoint independently [b9567dc154186996-hunter].
- When building 2FA brute-force detection, key on session cookie extracted from access logs (e.g., regex 'session=([^;]+)' from Cookie header) rather than source IP – this is the immutable pivot pre-authentication [b9567dc154186996-hunter].
- Measure and document requests-per-second throughput for each vulnerable endpoint in your environment (sign-in ~1200 req/s, scratch-token ~246 req/s in testing) to calculate realistic attacker time-to-compromise and set alert thresholds [b9567dc154186996-hunter].
- Check that existing defenses (CAPTCHA, fail2ban) actually fire on the 2FA step – verify by sending 50+ wrong codes and confirming both lockout AND log entry; absence of log lines makes fail2ban useless [b9567dc154186996-hunter].

## Sources
- b9567dc154186996-hunter: https://infosecwriteups.com/cve-2026-123002-how-i-found-a-2fa-bypass-in-gitea-and-wrote-the-patch-3cae290b9902?source=rss----7b722bfd1b8d---4
