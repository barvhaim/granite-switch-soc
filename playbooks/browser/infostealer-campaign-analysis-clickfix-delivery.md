---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 122
single_source_claims: 26
uncited_claims: 96
confidence: low
from_proposal: 20261114-100644.json
---

# Infostealer campaign analysis: distribution, regional patterns, and MaaS operations

## When this applies

- You're investigating an infostealer campaign with browser credential/session theft capabilities
- Detection telemetry shows regional concentration or sudden volume spikes
- The malware is distributed as MaaS (Malware-as-a-Service) with separate developer and affiliate roles
- Distribution involves social engineering (ClickFix variants), malvertising (Google Ads), or compromised infrastructure (WordPress sites)
- You need to understand campaign scope, targeting, and evolution over time rather than just analyzing a single sample

## Triage signals

- **Detection volume spikes in specific regions**: e.g., topping detections in Latin America [b4ee93999dd0655a-browser]
- **Multiple distribution vectors active simultaneously**: ClickFix + Google Ads + compromised sites + email phishing [b4ee93999dd0655a-browser]
- **Malware family rebranding**: same code, new name to evade tracking (e.g., Amatera → ACR Stealer → GrMsk) [b4ee93999dd0655a-browser]
- **Affiliate-driven campaigns with varied lures**: different attackers using same malware with different social engineering themes [b4ee93999dd0655a-browser]
- **Targeting of specific user groups**: developers using AI tools, cryptocurrency wallet users, Microsoft enterprise customers [b4ee93999dd0655a-browser]
- **Theft scope beyond credentials**: session tokens, OAuth tokens, OneDrive/SharePoint documents, SSH keys, crypto wallet data [b4ee93999dd0655a-browser]

## Investigation path

### 1. Detection volume and regional analysis

**Goal**: Understand campaign scale, geographic focus, and threat landscape positioning

1. **Query detection telemetry by region and time** (your SIEM, EDR telemetry, vendor feeds like ESET, Microsoft)
   - Compare malware family against other prevalent families in the same region and timeframe
   - Example: Amatera topped Latin America H1 2026 detections, ahead of Formbook, Vidar, Lumma Stealer, SnakeStealer, Rhadamanthys [b4ee93999dd0655a-browser]
   - **Document the detection volume trend**: e.g., ClickFix detections jumped 500%+ in H1 2025 vs previous six months, dropped in H2 2025, then doubled again in H1 2026 [b4ee93999dd0655a-browser]

2. **Correlate with known campaigns and timelines**
   - Check vendor reports (Microsoft, Straiker, Sekoia, etc.) for campaign-specific intelligence
   - Example: Surge in attacks on Microsoft enterprise customers between late April and mid-June 2026 targeting OneDrive/SharePoint [b4ee93999dd0655a-browser]
   - Map detection spikes to specific delivery campaigns or infrastructure changes

3. **Identify regional targeting patterns**
   - Language used in lures and UI (Spanish for LATAM)
   - Impersonated services (tax authorities like SAT Mexico, local banks, regional AI tools)
   - Time zones and working hours in C2 communication patterns

### 2. Malware family lineage and rebranding analysis

**Goal**: Link current family to predecessors and identify evasion tactics

1. **Code similarity analysis** (via samples, prior vendor research)
   - Diff binary/code structures against known families
   - Example: Amatera is very likely a rebrand of ACR Stealer, which itself was an updated version of GrMsk stealer [b4ee93999dd0655a-browser]
   - Common MaaS pattern: rebranding to evade detection and tracking

2. **Check underground forum history**
   - Search for ads, pricing ($199/month for Amatera), developer names, control panel screenshots
   - Track ownership transfers, panel URL changes, affiliate recruitment posts

3. **Control panel and builder analysis** (if samples available)
   - Panel features, logging capabilities, affiliate management UI
   - Builder configuration options (targeting, obfuscation level, persistence methods)

### 3. Distribution vector enumeration

**Goal**: Map all delivery methods used by affiliates

#### ClickFix social engineering

**What it is**: Social engineering technique that tricks victims into copying commands from fake CAPTCHAs, fake browser errors, fake AI service pages, or fake crashes and running them via Run dialog, PowerShell, or Terminal [b4ee93999dd0655a-browser]

**Investigation steps**:

1. **Identify the lure type and variant**:
   - **Standard ClickFix**: fake CAPTCHA
   - **AI-fix**: fake AI service troubleshooting (Claude Code, NotebookLM, JetBrains, Comet, Snowflake impersonation)
   - **CrashFix**: fake ad blocker or browser crashes
   - **ConsentFix (T1528)**: OAuth token theft for Microsoft accounts without stealing passwords [b4ee93999dd0655a-browser]

2. **Infrastructure enumeration**:
   - **Compromised WordPress sites** used as ClickFix hosts [b4ee93999dd0655a-browser]
   - Pivot: WordPress admin credential breaches, theme/plugin vulnerabilities (check WPScan)
   - Look for newly created sites or cloned installation pages
   - **Dozens of fake install pages promoted via paid ads and SEO poisoning** impersonating AI/developer tools [b4ee93999dd0655a-browser]

3. **Extract commands and delivery chain**:
   - PowerShell one-liners with `iex`, `Invoke-Expression`, `DownloadString`, `DownloadFile`, `-enc`
   - Rundll32 with WebDAV paths
   - Trace: lure page → command execution → payload download → persistence (scheduled task, startup folder)

4. **Timeline and trend analysis**:
   - ClickFix detections jumped 500%+ in H1 2025 vs previous six months, dropped in H2 2025, then doubled again in H1 2026 as attackers adapted to new environments [b4ee93999dd0655a-browser]
   - Track variant evolution: standard → AI-fix, CrashFix, ConsentFix

#### Google Ads malvertising

**Investigation steps** [b4ee93999dd0655a-browser]:

1. **Identify impersonated services**: AI tools (Claude Code, NotebookLM), developer tools (JetBrains, Comet, Snowflake), productivity apps
2. **Enumerate landing pages**: dozens of fake install pages, often with SEO poisoning alongside paid ads
3. **Ad purchase patterns**: query Google Ads Transparency Report for historical ad creatives tied to fake installer domains
4. **Target audience**: developers using AI tools are high-value targets (access to repositories, API keys, cloud credentials)

#### Compromised WordPress infrastructure

**Investigation steps** [b4ee93999dd0655a-browser]:

1. **Compromise vector identification**: weak/stolen admin credentials, WordPress theme/plugin vulnerabilities
2. **Pivot from delivery domain to WordPress installation**: check for vulnerable plugin versions, correlate with compromise timelines
3. **Scale assessment**: single compromised site vs. campaign across many sites

#### Other vectors (document as encountered)

- Targeted phishing emails [b4ee93999dd0655a-browser]
- SVG files [b4ee93999dd0655a-browser]
- (Add more as campaigns evolve)

### 4. Targeting and theft capabilities

**Goal**: Understand what the malware steals and who it targets

**Stolen data categories** [b4ee93999dd0655a-browser]:
- **Browser data**: credentials, cookies, browsing histories, form data, session tokens (T1555.003, T1539)
- **Cryptocurrency**: wallet.dat, seed phrases, clipboard manipulation for wallet address swapping (T1565.002)
- **Cloud storage**: OneDrive/SharePoint-synced documents (T1530)
- **Development secrets**: SSH keys, FTP credentials, API keys (T1552.001)
- **OAuth tokens**: ConsentFix variant harvests Microsoft OAuth tokens (T1528)

**Target user groups**:
- **Developers using AI tools**: high-value for repository access, cloud credentials, API keys [b4ee93999dd0655a-browser]
- **Cryptocurrency wallet users**: clipboard manipulation, wallet file theft [b4ee93999dd0655a-browser]
- **Microsoft enterprise customers**: OneDrive/SharePoint document theft, OAuth token theft (April-June 2026 surge) [b4ee93999dd0655a-browser]
- **Latin America users**: Spanish-language lures, tax authority impersonation [b4ee93999dd0655a-browser]

### 5. Affiliate and MaaS operation analysis

**Goal**: Understand the business model and actor relationships

**MaaS structure** [b4ee93999dd0655a-browser]:
- **Developers**: maintain code, control panel, provide support
- **Affiliates**: run distribution campaigns, pay subscription (e.g., $199/month for Amatera)
- **Pricing and features**: document subscription tiers, included features, support channels

**Affiliate diversity indicators**:
- Multiple distribution methods active simultaneously (ClickFix + Google Ads + WordPress + phishing)
- Varied lures and impersonated services (AI tools, tax authorities, news services, productivity apps)
- Different geographic focuses and language targeting

**Investigation pivots**:
- Control panel URLs (if identified) → other malware families using same panels
- Payment methods (crypto wallets, forum escrow) → financial pivots
- Developer handles, email addresses → other malware projects, forum activity

## Detection ideas

### Endpoint detection

**PowerShell execution from browser or Run dialog** [b4ee93999dd0655a-browser]:
```sigma
title: Suspicious PowerShell CommandLine from Run Dialog or Web Context
detection:
  selection_process:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
  selection_commandline:
    CommandLine|contains:
      - 'iex'
      - 'Invoke-Expression'
      - 'DownloadString'
      - 'DownloadFile'
      - '-enc'
      - '-e '
  selection_parent:
    ParentImage|endswith:
      - '\\explorer.exe'
      - '\\chrome.exe'
      - '\\firefox.exe'
      - '\\msedge.exe'
  condition: all of selection_*
```

**Rundll32 with WebDAV** [b4ee93999dd0655a-browser]:
```sigma
title: Rundll32 WebDAV Execution
detection:
  selection:
    Image|endswith: '\\rundll32.exe'
    CommandLine|contains:
      - 'http://'
      - 'https://'
      - '\\\\\\'
  condition: selection
```

**Scheduled task persistence** [b4ee93999dd0655a-browser]:
```heuristic
Monitor for scheduled tasks created with unusual patterns:
- Task name contains random strings or mimics system tasks
- Action points to temporary directories, AppData, or remote paths
- Trigger set for persistence (logon, boot, or short intervals)
- Creator is a non-administrative user or browser process
- Task XML contains PowerShell, script interpreters, or downloaders
```

**Browser data targeting** [b4ee93999dd0655a-browser]:
```yara
rule Infostealer_Browser_Targeting {
  strings:
    $browser1 = "Login Data" ascii wide
    $browser2 = "Cookies" ascii wide
    $browser3 = "Web Data" ascii wide
    $browser4 = "Local State" ascii wide
    $crypto1 = "wallet.dat" ascii wide
    $crypto2 = "seed" ascii nocase
    $cloud1 = "OneDrive" ascii wide
    $cloud2 = "SharePoint" ascii wide
  condition:
    uint16(0) == 0x5A4D and
    3 of ($browser*) and
    (1 of ($crypto*) or 1 of ($cloud*))
}
```

### Network detection

- Monitor for PowerShell, browser, or Office processes downloading executables from:
  - Newly registered domains (< 30 days)
  - Domains with suspicious keywords ("download", "install", "setup", "update" + AI tool names)
  - Compromised WordPress sites (check URL patterns: `/wp-content/uploads/`, `/wp-includes/`)

### Hunting queries

**Correlate browser process activity with PowerShell spawns**:
```kql
DeviceProcessEvents
| where InitiatingProcessFileName in~ ("chrome.exe", "firefox.exe", "msedge.exe", "explorer.exe")
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe")
| where ProcessCommandLine has_any ("iex", "Invoke-Expression", "DownloadString", "DownloadFile", "-enc", "http")
| project Timestamp, DeviceName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

**Google Ads landing page pivot**:
- Query ad transparency APIs (Google Ads Transparency Report) for historical ad creatives tied to fake installer domains
- Search for ad campaigns impersonating AI/developer tools

## Response considerations

**Threat outlives the binary**: stolen cookies, session tokens, OAuth tokens (especially ConsentFix-harvested Microsoft tokens), and API keys remain valid after device cleanup [b4ee93999dd0655a-browser]

**Response must include**:
1. **Session revocation**: invalidate all active browser sessions, OAuth tokens
2. **Credential rotation**: passwords, API keys, SSH keys, service account credentials
3. **Follow-on activity hunting**: search for unauthorized logins, data exfiltration, lateral movement using stolen tokens
4. **Document/file access review**: for OneDrive/SharePoint theft, audit which files were synced and potentially stolen
5. **Blockchain transaction review**: for crypto wallet compromise, check wallet addresses for unauthorized transactions

## Pitfalls

- **Detection volume alone doesn't indicate sophistication**: high detections may mean widespread but unsophisticated distribution, or effective detection rather than high threat level [b4ee93999dd0655a-browser]
- **Rebranding breaks continuity**: same code under new name (Amatera → ACR Stealer → GrMsk) means historical detections and IOCs may miss current samples [b4ee93999dd0655a-browser]
- **Affiliate diversity means no single TTP profile**: same malware delivered via ClickFix, Google Ads, and phishing requires multiple detection strategies [b4ee93999dd0655a-browser]
- **Regional focus doesn't mean regional actors**: LATAM-targeted campaigns may be run by affiliates anywhere using localized lures [b4ee93999dd0655a-browser]
- **Compromised WordPress sites are temporary infrastructure**: by the time you analyze one, affiliates may have moved to new sites [b4ee93999dd0655a-browser]
- **ClickFix trend data shows adaptation cycles**: volume drops don't mean the technique is dead, just evolving (standard → AI-fix → CrashFix → ConsentFix) [b4ee93999dd0655a-browser]

## Open questions to track

- What specific obfuscation techniques does the malware use, and are there shared fingerprints across rebr anded versions?
- What are the control panel URLs and C2 communication patterns for infrastructure pivots?
- What are specific string decoders, packer signatures, or config extraction methods that work across family versions?
- What WordPress plugin/theme vulnerabilities were most commonly exploited in compromised site campaigns?
- How does ConsentFix OAuth token theft work technically—what endpoints or flows are abused?
- What are the affiliate recruitment and vetting processes in underground forums?
- Are there specific Telegram bot tokens or channels used for C2 and exfiltration?

## Pivots summary

| From | To | Data source | Notes |
|------|----|--------------|---------||
| **Detection volume spike** | **Regional campaigns, affiliate activity, infrastructure changes** | **SIEM/EDR telemetry, vendor reports** | **Sudden spikes indicate new delivery campaign or infrastructure** [b4ee93999dd0655a-browser] |
| **Malware family name** | **Previous names (rebrands), code lineage, shared infrastructure** | **Vendor research, code similarity analysis** | **Amatera → ACR Stealer → GrMsk shows rebranding pattern** [b4ee93999dd0655a-browser] |
| **ClickFix lure page** | **Compromised WordPress site, ad landing page, command payload** | **URL analysis, WordPress forensics** | **Trace from lure to payload download** [b4ee93999dd0655a-browser] |
| **Compromised WordPress site** | **Plugin/theme vulnerabilities, admin credential breach** | **WPScan, site forensics** | **Identify compromise vector** [b4ee93999dd0655a-browser] |
| **Google Ads campaign** | **Fake landing pages, impersonated services, ad purchase patterns** | **Google Ads Transparency Report, urlscan** | **Developer/AI tool impersonation** [b4ee93999dd0655a-browser] |
| **MaaS pricing and features** | **Underground forum posts, developer handles, control panel URLs** | **Forum scraping, dark web monitoring** | **$199/month for Amatera** [b4ee93999dd0655a-browser] |
| **Detection timeline** | **Campaign milestones, infrastructure changes, variant evolution** | **Telemetry analysis, vendor reports** | **ClickFix 500%+ jump H1 2025, doubled again H1 2026** [b4ee93999dd0655a-browser] |
| **Target user group (developers)** | **Impersonated tools (AI, IDE), code repository access risk** | **Campaign analysis** | **High-value for API keys, cloud creds** [b4ee93999dd0655a-browser] |
| **Microsoft enterprise attacks (Apr-Jun 2026)** | **OneDrive/SharePoint theft, ConsentFix OAuth tokens** | **Microsoft reporting, incident response** | **Temporal campaign surge** [b4ee93999dd0655a-browser] |

## Sources

- b4ee93999dd0655a-browser: https://www.welivesecurity.com/en/malware/amatera-how-prolific-infostealer-works-spreads/