"""A second hand-labeled set, written before round 2 trained and never used to shape its data:
formats neither the generator nor handmade.py writes (Suricata EVE, Zeek, Proofpoint TAP, a
CrowdStrike summary, a PAN-OS threat log, an Exchange message trace, MISP, Umbrella, a WAF
event, a GitHub audit event, Slack Connect, Jira, Defender for Office, Zscaler), for a fictional
company, Globex (globex.example). Round 1's hand-labeled errors were looked at while designing
round 2, so this is the set that says whether round 2 generalizes.

    python handmade2.py --out data/handmade2.jsonl
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from generate import check

H_RUNDLL = "f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2"
H_AUDIT = "8c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d"
H_IDEA = "1f5e9d3c7b2a6e0f4d8c2b6a0e4f8d2c6b0a4e8f2d6c0b4a8e2f6d0c4b8a2e6f"


def J(**kw):
    return json.dumps(kw, ensure_ascii=False)


def I(t, v):
    return {"type": t, "value": v}


ROWS = [
    ("suricata-eve", J(timestamp="2026-12-21T09:14:02.118+0000", event_type="alert", src_ip="10.1.4.22", src_port=50433,
                       dest_ip="193.42.33.14", dest_port=443, proto="TCP",
                       alert={"signature": "ET MALWARE Lumma Stealer CnC Checkin", "category": "A Network Trojan was detected", "severity": 1},
                       tls={"sni": "steamcommunlty-cdn.shop", "version": "TLS 1.3"}),
     [I("ip", "193.42.33.14"), I("domain", "steamcommunlty-cdn.shop")], [I("ip", "10.1.4.22")]),
    ("zeek-http", "#fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p method host uri user_agent status_code\n"
     "1766308440.512 CzX81 10.3.8.15 51522 104.21.48.3 80 POST pixel-upd.icu /gate.php?id=88 Mozilla/4.0 200\n"
     "1766308441.020 CzX82 10.3.8.15 51524 13.107.42.14 443 GET outlook.office365.com /mail/ Mozilla/5.0 200\n"
     "# 104.21.48.3 is a Cloudflare edge address shared by many sites",
     [I("domain", "pixel-upd.icu")],
     [I("ip", "10.3.8.15"), I("ip", "104.21.48.3"), I("ip", "13.107.42.14"), I("domain", "outlook.office365.com")]),
    ("proofpoint-tap", J(clicksPermitted=[{"campaignId": None, "classification": "phish", "clickIP": "73.162.40.19",
                                          "clickTime": "2026-12-21T07:55:10Z", "recipient": "j.ortega@globex.example",
                                          "sender": "accounts@globex-invoices.live", "senderIP": "45.140.17.88",
                                          "url": "https://sharepoint-docs-view.click/r/7Hq2",
                                          "threatURL": "https://threatinsight.proofpoint.com/2f6a/threat/email/9b1c"}]),
     [I("email", "accounts@globex-invoices.live"), I("ip", "45.140.17.88"), I("url", "https://sharepoint-docs-view.click/r/7Hq2")],
     [I("ip", "73.162.40.19"), I("email", "j.ortega@globex.example"), I("url", "https://threatinsight.proofpoint.com/2f6a/threat/email/9b1c")]),
    ("crowdstrike-summary", "Detection: Credential Dumping (OS Credential Dumping: LSASS Memory)\nHost: ENG-WS-41  Local IP: 10.12.0.41  "
     "External IP: 98.143.10.7 (Globex egress)\nUser: GLOBEX\\r.iyer\nCommand line: rundll32.exe C:\\Windows\\System32\\comsvcs.dll, "
     f"MiniDump 672 C:\\Temp\\lsass.dmp full\nImage SHA256: {H_RUNDLL} (rundll32.exe, signed Microsoft)\nNo network activity in the window.",
     [], [I("ip", "10.12.0.41"), I("ip", "98.143.10.7"), I("hash", H_RUNDLL)]),
    ("panos-threat", "1,2026/12/20 10:11:12,013201001234,THREAT,url,2561,2026/12/20 10:11:12,10.8.1.77,185.244.25.61,"
     "52.14.88.201,185.244.25.61,Allow-Outbound,,,web-browsing,vsys1,trust,untrust,ethernet1/2,ethernet1/1,Log-Fwd,"
     "2026/12/20 10:11:12,48211,1,49822,80,31744,80,0x8000,tcp,block-url,\"185.244.25.61/bins/mips\",(9999),malware,high,client-to-server",
     [I("ip", "185.244.25.61")], [I("ip", "10.8.1.77"), I("ip", "52.14.88.201")]),
    ("exchange-trace", "Received,SenderAddress,RecipientAddress,Subject,Status,FromIP\n"
     "2026-12-21T08:02:11Z,ceo.office@globex-exec.co,ap@globex.example,Urgent wire before noon,Delivered,45.88.67.12\n"
     "2026-12-21T08:02:12Z,ceo.office@globex-exec.co,finance@globex.example,Urgent wire before noon,Delivered,45.88.67.12\n"
     "2026-12-21T08:40:03Z,m.weiss@globex.example,ap@globex.example,RE: vendor list,Delivered,10.0.5.20",
     [I("email", "ceo.office@globex-exec.co"), I("ip", "45.88.67.12")],
     [I("email", "ap@globex.example"), I("email", "finance@globex.example"), I("email", "m.weiss@globex.example"), I("ip", "10.0.5.20")]),
    ("misp-event", J(Event={"info": "Phishing kit impersonating Globex SSO", "threat_level_id": "2", "Attribute": [
        {"type": "domain", "value": "globex-sso.live"}, {"type": "ip-dst", "value": "91.215.85.20"},
        {"type": "url", "value": "https://globex-sso.live/owa/auth/logon.aspx"}, {"type": "email-src", "value": "it-desk@globex-sso.live"},
        {"type": "link", "value": "https://www.virustotal.com/gui/domain/globex-sso.live"}]}),
     [I("domain", "globex-sso.live"), I("ip", "91.215.85.20"), I("url", "https://globex-sso.live/owa/auth/logon.aspx"),
      I("email", "it-desk@globex-sso.live")],
     [I("url", "https://www.virustotal.com/gui/domain/globex-sso.live")]),
    ("umbrella-dns", '"2026-12-21 10:00:01","ACCT-WS-12","10.2.2.12","98.143.10.7","Blocked","1 (A)","NOERROR","xn--micrsoft-0ya.com.","Phishing"\n'
     '"2026-12-21 10:00:03","ACCT-WS-12","10.2.2.12","98.143.10.7","Allowed","1 (A)","NOERROR","outlook.office365.com.","Business Services"',
     [I("domain", "xn--micrsoft-0ya.com")],
     [I("ip", "10.2.2.12"), I("ip", "98.143.10.7"), I("domain", "outlook.office365.com")]),
    ("cloudflare-waf", J(action="block", clientIP="138.199.57.23", clientCountry="NL", clientRequestHost="shop.globex.example",
                         clientRequestPath="/wp-login.php", clientRequestMethod="POST", userAgent="python-requests/2.31",
                         source="firewallManaged", ruleId="WordPress brute force", count=1840),
     [I("ip", "138.199.57.23")], [I("domain", "shop.globex.example")]),
    ("github-audit", J(action="git.clone", actor="release-bot", repo="globex/payments-api", actor_ip="194.26.29.111",
                       programmatic_access_type="Personal access token (classic)", hashed_token=H_AUDIT,
                       note="The bot runs only from the build network; this address is new and belongs to a VPS provider"),
     [I("ip", "194.26.29.111")], [I("hash", H_AUDIT)]),
    ("slack-connect", "Slack Connect message in #it-help from an external workspace (globex-it-support):\n"
     "\"Hi, IT here. Install the security update from https://slack-files-globex.click/update.msi and then DM me the 6-digit "
     "code you receive. If Slack looks slow, check https://slack-status.com first.\"",
     [I("url", "https://slack-files-globex.click/update.msi")], [I("url", "https://slack-status.com")]),
    ("jira-benign", f"SEC-482 Defender flagged a download as suspicious\nReporter: d.kim@globex.example\n"
     f"Details: https://download.jetbrains.com/idea/ideaIU-2026.3.exe fetched by DEV-WS-09 (10.4.0.18), SHA256 {H_IDEA}.\n"
     "Resolution: the hash matches the vendor's published checksum; IDE install approved by IT. Closed as false positive.",
     [], [I("email", "d.kim@globex.example"), I("url", "https://download.jetbrains.com/idea/ideaIU-2026.3.exe"),
          I("ip", "10.4.0.18"), I("hash", H_IDEA)]),
    ("defender-office", "Alert: Email messages containing malicious URL removed after delivery\nSeverity: High\n"
     "Sender: docs-share@onedrive-globex.icu (sender IP 103.75.190.11)\nRecipients: 3 (a.moreno@globex.example and 2 more)\n"
     "URL: hxxps://onedrive-globex[.]icu/s/AbC123\nAction taken: ZAP moved 3 messages to quarantine",
     [I("email", "docs-share@onedrive-globex.icu"), I("ip", "103.75.190.11"), I("url", "https://onedrive-globex.icu/s/AbC123")],
     [I("email", "a.moreno@globex.example")]),
    ("zscaler-benign", "Zscaler web log: user t.ng@globex.example (10.6.1.30) accessed https://chatgpt.com/ "
     "category=Generative AI action=Allowed server_ip=104.18.32.47 policy=AI-tools-allowed-for-engineering",
     [], [I("email", "t.ng@globex.example"), I("ip", "10.6.1.30"), I("url", "https://chatgpt.com/"), I("ip", "104.18.32.47")]),
]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/handmade2.jsonl")
    a = ap.parse_args()
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w") as fh:
        for rid, text, iocs, other in ROWS:
            ans = {"iocs": iocs, "other": other}
            check(text, ans)
            fh.write(json.dumps({"id": rid, "family": "handmade2", "negative": not iocs, "injected": False,
                                 "text": text, "answer": ans}, ensure_ascii=False) + "\n")
    print(len(ROWS), "handmade2 rows")


if __name__ == "__main__":
    main()
