---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 17
single_source_claims: 15
uncited_claims: 2
confidence: low
from_proposal: 20261206-033659.json
---

# SaaS mail-flow abuse: relaying spoofed mail through the provider to pass SPF/DMARC

## When it applies
- A spoofed email (including from a p=reject domain) arrived with SPF and DMARC **pass**, and both sender and recipient use the same mail provider (Gmail/Google Workspace in the known case).
- Auditing Google Workspace (or similar SaaS mail) admin settings for features that skip authentication or redirect mail.
- One source (2020 researcher write-up, "The Confused Mailman", fixed by Google). [c4e9f09c7b0fca5d-cloud]

## How the chain worked
1. Attacker controls their own Workspace tenant. In Default routing (Settings for Gmail) they create a global inbound rule using **Change envelope recipient**, which accepted arbitrary external recipients without any ownership check. [c4e9f09c7b0fca5d-cloud]
2. On its own, routing let spoofed mail through only for domains with no or soft SPF/DMARC; p=reject was blocked at Google's border. [c4e9f09c7b0fca5d-cloud]
3. Attacker adds their sending IP as an **inbound gateway**, a feature that skips SPF/DMARC for listed IPs. [c4e9f09c7b0fca5d-cloud]
4. Spoofed mail enters the tenant, is re-sent by Google's backend to the victim, and arrives from a Google IP that is authorised in the spoofed domain's SPF, so a Workspace recipient sees SPF and DMARC pass. The PoC spoofed google.com to a university inbox. [c4e9f09c7b0fca5d-cloud]

## Triage signals
- Headers where an earlier result (X-Original-Authentication-Results / ARC i=1) shows SPF softfail/fail and a later Authentication-Results shows pass after a hop through the provider's own servers. [c4e9f09c7b0fca5d-cloud]
- ARC chain shows several provider MX hops with different validation results; Return-Path domain doesn't match the From domain. [c4e9f09c7b0fca5d-cloud]

## Investigation path
1. Pull full headers and walk the ARC sets (i=1, i=2, …) in order; note where the auth result changes and which relay IP did it. [c4e9f09c7b0fca5d-cloud]
2. If the relay is your own provider, suspect abuse of another tenant's routing. Report to the provider; your own logs show only the final hop. [c4e9f09c7b0fca5d-cloud]
3. In your own tenant, audit **inbound gateway** IPs and **routing rules** together: neither looks bad alone, the combination is the attack. Flag gateway IPs that aren't your known security gateways, and recipient-change rules pointing to domains you don't own. [c4e9f09c7b0fca5d-cloud]
4. Check admin audit logs for when those settings were created or changed and by whom. The card doesn't name exact event names; verify against the Admin console audit schema. [c4e9f09c7b0fca5d-cloud]

## Detection ideas
- Alert on creation or modification of inbound gateway configs and of routing rules with envelope-recipient changes, especially to external domains (reconstructed heuristic). [c4e9f09c7b0fca5d-cloud]
- Mail-layer: auth result fail → pass across ARC hops combined with a Return-Path/From mismatch. [c4e9f09c7b0fca5d-cloud]

## Pitfalls
- SPF/DMARC prove only that the last hop's IP is authorised. Any feature that makes an authorised provider re-send attacker mail defeats them; a pass isn't proof of origin. [c4e9f09c7b0fca5d-cloud]
- Look for the general pattern in other SaaS mail platforms: a feature that intentionally skips validation chained with a feature that relays without checking ownership. [c4e9f09c7b0fca5d-cloud]

## Sources
- c4e9f09c7b0fca5d-cloud: https://ezh.es/blog/2020/08/the-confused-mailman-sending-spf-and-dmarc-passing-mail-as-any-gmail-or-g-suite-customer/
