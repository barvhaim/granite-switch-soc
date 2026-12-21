---
agent: cloud
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 1
claims: 22
single_source_claims: 18
uncited_claims: 4
confidence: low
from_proposal: 20261104-145828.json
---

# Azure routing bypass of centralized firewall inspection

## When it applies
- Azure VMs fail to connect to expected destinations, yet firewall logs show no evidence of the traffic.
- Connections succeed but never reach the centralized NVA (network virtual appliance) firewall for inspection.
- Hybrid connectivity scenarios using ExpressRoute, site-to-site VPN, or Virtual WAN with routing intent.
- Security policies require all traffic to flow through a centralized inspection point (NVA, Azure Firewall, third-party firewall).

## Core problem
BGP-learned routes with more specific prefixes win over broader user-defined routes (UDRs) due to longest-prefix-match selection, sending traffic directly to gateways and skipping NVA inspection. Route-table permissions are equivalent to firewall admin rights because they can silently bypass inspection without touching firewall rules. [be52a6ba7556fede-cloud]

## Triage signals
- Application VM unable to connect to database, or firewall logs show no evidence of expected traffic despite successful connections. [be52a6ba7556fede-cloud]
- CloudTrail/Activity Log shows route table write or association operations (`MICROSOFT.NETWORK/ROUTETABLES/WRITE`, `MICROSOFT.NETWORK/ROUTETABLES/JOIN/ACTION`) from non-networking accounts. [be52a6ba7556fede-cloud]
- Effective routes on a NIC show both UDR and BGP routes covering the same destination prefix, with BGP route being more specific. [be52a6ba7556fede-cloud]

## Investigation path
1. **Symptom: connection succeeds but firewall has no session record** → Query effective routes on the source VM's network interface via Azure Portal NIC Effective Routes view or `az network nic show-effective-route-table`. Look for BGP-learned routes (e.g., /24) that are more specific than the intended UDR (e.g., /16). Azure selects the more specific route, causing traffic to bypass the firewall NVA. [be52a6ba7556fede-cloud]
2. **Effective routes showing both UDR and BGP routes** → Use Network Watcher Next Hop to determine which route Azure actually selects for a specific destination IP. Confirm whether Azure selects the virtual network gateway as next hop instead of the firewall NVA. [be52a6ba7556fede-cloud]
3. **Next hop result showing gateway instead of firewall** → Use Network Watcher Connection Troubleshoot to verify end-to-end connectivity and correlate with firewall logs. Connection succeeds but firewall logs contain no session record confirms traffic never reached inspection. [be52a6ba7556fede-cloud]
4. **Confirmed routing bypass** → Evaluate remediation: add more specific UDR matching the BGP prefix pointing to the firewall (gives UDR precedence over BGP with identical prefix length), or disable BGP route propagation on the application subnet route table (removes all gateway-learned routes but may break other connectivity). [be52a6ba7556fede-cloud]
5. **Check Activity Log for route modifications** → Query `AzureActivity` for `MICROSOFT.NETWORK/ROUTETABLES/WRITE` and `JOIN/ACTION` operations. An attacker or misconfigured automation with route-table permissions can associate a different route table or add UDRs to bypass firewall without triggering firewall change audits. [be52a6ba7556fede-cloud]
6. **Validate inspection paths in both directions** → Check return path routing. Asymmetric routing breaks stateful inspection or bypasses the appliance entirely. [be52a6ba7556fede-cloud]

## Detection ideas
- **Periodic effective-route validation**: For each security-critical subnet, query effective routes on representative NICs. For each sensitive destination prefix, verify next hop is the expected firewall NVA IP, not a gateway or direct route. Alert if the most specific matching route has next-hop-type `VirtualNetworkGateway` or `Internet` when inspection is required. Compare against known-good baseline. [be52a6ba7556fede-cloud]
- **Activity Log monitoring**: Alert on route table write or association operations, especially from accounts outside networking team. [be52a6ba7556fede-cloud]
- **Flow correlation**: Correlate VNet Flow Logs with firewall session logs. Alert on successful outbound flows with no corresponding firewall session (see KQL example below). [be52a6ba7556fede-cloud]

```kql
// Detect route table association changes that might bypass inspection
AzureActivity
| where OperationNameValue has_any ("MICROSOFT.NETWORK/ROUTETABLES/WRITE", "MICROSOFT.NETWORK/ROUTETABLES/JOIN/ACTION")
| where ActivityStatusValue == "Success"
| extend RouteTable = tostring(parse_json(Properties).resource)
| project TimeGenerated, Caller, OperationNameValue, RouteTable, ResourceGroup, SubscriptionId
| order by TimeGenerated desc
```
[be52a6ba7556fede-cloud]

```kql
// Detect BGP route propagation setting changes on route tables
AzureActivity
| where OperationNameValue == "MICROSOFT.NETWORK/ROUTETABLES/WRITE"
| where ActivityStatusValue == "Success"
| extend Properties_d = parse_json(Properties)
| where Properties_d has "disableBgpRoutePropagation"
| project TimeGenerated, Caller, ResourceGroup, ResourceId, Properties_d
| order by TimeGenerated desc
```
[be52a6ba7556fede-cloud]

```kql
// Correlate successful outbound connections with missing firewall logs
// Requires VNet Flow Logs and firewall log ingestion
let TimeWindow = 5m;
let OutboundFlows = AzureNetworkAnalytics_CL
| where SubType_s == "FlowLog"
| where FlowDirection_s == "O"
| where FlowStatus_s == "A" // Allowed
| extend SourceIP = SrcIP_s, DestIP = DestIP_s, FlowStartTime = FlowStartTime_t;
let FirewallSessions = CommonSecurityLog // Or vendor-specific table
| where TimeGenerated > ago(TimeWindow)
| extend SourceIP = SourceIP, DestIP = DestinationIP;
OutboundFlows
| join kind=leftanti FirewallSessions on SourceIP, DestIP
| where isnotempty(DestIP)
| project FlowStartTime, SourceIP, DestIP, BytesSent = OutboundBytes_d
| order by FlowStartTime desc
```
[be52a6ba7556fede-cloud]

## Pitfalls
- Don't assume a diagram or design document matches reality. Routing intent configuration must be validated with actual effective routes and next-hop queries. [be52a6ba7556fede-cloud]
- In Virtual WAN environments, verify routing intent is configured only with supported firewall NVA types per Microsoft's current documentation. [be52a6ba7556fede-cloud]
- Route-table write permissions (`Microsoft.Network/routeTables/join/action`) are often granted to networking teams without being treated as security-sensitive, but they are equivalent to firewall bypass rights. [be52a6ba7556fede-cloud]

## Remediation options
1. **Add more specific UDR**: Create a UDR matching the BGP prefix length, pointing to the firewall NVA IP. UDR and BGP routes with identical prefix length give precedence to UDR. [be52a6ba7556fede-cloud]
2. **Disable BGP propagation**: On the subnet route table, disable BGP route propagation. This removes all gateway-learned routes but may break connectivity for legitimate hybrid scenarios. [be52a6ba7556fede-cloud]
3. **Review RBAC**: Audit who has route-table write and association permissions. Treat these as firewall-admin-equivalent. [be52a6ba7556fede-cloud]

## Sources
- be52a6ba7556fede-cloud: https://hackernoon.com/azure-firewall-security-how-routing-decisions-can-bypass-inspection?source=rss
