---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 32
single_source_claims: 32
uncited_claims: 0
confidence: low
from_proposal: 20261212-040728.json
---

# Modbus TCP unauthorized write operations against software PLCs (OpenPLC, Modicon, etc.)

## When it applies
- Unauthorized modification of PLC process variables (setpoints, control logic parameters, coil states) via Modbus TCP from external or untrusted sources [2e7fa523c82200b7].
- Software PLCs (OpenPLC, Modicon, Schneider, Siemens) exposed on TCP port 502 without application-level authorization for write operations [2e7fa523c82200b7].
- Industrial control systems where Modbus TCP is reachable across network boundaries (OT-to-IT, internet-exposed, lack of network segmentation) [2e7fa523c82200b7].
- Testing or red-team engagements validating ICS security controls against unauthorized command messages [2e7fa523c82200b7].

## Triage signals
- Unexpected changes to process setpoints or control parameters visible in SCADA historian or operator HMI without corresponding operator actions or change management records [2e7fa523c82200b7].
- Modbus FC16 (Write Multiple Registers) or FC05/FC06 (Write Single Coil/Register) traffic from non-engineering workstation sources [2e7fa523c82200b7].
- Control logic operating with reversed, invalid, or out-of-range parameter values (e.g., low setpoint exceeding high setpoint, negative flow rates, temperature setpoints outside design limits) [2e7fa523c82200b7].
- Port 502/TCP reachable from non-OT network segments (IT workstations, guest networks, internet) in firewall logs or network scans [2e7fa523c82200b7].
- Process alarms or equipment failures following network activity on port 502 [2e7fa523c82200b7].

## Investigation path (ordered)
1. **Reports of unexpected process behavior or parameter changes** → Review SCADA historian and HMI change logs for parameter modifications *(via SCADA historian database, HMI audit logs)* → Identify which registers or coils changed values and timestamp of changes [2e7fa523c82200b7].
2. **Timestamps of parameter changes identified** → Correlate with network traffic on port 502/TCP during time window *(via Packet captures, NetFlow, firewall logs)* → Identify source IPs performing Modbus operations during change window [2e7fa523c82200b7].
3. **Source IPs identified** → Port scan and Modbus function code enumeration to understand PLC accessibility *(via Active network probing of TCP port 502)* → Test which Modbus function codes are accepted: FC01 (Read Coils), FC02 (Read Discrete Inputs), FC03 (Read Holding Registers), FC04 (Read Input Registers), FC05 (Write Single Coil), FC06 (Write Single Register), FC15 (Write Multiple Coils), FC16 (Write Multiple Registers), FC43 (Device Identification) [2e7fa523c82200b7].
4. **Function code enumeration results** → Map PLC program structure to Modbus address space *(via IEC 61131-3 Structured Text source, vendor documentation, observed register ranges)* → For OpenPLC: IEC addresses like %QX0.0 (coils), %QW0 (holding registers), %IW0 (input registers) map predictably to Modbus addresses; holding registers typically start at address 0 [2e7fa523c82200b7].
5. **Address space mapped** → Read current process variable values via FC01/FC03 *(via Modbus TCP read requests)* → Establish baseline values for critical parameters: setpoints (holding registers 0-10 typically), pump/valve states (coils 0-15 typically), sensor readings (input registers) [2e7fa523c82200b7].
6. **Baseline established** → Test write operations via FC16 Write Multiple Registers or FC06 Write Single Register *(via Modbus TCP write requests to critical register addresses)* → In OpenPLC test case, researcher reversed High_Setpoint (register 0, changed from 800→400) and Low_Setpoint (register 1, changed from 200→600) using FC16; runtime returned normal response without authorization challenge [2e7fa523c82200b7].
7. **Write operation completed** → Verify persistence and control logic impact via continuous polling *(via Series of Modbus FC01 and FC03 read requests)* → Read back modified registers to confirm values persisted; observe control application behavior with modified parameters; in test case, pump behavior changed according to reversed thresholds and modified setpoints remained visible across multiple polling samples [2e7fa523c82200b7].
8. **Control impact confirmed** → Identify gap in authorization controls and network segmentation *(via PLC configuration review, firewall rules audit, vendor documentation)* → Determine whether write access control is missing at application layer, network layer, or both; software PLCs often lack built-in Modbus write authentication [2e7fa523c82200b7].

## Detection ideas
- **Modbus write to critical setpoints (Suricata, from 2e7fa523c82200b7)**: detects Modbus FC16 writes targeting register range 0-2 which typically contains critical setpoints. Tune register range based on your process image. High false-positive potential from legitimate engineering workstations; baseline authorized write sources first [2e7fa523c82200b7].
```suricata
alert modbus any any -> $ICS_NETWORKS 502 (msg:"Modbus Write Multiple Registers to Critical Setpoints"; modbus.function 16; content:"|00 00 00 02|"; offset:8; depth:4; threshold: type limit, track by_src, count 3, seconds 60; reference:url,hackernoon.com/testing-unauthorized-process-manipulation-in-openplc; sid:9000001; rev:1;)
```
- **Modbus write from unexpected source (KQL, reconstructed from 2e7fa523c82200b7)**: requires Modbus-aware network telemetry or parsed logs. Field names will vary by collection method. Baseline legitimate write sources (engineering workstations, HMI systems) over 30 days before alerting [2e7fa523c82200b7].
```kql
let ModbusWriteFunctions = dynamic([5, 6, 15, 16, 22, 23]);
let CriticalRegisters = dynamic([0, 1, 2]);
NetworkTraffic
| where DestinationPort == 502
| where ApplicationProtocol == "modbus" or isnotempty(ModbusFunction)
| extend FunctionCode = toint(extract(@"function[=:]\s*(\d+)", 1, tostring(AdditionalFields)))
| where FunctionCode in (ModbusWriteFunctions)
| extend StartAddress = toint(extract(@"start[_\s]?addr(?:ess)?[=:]\s*(\d+)", 1, tostring(AdditionalFields)))
| where StartAddress in (CriticalRegisters) or isempty(StartAddress)
| project TimeGenerated, SourceIp, DestinationIp, DestinationPort, FunctionCode, StartAddress, AdditionalFields
| summarize WriteCount=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) by SourceIp, DestinationIp, FunctionCode
```
- **New Modbus write source (heuristic, from 2e7fa523c82200b7)**: most effective in stable ICS environments where authorized write clients rarely change. Requires maintaining a whitelist of engineering workstations and supervisory systems [2e7fa523c82200b7].
```heuristic
Baseline all source IPs that perform Modbus write operations (FC05, FC06, FC15, FC16) to ICS network segments over 30 days. Alert on any new source IP performing write operations that has not been observed in baseline period. Exclude known engineering workstations and HMI systems from alerting.
```
- **Invalid parameter values (heuristic, from 2e7fa523c82200b7)**: requires deep knowledge of process parameters and safe operating ranges. Most useful for detecting invalid or malicious parameter changes rather than unauthorized source detection [2e7fa523c82200b7].
```heuristic
Monitor for Modbus writes where subsequent register values deviate significantly from historical operating ranges or violate logical constraints (e.g., low setpoint exceeding high setpoint). Compare written values against defined safe operating parameters for each register address.
```

## Pitfalls
- To detect unauthorized ICS protocol writes, baseline legitimate write sources first (engineering workstations, HMI systems, historians) over 30+ days, then alert on new sources performing FC05/06/15/16 operations—port 502 visibility alone is insufficient [2e7fa523c82200b7].
- Software PLCs like OpenPLC expose process variables through IEC address mappings (%QW for holding registers, %QX for coils); query holding registers 0-10 and coils 0-15 as first reconnaissance step when analyzing Modbus-enabled targets [2e7fa523c82200b7].
- Modbus FC16 (Write Multiple Registers) is higher fidelity for detection than FC06 (Write Single Register) because batch writes to multiple setpoints suggest programmatic manipulation rather than operator adjustment; log both but prioritize FC16 alerts [2e7fa523c82200b7].
- The gap between protocol acknowledgment and process impact matters for detection: monitor both Modbus write responses AND subsequent changes in process variable values via continuous polling to confirm manipulation took effect. In the OpenPLC test case, protocol-level ACK only proved the runtime accepted the frame, not that the value affected the control loop [2e7fa523c82200b7].
- ICS write operations rarely come from arbitrary workstations—any Modbus write from general IT network segments (non-OT VLANs) to PLC management ports should be high-confidence alert, tune network segmentation visibility to distinguish OT from IT sources [2e7fa523c82200b7].
- For exposure hunting on OpenPLC or similar software PLCs, search for TCP/502 listeners on non-standard hosts (VMs, cloud instances, edge devices) and test whether FC16 writes are accepted without authentication—default configurations often lack write access controls [2e7fa523c82200b7].
- False positive profile for Modbus write detection: engineering laptops during commissioning/maintenance windows, HMI screen value adjustments by operators, SCADA polling cycles that include supervisory setpoint changes—correlate with maintenance schedules and known client MACs/IPs [2e7fa523c82200b7].
- Start Modbus enumeration with error-handling probes: test invalid addresses and unsupported function codes alongside valid ones (FC43, out-of-range registers) to fingerprint how the runtime responds to malformed requests—error codes reveal implementation details [2e7fa523c82200b7].
- Use IEC 61131-3 variable names from source code as a reconnaissance map: %QX0.n predictably maps to Coil n, %QW0 to Holding Register 0—correlate .st files or HMI config with Modbus reads to build the full process image before writing [2e7fa523c82200b7].
- Always read-back immediately after FC16 write to confirm persistence: protocol-level ACK (echoed start address and quantity) only proves the runtime accepted the frame, not that the value stuck in memory or affected the control loop [2e7fa523c82200b7].
- Monitor for semantically invalid parameter combinations as a second detection layer: low setpoint exceeding high setpoint, or parameters outside documented safe ranges—catches manipulation even when the write source is whitelisted [2e7fa523c82200b7].

## Sources
- 2e7fa523c82200b7-hunter: https://hackernoon.com/testing-unauthorized-process-manipulation-in-openplc?source=rss