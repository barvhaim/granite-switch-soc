---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 68
single_source_claims: 16
uncited_claims: 52
confidence: low
from_proposal: 20261130-160919.json
---

# Unauthenticated process variable manipulation via Modbus TCP in soft PLCs (OpenPLC, CODESYS, industrial controllers)

## When it applies
- Security assessments of industrial control systems (ICS) or operational technology (OT) environments.
- Investigations of soft PLC implementations (OpenPLC, CODESYS, Siemens PLCSIM) or hardware PLCs with Modbus TCP interfaces.
- Incidents where process behavior changed unexpectedly, especially setpoint inversions or parameter modifications.
- Network-reachable Modbus TCP interfaces (port 502) where authentication mechanisms are unclear.

## Triage signals
- Modbus TCP service (port 502) reachable from untrusted network segments without authentication challenges. [2e7fa523c82200b7]
- Process parameter values (setpoints, thresholds, timers) that change unexpectedly or invert (high/low reversed). [2e7fa523c82200b7]
- Modbus FC16 (Write Multiple Registers) or FC06 (Write Single Register) traffic from unexpected source IPs. [2e7fa523c82200b7]
- Output state transitions (pump on/off, valve open/close) that correlate with register write events but lack corresponding HMI or SCADA commands. [2e7fa523c82200b7]
- Control logic executing with semantically invalid parameter combinations (low setpoint > high setpoint, values outside expected range). [2e7fa523c82200b7]

## Investigation path
1. **When you discover a Modbus TCP interface (port 502), start with function code enumeration to map what the interface accepts.** Test:
   - FC01 (Read Coils)
   - FC02 (Read Discrete Inputs)
   - FC03 (Read Holding Registers)
   - FC04 (Read Input Registers)
   - FC43 (Device Identification—may return Illegal Function exception)
   
   Send requests with invalid addresses or unsupported function codes to observe error handling. Invalid function/address responses reveal how the runtime distinguishes between protocol errors and legitimate requests. [2e7fa523c82200b7]

2. **Map the application's IEC 61131-3 addresses to Modbus register/coil addresses.** If you have access to the Structured Text (.st) or ladder logic source:
   - `%QX0.n` (coil outputs) → Modbus Coil n
   - `%QW0` (word outputs) → Modbus Holding Register 0
   - `%IX0.n` (discrete inputs) → Modbus Discrete Input n
   - `%IW0` (word inputs) → Modbus Input Register 0
   
   Use read operations (FC01-04) to verify the mapping. For OpenPLC, the generated variable information or web UI provides this mapping. Example: `High_Setpoint=%QW0` maps to Holding Register 0. [2e7fa523c82200b7]

3. **Test write operations (FC16 Write Multiple Registers, FC06 Write Single Register) to modify process variables.** Target critical parameters like setpoints, thresholds, or enable flags. Example from OpenPLC test:
   - Original: High_Setpoint=800, Low_Setpoint=200
   - Write: FC16 to registers 0-1 with values 400/600
   - Response: Runtime echoes start address and quantity in FC16 reply
   
   **Always read back the registers after a write** to verify the runtime actually updated the values in the process image. Protocol acknowledgment ≠ application acceptance. [2e7fa523c82200b7]

4. **Observe control logic behavior via continuous polling after the write.** Poll the modified registers and related output coils over multiple samples (5-10) to confirm:
   - Modified values persist across polling cycles
   - Output states (coils) change in response to the altered parameters
   - Control logic continues executing with the new values
   
   Example: After inverting High/Low setpoints in a tank control application, observe pump toggling behavior and tank level trajectory to confirm the control logic is using the modified parameters. [2e7fa523c82200b7]

5. **Test for input validation by sending semantically invalid values.** Try:
   - Reversed thresholds (low > high)
   - Out-of-range numbers (negative values for unsigned parameters, values exceeding sensor range)
   - Extreme values (0, max uint16/uint32)
   
   Control logic that doesn't validate inputs may enter unsafe or unpredictable states. Document whether the runtime accepts invalid values and how the control logic responds. [2e7fa523c82200b7]

6. **Assess network segmentation and source IP restrictions.** Modbus TCP provides no application-layer authentication by default. Check whether:
   - Port 502 is exposed to the internet or DMZ
   - Firewall rules restrict source IPs to authorized engineering/SCADA hosts
   - Any host can connect and issue write commands
   
   If 502 is reachable from untrusted networks, assume writes are possible. Network segmentation is the primary access control. [2e7fa523c82200b7]

7. **For forensic investigations, correlate register write events with process incidents.** Look for:
   - Modbus FC06/FC16 traffic from unexpected source IPs around the time of the incident
   - Register value changes in PLC logs or historian data that correlate with parameter modifications
   - Process output state transitions (pump start/stop, valve movements) that lack corresponding HMI/SCADA commands
   
   Packet captures showing Modbus transaction IDs, unit IDs, function codes, and register values provide stronger evidence than tool output alone. [2e7fa523c82200b7]

8. **Check for persistence of modified values across runtime restarts or application reloads.** Some PLCs persist register values to non-volatile memory; others reset to defaults. Test whether malicious parameter changes survive a reboot or require re-exploitation. [2e7fa523c82200b7]

9. **Hunt for similar vulnerabilities in other industrial protocol implementations.** The technique (enumerate endpoints, map addresses, test writes, observe behavior) applies to:
   - EtherNet/IP
   - DNP3
   - BACnet
   - OPC UA (if authentication is weak or disabled)
   
   Adapt the function codes and address mappings to each protocol. [2e7fa523c82200b7]

## Detection ideas
- **Alert on Modbus FC16 (0x10) or FC06 (0x06) from source IPs outside the explicitly authorized engineering/supervisory network segment.** Flag writes to holding registers associated with process setpoints, control parameters, or safety-critical variables. [2e7fa523c82200b7]
- **Monitor for process parameter changes that violate safety constraints or operating logic.** Examples: low setpoint > high setpoint, setpoints outside valid range (0 or max values), timers set to 0. Correlate register write events with unexpected output state transitions. [2e7fa523c82200b7]
- **Hunt for Modbus write operations from workstations, laptops, or non-SCADA hosts.** Legitimate writes should originate from HMI servers, SCADA hosts, or engineering workstations. Writes from IT network segments or unknown sources are suspicious. [2e7fa523c82200b7]
- **Packet-level detection:** Use Suricata or Zeek to parse Modbus TCP frames and alert on FC06/FC16 to critical register ranges. Example Suricata rule: `alert tcp any any -> any 502 (msg:"Modbus Write Multiple Registers"; content:"|00 10|"; offset:7; depth:2; sid:1000001; rev:1;)` [2e7fa523c82200b7]

## Response checks
- Implement network segmentation to restrict Modbus TCP (port 502) access to authorized engineering and SCADA hosts only. Block untrusted networks via firewall rules.
- Enable Modbus TCP authentication if supported by the PLC/soft PLC platform. For OpenPLC and similar systems, check for TLS/DTLS support or VPN overlay options.
- Audit control logic for input validation on externally writable parameters. Add range checks, sanity checks, and alarm conditions for invalid parameter combinations.
- Review HMI/SCADA audit logs for unauthorized parameter changes. Cross-reference with Modbus traffic logs to identify writes that bypassed the HMI.
- After confirming unauthorized process manipulation, perform a full safety review to identify any unsafe states the system may have entered due to modified parameters.
- For persistent parameter changes, check whether the PLC stores register values in EEPROM or flash. If so, re-flash the PLC or restore from known-good configuration backups.

## Pitfalls
- Modbus FC16 responses that echo start address and quantity confirm protocol-level acceptance, but do not guarantee the runtime updated the process image. Always read back register values after a write to verify application-level acceptance. [2e7fa523c82200b7]
- IEC 61131-3 address notation is implementation-specific. The mapping `%QW0 → Holding Register 0` holds for OpenPLC but may differ in CODESYS, Siemens, or other platforms. Verify the mapping via documentation or trial reads before attempting writes. [2e7fa523c82200b7]
- Control logic that continues executing with semantically invalid parameters (inverted thresholds, out-of-range values) may not trigger alarms or fault states. The absence of error messages does not mean the system is safe. [2e7fa523c82200b7]
- Modbus TCP on port 502 provides no application-layer authentication by default. Assuming writes are blocked without testing is a critical mistake. Always verify by attempting a write to a non-critical register. [2e7fa523c82200b7]
- Continuous polling after a write is necessary to observe control logic behavior. A single read-back confirms the register value changed, but does not show how the system responds over time (pump toggling, hysteresis behavior, etc.). [2e7fa523c82200b7]
- Some soft PLCs and hardware controllers allow program uploads via Modbus or proprietary protocols. When you find writable process variables, also check for the ability to upload new ladder logic or Structured Text programs—this is a higher-impact attack. [2e7fa523c82200b7]

## Open questions
- Do modified setpoint values in OpenPLC persist across runtime restart or application reload?
- What authorization mechanisms exist in OpenPLC for Modbus writes, and under what configurations are they enabled?
- How do other soft PLC implementations (CODESYS, Siemens PLCSIM) handle unauthenticated Modbus write requests?
- What percentage of real-world OpenPLC deployments have network segmentation that restricts Modbus TCP access to authorized clients only?
- Can the same technique be applied to other industrial protocols supported by OpenPLC (EtherNet/IP, DNP3)?
- What monitoring or logging capabilities does OpenPLC provide for tracking Modbus write operations and source IPs?

## Sources
- 2e7fa523c82200b7-threat: https://hackernoon.com/testing-unauthorized-process-manipulation-in-openplc?source=rss
