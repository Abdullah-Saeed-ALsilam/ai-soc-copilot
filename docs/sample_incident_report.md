# Incident Report - Alert #5

- **Severity:** HIGH
- **Category:** suspicious_powershell
- **Detected:** 2026-12-19T01:20:33
- **Source IP:** 10.0.2.159

## Summary
At 2026-12-19T01:20:33, a high-severity suspicious_powershell alert fired on host WS-184. The user admin executed PowerShell using the -EncodedCommand obfuscation technique from IP 10.0.2.159.

## Evidence
- Alert message: PowerShell executed with -EncodedCommand on WS-184 by user admin
- Analyst reasoning: The execution of PowerShell with an encoded command (-EncodedCommand) is a common obfuscation technique used by attackers to hide malicious payloads and evade detection.
- Threat intel: not available (private or invalid IP)

## MITRE ATT&CK
- T1059.001 Command and Scripting Interpreter: PowerShell (Tactic: Execution)

## Recommended Actions
1. Isolate host WS-184 from the network to prevent further malicious activity.
2. Investigate the user account admin for potential compromise.
3. Decode and analyze the PowerShell -EncodedCommand payload to determine its intent.
4. Review system logs around 2026-12-19T01:20:33 for related lateral movement or secondary execution.
