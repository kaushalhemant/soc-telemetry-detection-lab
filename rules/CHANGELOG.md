# Detection Rule Changelog

History of changes to rule logic in `rules/`. Every rule edit must add an entry here and update the rule's `date` field.

Status values: `experimental` (logic is new, scenario test passes) and `production` (reviewed, true-positive and false-positive tests pass).

## 2026/08/20 — Windows and host rule expansion

| Rule ID | File | Status | Technique | Change |
| --- | --- | --- | --- | --- |
| RULE-008 | `process_hollowing.yml` | experimental | T1055.012 | Added process hollowing detection with memory region checks. |
| RULE-009 | `kernel_driver_tampering.yml` | experimental | T1068 | Added vulnerable kernel driver load detection (BYOVD). |
| RULE-010 | `kerberoasting_tgs.yml` | experimental | T1558.003 | Added Kerberoasting service ticket request detection. |
| RULE-011 | `lsass_memory_dump.yml` | experimental | T1003.001 | Added LSASS memory access detection. |

## 2026/02/15 — Windows Sysmon rule pack

| Rule ID | File | Status | Technique | Change |
| --- | --- | --- | --- | --- |
| RULE-WIN-001 | `windows_powershell_encoded_command.yml` | production | T1059.001 | Added encoded PowerShell command detection. |
| RULE-WIN-002 | `windows_suspicious_script_interpreter.yml` | production | T1218 | Added script interpreter and LOLBin detection. |
| RULE-WIN-003 | `windows_suspicious_outbound_network.yml` | production | T1071.001 | Added outbound connection detection for script interpreters. |
| RULE-WIN-004 | `windows_dns_anomaly_query.yml` | production | T1071.004 | Added DNS anomaly query detection for C2 and tunneling. |
| RULE-WIN-005 | `windows_security_process_tampering.yml` | production | T1562.001 | Added security process termination detection. |

## 2026/01/15 — Initial rule set

| Rule ID | File | Status | Technique | Change |
| --- | --- | --- | --- | --- |
| RULE-001 | `ssh_brute_force.yml` | experimental | T1110.001 | Initial rule. Five or more SSH failures per source IP in 30 seconds. |
| RULE-002 | `privilege_escalation_suid.yml` | production | T1548.001 | Initial rule. Unauthorized privilege elevation and root shell spawn. |
| RULE-003 | `anomalous_shell_spawn.yml` | production | T1059.004 | Initial rule. Shell spawned by a web server process. |
| RULE-004 | `persistence_crontab_mod.yml` | experimental | T1053.003 | Initial rule. Crontab modification for scheduled persistence. |
| RULE-005 | `lateral_movement_winrm.yml` | production | T1021.006 | Initial rule. Remote service execution and WinRM lateral movement. |
| RULE-006 | `data_exfiltration_dns_tunneling.yml` | production | T1071.004 | Initial rule. DNS TXT query tunneling. |
| RULE-007 | `defense_evasion_log_clearing.yml` | production | T1070.002 | Initial rule. Security audit log clearing. |
