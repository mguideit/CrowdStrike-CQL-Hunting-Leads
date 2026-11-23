# Hunt Notes 03: TGR-STA-0049 – SE Asian governments

20 CrowdStrike CQL hunts covering the full attack chain in [Palo Alto Networks Unit 42: QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/).

LinkedIn post: https://www.linkedin.com/feed/update/urn:li:activity:7525189606338662400/

Every hunt has an ABLE hypothesis, MITRE ATT&CK mapping and full CQL in its lead file. Types: **Hypothesis** (from the report), **Anomaly** (rarity / stacking), **Baseline** (noisy by design, review weekly).

### Initial access

| # | Hunt | ATT&CK | Type |
| :--- | :--- | :--- | :--- |
| 01 | [Web Server Worker Spawning Shells or Recon Tools](../Leads/Persistence/Possible-ToolShell-SharePoint-Exploit---Process-Lineage.md) | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) | Anomaly |
| 02 | [Web Shell File Written to IIS or Exchange Web Folders](../Leads/Persistence/Possible-ToolShell-SharePoint-Exploit---ASPX-File-Created.md) | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) | Hypothesis |
| 03 | [Executables Disguised As Documents](../Leads/Defense%20Evasion/Executables-Disguised-As-Documents.md) | [T1036.007](https://attack.mitre.org/techniques/T1036/007/), [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Hypothesis |

### Execution

| # | Hunt | ATT&CK | Type |
| :--- | :--- | :--- | :--- |
| 04 | [Rare Side-loaded DLL Followed by LOLBin Execution](../Leads/Defense%20Evasion/Rare-Side-loaded-DLL-Followed-by-LOLBin-Execution.md) | [T1574.002](https://attack.mitre.org/techniques/T1574/002/) | Anomaly |
| 05 | [Burst of Discovery Commands](../Leads/Discovery/Burst-of-Discovery-Commands.md) | [T1082](https://attack.mitre.org/techniques/T1082/), [T1033](https://attack.mitre.org/techniques/T1033/) | Anomaly |

### Command and control

| # | Hunt | ATT&CK | Type |
| :--- | :--- | :--- | :--- |
| 06 | [Rare Non-Browser Processes Using QUIC on UDP 443](../Leads/Command%20and%20Control/Rare-Non-Browser-Processes-Using-QUIC-on-UDP-443.md) | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Baseline |

### Persistence

| # | Hunt | ATT&CK | Type |
| :--- | :--- | :--- | :--- |
| 07 | [Run Key Pointing to a User-writable Folder](../Leads/Persistence/Run-Key-Pointing-to-a-User-writable-Folder.md) | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Baseline |
| 08 | [Rare File Written to a Startup Folder](../Leads/Persistence/Rare-File-Written-to-a-Startup-Folder.md) | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Anomaly |
| 09 | [ProgramData Cyvera Executables Not Started by Cortex XDR](../Leads/Defense%20Evasion/ProgramData-Cyvera-Executables-Not-Started-by-Cortex-XDR.md) | [T1036.005](https://attack.mitre.org/techniques/T1036/005/) | Hypothesis |

### Lateral movement and credentials

| # | Hunt | ATT&CK | Type |
| :--- | :--- | :--- | :--- |
| 10 | [Logon Script That Downloads a Payload](../Leads/Persistence/Logon-Script-That-Downloads-a-Payload.md) | [T1037.003](https://attack.mitre.org/techniques/T1037/003/), [T1570](https://attack.mitre.org/techniques/T1570/) | Hypothesis |
| 11 | [PsExec Look-alike Service Binary](../Leads/Lateral%20Movement/PsExec-Look-alike-Service-Binary.md) | [T1569.002](https://attack.mitre.org/techniques/T1569/002/), [T1021.002](https://attack.mitre.org/techniques/T1021/002/) | Hypothesis |
| 12 | [Remote Process Creation Over WMI](../Leads/Execution/Impacket-wmiexec-Main.md) | [T1047](https://attack.mitre.org/techniques/T1047/) | Hypothesis |
| 13 | [Commands Received Over WinRM](../Leads/Lateral%20Movement/Lateral-Movement-via-WinRMWinrs-[Destination].md) | [T1021.006](https://attack.mitre.org/techniques/T1021/006/) | Hypothesis |
| 14 | [SMB Password Guessing from One Source](../Leads/Credential%20Access/SMB-Password-Guessing-from-One-Source.md) | [T1110.003](https://attack.mitre.org/techniques/T1110/003/), [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Anomaly |
| 15 | [LSASS Memory Dump via Rundll32 comsvcs.dll](../Leads/Credential%20Access/LSASS-Memory-Dump-via-Rundll32-comsvcs.dll.md) | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | Hypothesis |
| 16 | [Credential-dumping Tool Command Lines](../Leads/Credential%20Access/Credential-dumping-Tool-Command-Lines.md) | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | Hypothesis |
| 17 | [Memory Dump Files Written by System Utilities](../Leads/Credential%20Access/Process-Memory-Dumping-via-System-Utilities.md) | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | Hypothesis |
| 18 | [SAM, SYSTEM or SECURITY Hive Saved to Disk](../Leads/Credential%20Access/SAM-SYSTEM-or-SECURITY-Hive-Saved-to-Disk.md) | [T1003.002](https://attack.mitre.org/techniques/T1003/002/) | Hypothesis |
| 19 | [DCSync from a non-DC Host](../Leads/Credential%20Access/Possible-DCSync-Attack.md) | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) | Hypothesis |

### Collection

| # | Hunt | ATT&CK | Type |
| :--- | :--- | :--- | :--- |
| 20 | [Exchange Mailbox FullAccess Granted via PowerShell](../Leads/Persistence/Exchange-Mailbox-FullAccess-Granted-via-PowerShell.md) | [T1098.002](https://attack.mitre.org/techniques/T1098/002/), [T1114.002](https://attack.mitre.org/techniques/T1114/002/) | Hypothesis |

---
#HassoubHuntNotes
