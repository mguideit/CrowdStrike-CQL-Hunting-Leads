# SAM, SYSTEM or SECURITY Hive Saved to Disk

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Credential Access | [T1003.002](https://attack.mitre.org/techniques/T1003/002/) | Security Account Manager |

#### Hypothesis
An attacker extracts local account hashes by saving the SAM and SYSTEM registry hives, visible in ProcessRollup2 as reg.exe (or cmd.exe) with save and a HKLM\SAM, HKLM\SYSTEM or HKLM\SECURITY path on the command line.

#### Technical Risk
Saved SAM and SYSTEM hives give the attacker local account hashes for pass-the-hash and cracking.
- Benign if a backup or forensic collection tool that exports hives.

#### Platform
* **CrowdStrike Falcon**

#### Author
* **Muhammad Hassoub**

#### References
* [Palo Alto Networks Unit 42 – QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/)
* Featured in [#HassoubHuntNotes 03](https://www.linkedin.com/in/m-hassoub/)

#### Tags
`#Hunting` `#CredentialAccess` `#Falcon` `#CQL` `#HassoubHuntNotes`

---

## CrowdStrike (CQL)

```cql
// Description: SAM, SYSTEM or SECURITY Hive Saved to Disk
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(reg|cmd)\.exe$/i
| CommandLine=/HKEY_LOCAL_MACHINE\\(System|SAM|Security)|HKLM\\(System|SAM|Security)/i CommandLine=/save/i
// add your environment's exclusions here
| format("https://falcon.us-2.crowdstrike.com/graphs/process-explorer/tree?id=pid:%25s:%25s&investigate=true&_cid=%25s", field=["aid","TargetProcessId","cid"], as="Tree")
| groupBy([@timestamp, ComputerName, UserName, Tree, ParentBaseFileName, FileName, CommandLine], limit=max)
```
