# PsExec Look-alike Service Binary

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Execution | [T1569.002](https://attack.mitre.org/techniques/T1569/002/) | Service Execution |
| Lateral Movement | [T1021.002](https://attack.mitre.org/techniques/T1021/002/) | SMB/Windows Admin Shares |

#### Hypothesis
An attacker moves laterally with a custom PsExec clone such as KUKURAT's PsExecService.exe, which installs a service named PsExec, visible in ProcessRollup2 as a binary with psexec in its name started by services.exe that is not the Sysinternals PSEXESVC.exe.

#### Technical Risk
A PsExec clone gives the attacker remote command execution on other hosts with harvested credentials.
- Benign if a renamed copy of Sysinternals PsExec used by IT; compare the hash with the official binary.

#### Platform
* **CrowdStrike Falcon**

#### Author
* **Muhammad Hassoub**

#### References
* [Palo Alto Networks Unit 42 – QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/)
* Featured in [#HassoubHuntNotes 03](https://www.linkedin.com/in/m-hassoub/)

#### Tags
`#Hunting` `#LateralMovement` `#Falcon` `#CQL` `#HassoubHuntNotes`

---

## CrowdStrike (CQL)

```cql
// Description: PsExec Look-alike Service Binary
#event_simpleName=ProcessRollup2 event_platform=Win ParentBaseFileName=/^services\.exe$/i
| FileName=/psexe|psexec/i FileName!=/^PSEXESVC\.exe$/i
// add your environment's exclusions here
| format("https://falcon.us-2.crowdstrike.com/graphs/process-explorer/tree?id=pid:%25s:%25s&investigate=true&_cid=%25s", field=["aid","TargetProcessId","cid"], as="Tree")
| groupBy([@timestamp, ComputerName, UserName, Tree, ParentBaseFileName, FileName, ImageFileName, CommandLine, SHA256HashData], limit=max)
```
