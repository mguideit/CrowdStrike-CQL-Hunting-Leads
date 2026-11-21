# IIS Worker Process Spawning SYSTEM Child

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Privilege Escalation | [T1134.001](https://attack.mitre.org/techniques/T1134/001/) | Token Impersonation/Theft |

#### Hypothesis
w3wp.exe holds SeImpersonatePrivilege, so a webshell inside it can use a Potato-style named-pipe trick to impersonate a SYSTEM token. In the Storm-2603 intrusion an EfsPotato-derived module called EfsRpcEncryptFileSrv so LSASS.exe connected to an attacker-controlled named pipe, then started processes as SYSTEM with CreateProcessAsUser. Those processes appear as w3wp.exe children running as S-1-5-18.

#### Technical Risk
Turns webshell access on an IIS or SharePoint server into full SYSTEM control of the host, enough to create local admin accounts, load drivers and disable security tools.
- Benign if the application pool is configured to run as LocalSystem; every child is then SYSTEM.

#### Platform
* **CrowdStrike Falcon**

#### Author
* **Muhammad Hassoub**

#### References
* [Kaspersky Securelist – The SOC Files 5: Ghost in the pipeline, or a fileless SharePoint breach by Storm-2603](https://securelist.com/storm-2603-fileless-toolshell-attack/121467/)
* Featured in [#HassoubHuntNotes 02](https://www.linkedin.com/in/m-hassoub/)

#### Tags
`#Hunting` `#PrivilegeEscalation` `#Falcon` `#CQL` `#HassoubHuntNotes`

---

## CrowdStrike (CQL)

```cql
// Description: w3wp.exe child processes running as SYSTEM
#event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/^w3wp\.exe$/i UserSid="S-1-5-18"
| table([@timestamp, ComputerName, FileName, CommandLine])
```
