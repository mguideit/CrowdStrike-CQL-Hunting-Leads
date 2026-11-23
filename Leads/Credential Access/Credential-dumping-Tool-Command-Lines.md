# Credential-dumping Tool Command Lines

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Credential Access | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | LSASS Memory |

#### Hypothesis
An attacker dumps credentials with Mimikatz or ProcDump, visible in ProcessRollup2 as command lines containing Mimikatz modules such as sekurlsa:: or lsadump::, or ProcDump writing a full dump of lsass.

#### Technical Risk
Dumped LSASS memory exposes credentials for every account logged on to the host.
- Benign if an approved red-team or incident-response exercise.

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
// Description: Credential-dumping Tool Command Lines
#event_simpleName=ProcessRollup2 event_platform=Win
| CommandLine=/sekurlsa::|lsadump::|privilege::debug|procdump(64)?(\.exe)?["\s].*lsass|-ma\s+lsass/i
// add your environment's exclusions here
| format("https://falcon.us-2.crowdstrike.com/graphs/process-explorer/tree?id=pid:%25s:%25s&investigate=true&_cid=%25s", field=["aid","TargetProcessId","cid"], as="Tree")
| groupBy([@timestamp, ComputerName, UserName, Tree, ParentBaseFileName, FileName, CommandLine], limit=max)
```
