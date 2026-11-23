# LSASS Memory Dump via Rundll32 comsvcs.dll

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Credential Access | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | LSASS Memory |
| Defense Evasion | [T1218.011](https://attack.mitre.org/techniques/T1218/011/) | Rundll32 |

#### Hypothesis
comsvcs.dll exports MiniDump, which rundll32.exe can call to dump LSASS memory. In the TGR-STA-0049 campaign, the attackers looked up the lsass PID with tasklist and called the export by its ordinal #+000024 instead of by name, writing the dump to \Windows\Temp\MxA.tar. This query matches any comsvcs.dll call from rundll32.exe, so both the ordinal and the name are covered.

#### Technical Risk
An LSASS dump exposes credential material for every logged-on account on the host.
- Benign if a sanctioned incident-response memory capture; otherwise rarely legitimate.

#### Platform
* **CrowdStrike Falcon**

#### Author
* **Muhammad Hassoub**

#### References
* [Palo Alto Networks Unit 42 – QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/)
* Featured in [#HassoubHuntNotes 03](https://www.linkedin.com/in/m-hassoub/)

#### Tags
`#Hunting` `#CredentialAccess` `#LOLBins` `#Falcon` `#CQL` `#HassoubHuntNotes`

---

## CrowdStrike (CQL)

```cql
// Description: rundll32.exe calling comsvcs.dll (MiniDump by name or ordinal, e.g. #+000024)
#event_simpleName=ProcessRollup2 event_platform=Win FileName=/^rundll32\.exe$/i CommandLine=/comsvcs/i
// add your environment's exclusions here
| format("https://falcon.us-2.crowdstrike.com/graphs/process-explorer/tree?id=pid:%25s:%25s&investigate=true&_cid=%25s", field=["aid","TargetProcessId","cid"], as="Tree")
| groupBy([@timestamp, ComputerName, UserName, Tree, ParentBaseFileName, FileName, CommandLine])
```
