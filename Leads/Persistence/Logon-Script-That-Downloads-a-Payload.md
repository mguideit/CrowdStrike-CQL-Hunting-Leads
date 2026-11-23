# Logon Script That Downloads a Payload

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Persistence | [T1037.003](https://attack.mitre.org/techniques/T1037/003/) | Network Logon Script |
| Lateral Movement | [T1570](https://attack.mitre.org/techniques/T1570/) | Lateral Tool Transfer |

#### Hypothesis
An attacker who controls a Domain Controller adds a logon script that downloads and runs a RAT on every user endpoint, visible in ProcessRollup2 as a process whose command line runs from a NETLOGON or SYSVOL share and fetches a URL or uses a download tool.

#### Technical Risk
A malicious logon script spreads the implant to every endpoint where a domain user logs on.
- Benign if a sanctioned software-deployment logon script; confirm it with the AD team.

#### Platform
* **CrowdStrike Falcon**

#### Author
* **Muhammad Hassoub**

#### References
* [Palo Alto Networks Unit 42 – QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/)
* Featured in [#HassoubHuntNotes 03](https://www.linkedin.com/in/m-hassoub/)

#### Tags
`#Hunting` `#Persistence` `#Falcon` `#CQL` `#HassoubHuntNotes`

---

## CrowdStrike (CQL)

```cql
// Description: Logon Script That Downloads a Payload
#event_simpleName=ProcessRollup2 event_platform=Win CommandLine=/\\\\[^\\]+\\(NETLOGON|SYSVOL)\\/i
| CommandLine=/https?:|Invoke-WebRequest|DownloadFile|DownloadString|Start-BitsTransfer|certutil|bitsadmin|curl/i
// add your environment's exclusions here
| format("https://falcon.us-2.crowdstrike.com/graphs/process-explorer/tree?id=pid:%25s:%25s&investigate=true&_cid=%25s", field=["aid","TargetProcessId","cid"], as="Tree")
| groupBy([CommandLine], function=[count(ComputerName, distinct=true, as="UniqComputerCount"), collect([ComputerName, UserName, ParentBaseFileName, FileName, Tree], limit=20)], limit=max)
```
