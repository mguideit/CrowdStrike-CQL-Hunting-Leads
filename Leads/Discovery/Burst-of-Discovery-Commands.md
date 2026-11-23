# Burst of Discovery Commands

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Discovery | [T1082](https://attack.mitre.org/techniques/T1082/) | System Information Discovery |
| Discovery | [T1033](https://attack.mitre.org/techniques/T1033/) | System Owner/User Discovery |

#### Hypothesis
An attacker with a new foothold runs a quick series of reconnaissance commands, visible in ProcessRollup2 as five or more different discovery tools (whoami, net, nltest, ipconfig, tasklist and similar) started by the same user on the same host within 10 minutes.

#### Technical Risk
Discovery bursts often mark the first minutes of hands-on-keyboard activity after initial access.
- Benign if iT support or inventory scripts that run several of these tools together.

#### Platform
* **CrowdStrike Falcon**

#### Author
* **Muhammad Hassoub**

#### References
* [Palo Alto Networks Unit 42 – QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/)
* Featured in [#HassoubHuntNotes 03](https://www.linkedin.com/in/m-hassoub/)

#### Tags
`#Hunting` `#Discovery` `#Falcon` `#CQL` `#HassoubHuntNotes`

---

## CrowdStrike (CQL)

```cql
// Description: Burst of Discovery Commands
#event_simpleName=ProcessRollup2 event_platform=Win
| UserName!=/\$$/
| FileName=/^(netstat|tasklist|ipconfig|route|getmac|net|net1|whoami|nltest|systeminfo|hostname|quser|arp)\.exe$/i
| ParentBaseFileName!=/^(WaAppAgent|WindowsAzureGuestAgent|MonitoringHost|query)\.exe$/i
// add your environment's exclusions here
| bucket(span=10m, field=[ComputerName, UserName], function=[count(FileName, distinct=true, as="UniqExecutables"), collect([ParentBaseFileName, FileName, CommandLine], limit=50)], limit=500)
| UniqExecutables >= 5
| sort(UniqExecutables, order=desc, limit=200)
```
