# ProgramData Cyvera Executables Not Started by Cortex XDR

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Defense Evasion | [T1036.005](https://attack.mitre.org/techniques/T1036/005/) | Match Legitimate Resource Name or Location |

#### Hypothesis
Attackers hide tools inside folders that belong to security products. In the TGR-STA-0049 campaign, a KUKURAT watchdog that relaunches the RAT after 15 seconds without a heartbeat was placed in C:\ProgramData\Cyvera\Ransomware\, a folder historically associated with Cortex XDR. Legitimate Cortex XDR binaries there are started by cyserver.exe or cortex-xdr-payload.exe, so the query excludes those parents.

#### Technical Risk
A watchdog in a security-product folder keeps the RAT running and draws less attention during triage.
- Benign if a Cortex XDR component is started by a parent other than cyserver.exe or cortex-xdr-payload.exe after an agent update.

#### Platform
* **CrowdStrike Falcon**

#### Author
* **Muhammad Hassoub**

#### References
* [Palo Alto Networks Unit 42 – QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/)
* Featured in [#HassoubHuntNotes 03](https://www.linkedin.com/in/m-hassoub/)

#### Tags
`#Hunting` `#DefenseEvasion` `#Masquerading` `#Falcon` `#CQL` `#HassoubHuntNotes`

---

## CrowdStrike (CQL)

```cql
// Description: Executables running from C:\ProgramData\Cyvera
#event_simpleName=ProcessRollup2 event_platform=Win ImageFileName=/\\ProgramData\\Cyvera\\/i
| !in(field="ParentBaseFileName", values=["cyserver.exe","cortex-xdr-payload.exe"], ignoreCase=true)
| table([@timestamp, ComputerName, ImageFileName, ParentBaseFileName])
```
