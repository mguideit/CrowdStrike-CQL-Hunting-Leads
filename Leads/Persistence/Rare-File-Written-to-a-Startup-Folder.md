# Rare File Written to a Startup Folder

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Persistence | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Registry Run Keys / Startup Folder |

#### Hypothesis
A RAT persists by dropping a shortcut in the user's Startup folder, visible in file-write events as a .lnk or executable written under Start Menu\Programs\Startup, with a file name seen on fewer than 5 hosts.

#### Technical Risk
A Startup shortcut restarts the attacker's implant every time the user logs on.
- Benign if a desktop app that adds its own Startup shortcut at install time.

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
// Description: Rare File Written to a Startup Folder
#event_simpleName=/Written$/ event_platform=Win TargetFileName=/\\Start Menu\\Programs\\Startup\\/i
// add your environment's exclusions here
| groupBy([FileName, ContextBaseFileName], function=[count(ComputerName, distinct=true, as="UniqComputerCount"), collect([ComputerName, TargetFileName], limit=20)], limit=max)
| UniqComputerCount < 5
```
