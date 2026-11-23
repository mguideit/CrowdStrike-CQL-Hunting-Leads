# Run Key Pointing to a User-writable Folder

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Persistence | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Registry Run Keys / Startup Folder |

#### Hypothesis
A RAT persists through the current user's Run key, visible in AsepValueUpdate as a CurrentVersion\Run value whose command points into AppData, ProgramData, Users\Public or Temp, seen on fewer than 5 hosts.

#### Technical Risk
A Run-key entry restarts the attacker's implant every time the user logs on.
- Benign if per-user apps that install into AppData (chat, meeting and sync clients); review weekly.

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
// Description: Run Key Pointing to a User-writable Folder
#event_simpleName=AsepValueUpdate event_platform=Win RegObjectName=/\\CurrentVersion\\Run$/i
| RegStringValue=/\\(AppData|ProgramData|Users\\Public|Temp)\\/i
| RegStringValue!=/\\Package Cache\\|burn\.runonce|\/RUNONCE|cmd \/c del /i
// add your environment's exclusions here
| ValueShape := replace(field=RegStringValue, regex="(?i)\\\\Users\\\\[^\\\\]+", with="\\Users\\*")
| ValueShape := replace(field=ValueShape, regex="\\{[0-9A-Fa-f-]+\\}|[0-9a-f]{8,}|\\d+(\\.\\d+)+", with="*")
| groupBy([ValueShape], function=[count(ComputerName, distinct=true, as="UniqComputerCount"), collect([ComputerName, RegValueName, RegStringValue, ContextBaseFileName], limit=20)], limit=max)
| UniqComputerCount < 5
```
