# Hidden Mshta Windows

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Defense Evasion | [T1218.005](https://attack.mitre.org/techniques/T1218/005/) | Mshta |

#### Hypothesis
An adversary may be attempting to evade detection by using Mshta.exe and leveraging resizeTo with single-digit values to make the window extremely small, or moveTo with negative coordinates to move it off-screen. These actions could indicate an attempt to hide the execution of Mshta and its activities from security monitoring tools.

#### Platform
* **CrowdStrike Falcon**

#### Author
* **Muhammad Hassoub**

#### References
* 

#### Tags
`#Hunting`

---

## CrowdStrike (CQL)

```cql
event_platform=Win #event_simpleName=ProcessRollup2
| #repo.cid != REDACTED_CID
| FileName = "mshta.exe"
// | CommandLine = /moveto\s?\(|resizeto\s?\(/i
| CommandLine = /moveto|resizeto/i
| formatTime(format="%m/%d/%Y %H:%M:%S %a", as="TimeStamp", timezone="UTC")
| format("https://falcon.us-2.crowdstrike.com/graphs/process-explorer/tree?id=pid:%25s:%25s&investigate=true&_cid=%25s", field=["aid","ContextProcessId","cid"], as="Tree")
| groupBy([TimeStamp, ComputerName, UserName, Tree, GrandParentBaseFileName, ParentBaseFileName, FileName, CommandLine], limit=max)
| sort(ComputerName, limit=20000)
```
---