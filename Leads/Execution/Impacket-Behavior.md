#  Impacket Behavior

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Execution | [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter |

#### Hypothesis
This query detects potential Impacket activity, specifically focusing on command output redirection to administrative shares (e.g., 1> or 2>).  By analyzing command history and command-line arguments, it identifies patterns indicative of lateral movement or unauthorized activity involving administrative shares.

#### Platform
* **CrowdStrike Falcon**

#### Author
* **Muhammad Hassoub**

#### References
* 

#### Tags
`#Detection` `#Impacket`

---

## CrowdStrike (CQL)

```cql
event_platform=Win (#event_simpleName = ProcessRollup2 or #event_simpleName=CommandHistory)
| ParentBaseFileName != /run\.exe|php\.exe|java\.exe|perl\.exe/i // add your environment's exclusions here
| (CommandLine = /.+1\>.+2\>/i or CommandHistory = /.+1\>.+2\>/i)
// add your environment's exclusions here
| formatTime(format="%m/%d/%Y %H:%M:%S %a", as="TimeStamp", timezone="UTC")
| groupBy([TimeStamp, ComputerName, UserName, GranParentBaseFileName, ParentBaseFileName, FileName, CommandLine, CommandHistory], limit=max)
| sort(ComputerName, limit=20000)
```
---
