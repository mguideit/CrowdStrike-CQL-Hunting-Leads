#  Impacket-wmiexec-Main

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Execution | [T1047](https://attack.mitre.org/techniques/T1047/) | Windows Management Instrumentation |

#### Hypothesis
This query is to detect suspicious remote WMI execution on the destination host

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
#event_simpleName=WmiCreateProcess RemoteIP=*  event_platform=Win| #repo.cid != REDACTED_CID| base64Decode("CommandLine", charset="UTF-16LE", as="DecodedString")| formatTime(format="%m/%d/%Y %H:%M:%S %a", as="TimeStamp", timezone="UTC")| format("[Tree](https://falcon.us-2.crowdstrike.com/graphs/process-explorer/tree?id=pid:%s:%s&investigate=true&_cid=%s )", field=["aid","TargetProcessId","cid"], as="Tree")| groupBy([TimeStamp, ComputerName, Tree, ParentBaseFileName, ImageFileName, TargetProcessId, CommandLine, RemoteIP], limit=max)| sort(ComputerName, limit=20000)
```
---