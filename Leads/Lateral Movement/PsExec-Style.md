# PsExec Style

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Lateral Movement | [T1021.002](https://attack.mitre.org/techniques/T1021/002/) | SMB/Windows Admin Shares |

#### Hypothesis
This query is hunting for potential PsExec-style execution by looking for: - PE files written to disk (PeFileWritten). - A corresponding service start (ServiceStarted) on the same machine (ComputerName) with the same binary file (BinaryFile). Use Case: This query can help identify suspicious activity where an attacker might be using PsExec or similar tools to execute binaries remotely or laterally move within a network. The results can be further investigated to determine if the activity is malicious or legitimate.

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
#event_simpleName = /ProcessRollup/i ParentBaseFileName = "services.exe"
| #repo.cid != REDACTED_CID // REDACTED
// add your environment's exclusions here
| rename(field="ImageFileName", as="TargetFileName")
| format("https://falcon.us-2.crowdstrike.com/graphs/process-explorer/tree?id=pid:%25s:%25s&investigate=true&_cid=%25s", field=["aid","TargetProcessId","cid"], as="Investigate")
| join(
query={
#event_simpleName = PeFileWritten
// add your environment's exclusions here
| join(
query={
#event_simpleName = UserLogon
| RemoteIP != ""
| RemoteIP = *
| formatTime(format="%Y-%m-%d %H:%M:%S", as="TimeStamp", timezone="UTC")
| case {LogonType = 3 | LogonType := "Network Logon"; *}
// add your environment's exclusions here
},
field=[ComputerName, ContextProcessId],
include=[UserPrincipal, LogonType, RemoteIP, ContextProcessId, RemoteAccount, TimeStamp, Investigate]
)
},
field=[ComputerName, TargetFileName],
include=[UserName, TargetFileName, UserName, LogonType, RemoteIP, ContextProcessId, RemoteAccount, ContextImageFileName, SHA256HashData, TimeStamp]
)
| TargetFileName != /TEMP\\\{[A-F0-9\-]{36}\}\\[^\\]+\.exe/i // add your environment's exclusions here
| not in(field="RemoteIP", values=["REDACTED-IP", "REDACTED-IP", "REDACTED-IP", "REDACTED-IP", "REDACTED-IP", "REDACTED-IP"])
| not (LocalIP = "REDACTED-IP" and RemoteIP = "REDACTED-IP")
| LocalIPEncoded := urlEncode("LocalIP")
| RemoteIPEncoded := urlEncode("RemoteIP")
| not(ComputerName = REDACTED-HOST and UserName = REDACTED-USER)
| format("https://falcon.us-2.crowdstrike.com/investigate/search?end=&query=LocalIP%25%3D%25s%25%7CRemoteIP%25%3D%25s%25%7CgroupBy(%5B@timestamp,ComputerName,ContextBaseFileName,LocalIP,RemoteIP%5D)&repo=investigate&searchViewInteractions=NoXSA&start=1d&timezone=UTC", field=["RemoteIPEncoded","LocalIPEncoded"], as="RemoteHost")
| groupBy(
[TimeStamp, ComputerName, UserName, Investigate, RemoteHost, ParentBaseFileName, TargetFileName, CommandLine, LogonType, LocalIP, RemoteIP, ContextImageFileName, ContextProcessId, SHA256HashData],
limit=max
)
| sort(ComputerName, limit=20000)
```
---