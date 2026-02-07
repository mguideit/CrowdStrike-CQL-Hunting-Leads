# LOLBins DNS

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Command and Control | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) | DNS |

#### Hypothesis
Adversaries may use commonly available command-line utilities or Living off the Land Binaries (LOLBins) to establish C2 (Command and Control) communications with external or suspicious domains. By identifying these behaviors with rare domain destinations, we can surface potential command and control, staging, or initial access activity.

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
defineTable(query={
#event_simpleName = DnsRequest
| #repo.cid != REDACTED_CID
| ContextBaseFileName = /powershell|^(certutil|bitsadmin|mshta|wmic|regsvr32|msiexec|cmd|cscript|wscript|sc|net|ftp|tftp|curl|wget|sftp)\.exe/i
| DomainName = /\./i
| DomainName != /microsoft\.com|arpa|10\.|172\.|digicert|azureedge\.net|192\.|ocsp|\.local|aka\.ms|outlook\.com|office365\.com|microsoftonline\.com|bing\.com|sectigo\.com|(azure\.com)$|akamai\.net|live\.com|office\.com|googleapis\.com|msedge\.net|windows\.net|windows\.com|google\.com|globalsign\.com/i // add your environment's exclusions here
| case {DomainName = /(?<SLD>(([a-z0-9-]+\.\w+)$))/i; * }
| format("https://falcon.us-2.crowdstrike.com/graphs/process-explorer/tree?id=pid:%25s:%25s&investigate=true&_cid=%25s", field=["aid","ContextProcessId","cid"], as="Tree")
}, include=[ComputerName, DomainName, SLD, Tree, ContextBaseFileName, ContextProcessId], name="DnsRequestT")

| #event_simpleName = ProcessRollup2
| match(table="DnsRequestT", field=[ComputerName, TargetProcessId], column=[ComputerName, ContextProcessId])
// Exclusions
| ParentBaseFileName != /SenseIR\.exe|Cursor\.exe|code/i
| GrandParentBaseFileName != Agent.Worker.exe
| groupBy([SLD], function=[count(ComputerName, distinct=true, as=UniqCount), collect([ComputerName, UserName, ParentBaseFileName, DomainName, SLD, Tree, ContextBaseFileName, GrandParentBaseFileName], limit=200000)], limit=max)
| UniqCount < 6
| table([ComputerName, UserName, GrandParentBaseFileName, ParentBaseFileName, ContextBaseFileName, SLD, DomainName, UniqCount, Tree])
```
---