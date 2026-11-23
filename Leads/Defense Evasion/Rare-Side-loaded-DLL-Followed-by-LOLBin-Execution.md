# Rare Side-loaded DLL Followed by LOLBin Execution

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Defense Evasion | [T1574.002](https://attack.mitre.org/techniques/T1574/002/) | DLL Side-Loading |

#### Hypothesis
An attacker side-loads a malicious loader DLL into a modified legitimate executable, which then runs commands, visible in ClassifiedModuleLoad as a DLL loaded from the same folder as its EXE on fewer than 5 hosts, followed in ProcessRollup2 by cmd, PowerShell or another LOLBin spawned by that EXE.

#### Technical Risk
A side-loaded DLL runs attacker code inside a trusted, often signed, process and can blend into normal software activity.
- Benign if a portable or self-updating app that ships its own DLLs and runs a script on install.

#### Platform
* **CrowdStrike Falcon**

#### Author
* **Muhammad Hassoub**

#### References
* [Palo Alto Networks Unit 42 – QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/)
* Featured in [#HassoubHuntNotes 03](https://www.linkedin.com/in/m-hassoub/)

#### Tags
`#Hunting` `#DefenseEvasion` `#Falcon` `#CQL` `#HassoubHuntNotes`

---

## CrowdStrike (CQL)

```cql
// Description: Rare Side-loaded DLL Followed by LOLBin Execution
defineTable(query={
#event_simpleName=ClassifiedModuleLoad event_platform=Win
| rename(field="SHA256HashData", as="DLLSHA256HashData")
| rename(field="ImageFileName", as="DLLFullName")
| rename(field="FilePath", as="DLLPath")
| regex("(?<TargetEXE>[^\\\\]+$)", field=TargetImageFileName)
| regex("(?<TargetEXEPath>.+\\\\)", field=TargetImageFileName)
| test(DLLPath == TargetEXEPath)
| DLLFullName=/\.dll$/i
| DLLFullName!=/\\Windows\\|\\Program Files\\Microsoft|\\WindowsApps\\|\\Microsoft\\Teams|\\OneDrive\\/i
// add your environment's exclusions here
| groupBy([DLLFullName], function=[count(ComputerName, distinct=true, as="UniqComputerCount"), collect([ComputerName, TargetEXE, TargetProcessId, DLLSHA256HashData, SignInfoFlags], limit=20000)], limit=max)
| SignInfoFlags != 8683538
| UniqComputerCount < 5
}, include=[ComputerName, DLLFullName, TargetEXE, TargetProcessId, DLLSHA256HashData], name="ModuleLoadT")
| #event_simpleName=ProcessRollup2 event_platform=Win
| match(table="ModuleLoadT", field=[ComputerName, ParentProcessId], column=[ComputerName, TargetProcessId], nrows=max)
| FileName=/^(cmd|powershell|schtasks|mshta|wmic|rundll32)\.exe$/i
| format("https://falcon.us-2.crowdstrike.com/graphs/process-explorer/tree?id=pid:%25s:%25s&investigate=true&_cid=%25s", field=["aid","TargetProcessId","cid"], as="Tree")
| groupBy([TargetEXE], function=[count(ComputerName, distinct=true, as="TotalUniqComputers"), collect([ComputerName, UserName, Tree, DLLFullName, FileName, CommandLine], limit=200)], limit=max)
| TotalUniqComputers < 5
```
