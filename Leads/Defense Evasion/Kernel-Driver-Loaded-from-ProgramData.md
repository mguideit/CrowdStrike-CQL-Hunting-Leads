# Kernel Driver Loaded from ProgramData

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Defense Evasion | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | Disable or Modify Tools |
| Privilege Escalation | [T1068](https://attack.mitre.org/techniques/T1068/) | Exploitation for Privilege Escalation |

#### Hypothesis
Bring-your-own-vulnerable-driver (BYOVD) attacks drop a signed but vulnerable driver to a writable folder and load it to kill EDR processes. In the Storm-2603 intrusion the driver was loaded from C:\programdata\rsndispot.sys, followed by a Warlock AV-killer DLL sideloaded through a renamed 7z.exe. Legitimate drivers rarely load from C:\ProgramData.

#### Technical Risk
A vulnerable kernel driver lets the attacker terminate or blind security tools right before ransomware deployment.
- Benign if a known vendor installer stages a signed driver there; check the signer and hash.

#### Platform
* **CrowdStrike Falcon**

#### Author
* **Muhammad Hassoub**

#### References
* [Kaspersky Securelist – The SOC Files 5: Ghost in the pipeline, or a fileless SharePoint breach by Storm-2603](https://securelist.com/storm-2603-fileless-toolshell-attack/121467/)
* Featured in [#HassoubHuntNotes 02](https://www.linkedin.com/in/m-hassoub/)

#### Tags
`#Hunting` `#DefenseEvasion` `#BYOVD` `#Falcon` `#CQL` `#HassoubHuntNotes`

---

## CrowdStrike (CQL)

```cql
// Description: Kernel drivers loaded from ProgramData
#event_simpleName=DriverLoad ImageFileName=/\\ProgramData\\/i
| table([@timestamp, ComputerName, ImageFileName, SHA256HashData])
```
