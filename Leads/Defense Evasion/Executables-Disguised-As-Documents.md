# Executables Disguised As Documents

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Defense Evasion | [T1036.007](https://attack.mitre.org/techniques/T1036/007/) | Double File Extension |
| Initial Access | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Spearphishing Link |

#### Hypothesis
An attacker phishes users with executables that pose as PDF documents and open a decoy PDF, visible in ProcessRollup2 as a process whose file name ends in a document extension followed by .exe, or an EXE with pdf in its name started from Downloads.

#### Technical Risk
A user who opens the fake document runs the attacker's RAT while the decoy keeps them unaware.
- Benign if a vendor tool with pdf in its name, such as a PDF converter installer.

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
// Description: Executables Disguised As Documents
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/\.(pdf|docx?|xlsx?|pptx?|rtf|txt)\.(exe|scr|com|js)$/i or (ImageFileName=/\\Downloads\\/i and FileName=/pdf[^\\]*\.exe$/i)
// add your environment's exclusions here
| format("https://falcon.us-2.crowdstrike.com/graphs/process-explorer/tree?id=pid:%25s:%25s&investigate=true&_cid=%25s", field=["aid","TargetProcessId","cid"], as="Tree")
| groupBy([@timestamp, ComputerName, UserName, Tree, ParentBaseFileName, FileName, CommandLine], limit=max)
```
