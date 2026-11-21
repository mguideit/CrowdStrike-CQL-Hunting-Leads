# Velociraptor and Tunneling Tools on Servers

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Command and Control | [T1219](https://attack.mitre.org/techniques/T1219/) | Remote Access Tools |
| Command and Control | [T1572](https://attack.mitre.org/techniques/T1572/) | Protocol Tunneling |

#### Hypothesis
Attackers install legitimate DFIR and remote-access tools to keep access that no longer depends on the initial foothold. In the Storm-2603 intrusion, Velociraptor 0.73.4.0 (vulnerable to CVE-2025-6264) was installed through msiexec.exe and then deployed a VS Code CLI tunnel, Cloudflare Tunnel and Zoho Assist. Look for these binaries on servers with no IR deployment or developer use.

#### Technical Risk
Signed, legitimate tools give the attacker durable remote access and outbound tunnels that blend in with normal traffic and survive removal of the original webshell.
- Benign if your IR team deploys Velociraptor, or developers use VS Code tunnels on that host. Scope to servers such as SharePoint.

#### Platform
* **CrowdStrike Falcon**

#### Author
* **Muhammad Hassoub**

#### References
* [Kaspersky Securelist – The SOC Files 5: Ghost in the pipeline, or a fileless SharePoint breach by Storm-2603](https://securelist.com/storm-2603-fileless-toolshell-attack/121467/)
* Featured in [#HassoubHuntNotes 02](https://www.linkedin.com/in/m-hassoub/)

#### Tags
`#Hunting` `#CommandAndControl` `#Falcon` `#CQL` `#HassoubHuntNotes`

---

## CrowdStrike (CQL)

```cql
// Description: Velociraptor, cloudflared or VS Code tunnel processes (scope to servers)
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(velociraptor|cloudflared)\.exe$/i or (FileName=/^code(-insiders)?\.exe$/i and CommandLine=/\stunnel\b/i)
| table([@timestamp, ComputerName, FileName, CommandLine])
```
