# Exchange Mailbox FullAccess Granted via PowerShell

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Persistence | [T1098.002](https://attack.mitre.org/techniques/T1098/002/) | Additional Email Delegate Permissions |
| Collection | [T1114.002](https://attack.mitre.org/techniques/T1114/002/) | Remote Email Collection |

#### Hypothesis
With Exchange admin rights, an attacker can give one account read access to every mailbox. In the TGR-STA-0049 campaign, the attackers first checked for accounts with the ApplicationImpersonation role, then ran Get-Mailbox -ResultSize Unlimited piped into Add-MailboxPermission with FullAccess and AutoMapping disabled, in a hidden PowerShell window. Both commands show up in powershell.exe command lines on the Exchange server.

#### Technical Risk
One account with FullAccess to every mailbox lets the attacker read all email without knowing any user's password.
- Benign if a documented delegation or migration task run by a known Exchange admin account.

#### Platform
* **CrowdStrike Falcon**

#### Author
* **Muhammad Hassoub**

#### References
* [Palo Alto Networks Unit 42 – QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/)
* Featured in [#HassoubHuntNotes 03](https://www.linkedin.com/in/m-hassoub/)

#### Tags
`#Hunting` `#Persistence` `#Exchange` `#Falcon` `#CQL` `#HassoubHuntNotes`

---

## CrowdStrike (CQL)

```cql
// Description: PowerShell granting mailbox FullAccess or querying ApplicationImpersonation
#event_simpleName=ProcessRollup2 event_platform=Win FileName=/^powershell\.exe$/i
| CommandLine=/Add-MailboxPermission.*FullAccess|ApplicationImpersonation/i
| table([@timestamp, ComputerName, UserName, CommandLine])
```
