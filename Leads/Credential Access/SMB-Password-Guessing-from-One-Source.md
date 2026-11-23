# SMB Password Guessing from One Source

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Credential Access | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Password Spraying |
| Credential Access | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Password Guessing |

#### Hypothesis
An attacker brute-forces credentials over SMB with a module such as KUKURAT's SmbBrute, visible in UserLogonFailed2 as network logon failures for 10 or more different accounts from the same remote IP within one hour.

#### Technical Risk
Successful password guessing gives the attacker valid domain credentials for lateral movement.
- Benign if a vulnerability scanner or a misconfigured service account retrying with many names.

#### Platform
* **CrowdStrike Falcon**

#### Author
* **Muhammad Hassoub**

#### References
* [Palo Alto Networks Unit 42 – QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/)
* Featured in [#HassoubHuntNotes 03](https://www.linkedin.com/in/m-hassoub/)

#### Tags
`#Hunting` `#CredentialAccess` `#Falcon` `#CQL` `#HassoubHuntNotes`

---

## CrowdStrike (CQL)

```cql
// Description: SMB Password Guessing from One Source
#event_simpleName=UserLogonFailed2 event_platform=Win LogonType=3 RemoteAddressIP4=*
// add your environment's exclusions here
| bucket(span=1h, field=[RemoteAddressIP4], function=[count(UserName, distinct=true, as="UniqUsers"), count(as="Failures"), collect([ComputerName], limit=20)], limit=500)
| UniqUsers >= 10
| sort(UniqUsers, order=desc, limit=200)
```
