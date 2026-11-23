# Rare Non-Browser Processes Using QUIC on UDP 443

#### MITRE ATT&CK Mapping
| Tactic | Technique ID | Title |
| :--- | :--- | :--- |
| Command and Control | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Web Protocols |

#### Hypothesis
HTTP/3 runs over QUIC on UDP 443, which cannot be passively TLS-intercepted and is inspected less closely than TCP by some firewalls and IDS engines. In the TGR-STA-0049 campaign, the PerfectPioneer RAT and KUKURAT both used HTTP/3 as their primary C2 channel, falling back to HTTP/2. In telemetry, this shows as UDP connections to remote port 443 from processes that are not browsers. The query keeps only process names seen on 3 hosts or fewer; in testing this left about 20-40 names a week, mostly Chromium and Electron apps that use QUIC by default.

#### Technical Risk
A RAT on QUIC can run its C2 past TCP-focused inspection and TLS interception.
- Benign if teams, Zoom, Office or another application that uses QUIC; baseline per host group before alerting.

#### Platform
* **CrowdStrike Falcon**

#### Author
* **Muhammad Hassoub**

#### References
* [Palo Alto Networks Unit 42 – QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/)
* Featured in [#HassoubHuntNotes 03](https://www.linkedin.com/in/m-hassoub/)

#### Tags
`#Hunting` `#CommandAndControl` `#QUIC` `#Falcon` `#CQL` `#HassoubHuntNotes`

---

## CrowdStrike (CQL)

```cql
// Description: Non-browser processes sending UDP traffic to port 443 (QUIC / HTTP/3)
#event_simpleName=NetworkConnectIP4 event_platform=Win Protocol=17 RemotePort=443 ContextBaseFileName=*
| ContextBaseFileName!=""
| groupBy([ContextBaseFileName], function=[count(aid, distinct=true, as=Hosts), count(as=Conns)])
| Hosts <= 3
```
