# MITRE ATT&CK® Coverage Matrix

This matrix provides a centralized view of all hunting leads. It is automatically updated via our Python automation suite.

## 📊 Coverage Summary
| Tactic | Count | | Tactic | Count |
| :--- | :---: | --- | :--- | :---: |
| 🎟️ Initial Access | **`4`** | 📡 Discovery | **`2`** |
| 🚀 Execution | **`11`** | 🏃 Lateral Movement | **`10`** |
| ⚓ Persistence | **`13`** | 📦 Collection | **`2`** |
| 📈 Privilege Escalation | **`7`** | 🚩 Command and Control | **`8`** |
| 🛡️ Defense Evasion | **`27`** | 📤 Exfiltration | **`1`** |
| 🔑 Credential Access | **`9`** | 💥 Impact | `0` |

---

## 🎟️ Initial Access
| Technique ID | Title | Query / Lead |
| :--- | :--- | :--- |
| [T1189](https://attack.mitre.org/techniques/T1189/) | Drive-by Compromise | [ClickFix Attack](Leads/Initial%20Access/ClickFix-Attack.md) |
| [T1195](https://attack.mitre.org/techniques/T1195/) | Compromise Software Dependencies and Development Tools | [Shai-Hulud Nx-Console](Leads/Initial%20Access/Shai-Hulud-Nx-Console.md) |
| [T1566](https://attack.mitre.org/techniques/T1566/) | Phishing | [FileFix Attack](Leads/Execution/FileFix-Attack.md) |
| [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Spearphishing Link | [Executables Disguised As Documents](Leads/Defense%20Evasion/Executables-Disguised-As-Documents.md) |

## 🚀 Execution
| Technique ID | Title | Query / Lead |
| :--- | :--- | :--- |
| [T1021.002](https://attack.mitre.org/techniques/T1021/002/) | SMB/Windows Admin Shares | [Impacket-smbexec-Main](Leads/Execution/Impacket-smbexec-Main.md) |
| [T1047](https://attack.mitre.org/techniques/T1047/) | Windows Management Instrumentation | [Impacket-wmiexec-Main](Leads/Execution/Impacket-wmiexec-Main.md) |
| [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Scheduled Task | [Schtasks.exe Used to Force a Reboot](Leads/Execution/Schtasks.exe-Used-to-Force-a-Reboot.md) |
| [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter | [Impacket Behavior](Leads/Execution/Impacket-Behavior.md) |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | PowerShell | [Obfuscated PowerShell Activity with High Entropy](Leads/Defense%20Evasion/Obfuscated-PowerShell-Activity-with-High-Entropy.md) |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | PowerShell | [FileFix Attack](Leads/Execution/FileFix-Attack.md) |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | PowerShell | [PowerShell via WinRM Connection Received](Leads/Lateral%20Movement/PowerShell-via-WinRM-Connection-Received.md) |
| [T1204.002](https://attack.mitre.org/techniques/T1204/002/) | Malicious File | [NTLM Hash Leak - CVE-2025-24054](Leads/Execution/NTLM-Hash-Leak---CVE-2025-24054.md) |
| [T1569.002](https://attack.mitre.org/techniques/T1569/002/) | Service Execution | [Remote Service Creation](Leads/Execution/Remote-Service-Creation.md) |
| [T1569.002](https://attack.mitre.org/techniques/T1569/002/) | Service Execution | [Suspicious Child Processes Spawned by services.exe](Leads/Execution/Suspicious-Child-Processes-Spawned-by-services.exe.md) |
| [T1569.002](https://attack.mitre.org/techniques/T1569/002/) | Service Execution | [PsExec Look-alike Service Binary](Leads/Lateral%20Movement/PsExec-Look-alike-Service-Binary.md) |

## ⚓ Persistence
| Technique ID | Title | Query / Lead |
| :--- | :--- | :--- |
| [T1037.003](https://attack.mitre.org/techniques/T1037/003/) | Network Logon Script | [Logon Script That Downloads a Payload](Leads/Persistence/Logon-Script-That-Downloads-a-Payload.md) |
| [T1098.002](https://attack.mitre.org/techniques/T1098/002/) | Additional Email Delegate Permissions | [Exchange Mailbox FullAccess Granted via PowerShell](Leads/Persistence/Exchange-Mailbox-FullAccess-Granted-via-PowerShell.md) |
| [T1098.007](https://attack.mitre.org/techniques/T1098/007/) | Additional Local or Domain Groups | [AD Administrative Group Membership Changes](Leads/Persistence/AD-Administrative-Group-Membership-Changes.md) |
| [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Local Account | [Hidden User via Dollar Sign](Leads/Defense%20Evasion/Hidden-User-via-Dollar-Sign.md) |
| [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Local Account | [Create Local User Accounts Using Net Exe](Leads/Persistence/Create-Local-User-Accounts-Using-Net-Exe.md) |
| [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Local Account | [User Account Created and Added to a Group](Leads/Persistence/User-Account-Created-and-Added-to-a-Group.md) |
| [T1505.003](https://attack.mitre.org/techniques/T1505/003/) | Web Shell | [Possible ToolShell SharePoint Exploit - ASPX File Created](Leads/Persistence/Possible-ToolShell-SharePoint-Exploit---ASPX-File-Created.md) |
| [T1505.003](https://attack.mitre.org/techniques/T1505/003/) | Web Shell | [Possible ToolShell SharePoint Exploit - Process Lineage](Leads/Persistence/Possible-ToolShell-SharePoint-Exploit---Process-Lineage.md) |
| [T1505.003](https://attack.mitre.org/techniques/T1505/003/) | Web Shell | [Possible ToolShell SharePoint Exploit](Leads/Persistence/Possible-ToolShell-SharePoint-Exploit.md) |
| [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | Windows Service | [Windows Service Created with Suspicious Service Path](Leads/Persistence/Windows-Service-Created-with-Suspicious-Service-Path.md) |
| [T1546.012](https://attack.mitre.org/techniques/T1546/012/) | Image File Execution Options Injection | [IFEO Injection](Leads/Persistence/IFEO-Injection.md) |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Registry Run Keys / Startup Folder | [Run Key Pointing to a User-writable Folder](Leads/Persistence/Run-Key-Pointing-to-a-User-writable-Folder.md) |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Registry Run Keys / Startup Folder | [Rare File Written to a Startup Folder](Leads/Persistence/Rare-File-Written-to-a-Startup-Folder.md) |

## 📈 Privilege Escalation
| Technique ID | Title | Query / Lead |
| :--- | :--- | :--- |
| [T1068](https://attack.mitre.org/techniques/T1068/) | Exploitation for Privilege Escalation | [FalconFlank](Leads/Privilege%20Escalation/FalconFlank.md) |
| [T1068](https://attack.mitre.org/techniques/T1068/) | Exploitation for Privilege Escalation | [Kernel Driver Loaded from ProgramData](Leads/Defense%20Evasion/Kernel-Driver-Loaded-from-ProgramData.md) |
| [T1134.001](https://attack.mitre.org/techniques/T1134/001/) | Token Impersonation/Theft | [IIS Worker Process Spawning SYSTEM Child](Leads/Privilege%20Escalation/IIS-Worker-Process-Spawning-SYSTEM-Child.md) |
| [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | Windows Service | [Windows Service Created with Suspicious Service Path](Leads/Persistence/Windows-Service-Created-with-Suspicious-Service-Path.md) |
| [T1546.012](https://attack.mitre.org/techniques/T1546/012/) | Image File Execution Options Injection | [IFEO Injection](Leads/Persistence/IFEO-Injection.md) |
| [T1548](https://attack.mitre.org/techniques/T1548/) | Abuse Elevation Control Mechanism | [FalconFlank](Leads/Privilege%20Escalation/FalconFlank.md) |
| [T1548.002](https://attack.mitre.org/techniques/T1548/002/) | Bypass User Account Control | [UAC Bypass Using COM Objects](Leads/Defense%20Evasion/UAC-Bypass-Using-COM-Objects.md) |

## 🛡️ Defense Evasion
| Technique ID | Title | Query / Lead |
| :--- | :--- | :--- |
| [T1027](https://attack.mitre.org/techniques/T1027/) | Obfuscated Files or Information | [Obfuscated PowerShell Activity with High Entropy](Leads/Defense%20Evasion/Obfuscated-PowerShell-Activity-with-High-Entropy.md) |
| [T1036.005](https://attack.mitre.org/techniques/T1036/005/) | Match Legitimate Resource Name or Location | [ProgramData Cyvera Executables Not Started by Cortex XDR](Leads/Defense%20Evasion/ProgramData-Cyvera-Executables-Not-Started-by-Cortex-XDR.md) |
| [T1036.007](https://attack.mitre.org/techniques/T1036/007/) | Double File Extension | [Executables Disguised As Documents](Leads/Defense%20Evasion/Executables-Disguised-As-Documents.md) |
| [T1127.001](https://attack.mitre.org/techniques/T1127/001/) | MSBuild | [Rare MsBuild Execution](Leads/Defense%20Evasion/Rare-MsBuild-Execution.md) |
| [T1127.001](https://attack.mitre.org/techniques/T1127/001/) | MSBuild | [MSBuild Custom Logger DLL Abuse](Leads/Defense%20Evasion/MSBuild-Custom-Logger-DLL-Abuse.md) |
| [T1140](https://attack.mitre.org/techniques/T1140/) | Deobfuscate/Decode Files or Information | [Certutil BASE64 Encoding/ Decoding](Leads/Defense%20Evasion/Certutil-BASE64-Encoding-Decoding.md) |
| [T1197](https://attack.mitre.org/techniques/T1197/) | BITS Jobs | [Bitsadmin.exe - Process Lineage](Leads/Defense%20Evasion/Bitsadmin.exe---Process-Lineage.md) |
| [T1197](https://attack.mitre.org/techniques/T1197/) | BITS Jobs | [Bitsadmin.exe BITSJobCreated](Leads/Defense%20Evasion/Bitsadmin.exe-BITSJobCreated.md) |
| [T1202](https://attack.mitre.org/techniques/T1202/) | Indirect Command Execution | [ClickFix Attack](Leads/Initial%20Access/ClickFix-Attack.md) |
| [T1218](https://attack.mitre.org/techniques/T1218/) | System Binary Proxy Execution | [Suspicious Process Tree](Leads/Defense%20Evasion/Suspicious-Process-Tree.md) |
| [T1218](https://attack.mitre.org/techniques/T1218/) | System Binary Proxy Execution | [Suspicious Notepad++ Updater Lineage](Leads/Defense%20Evasion/Suspicious-Notepad++-Updater-Lineage.md) |
| [T1218](https://attack.mitre.org/techniques/T1218/) | System Binary Proxy Execution | [Remote PowerShell wsmprovhost Spawns Process](Leads/Defense%20Evasion/Remote-PowerShell-wsmprovhost-Spawns-Process.md) |
| [T1218.005](https://attack.mitre.org/techniques/T1218/005/) | Mshta | [Remote .hta Execution via mshta.exe](Leads/Defense%20Evasion/Remote-.hta-Execution-via-mshta.exe.md) |
| [T1218.005](https://attack.mitre.org/techniques/T1218/005/) | Mshta | [Rare mshta.exe Execution](Leads/Defense%20Evasion/Rare-mshta.exe-Execution.md) |
| [T1218.005](https://attack.mitre.org/techniques/T1218/005/) | Mshta | [Mshta Initiating Connections](Leads/Defense%20Evasion/Mshta-Initiating-Connections.md) |
| [T1218.005](https://attack.mitre.org/techniques/T1218/005/) | Mshta | [Hidden Mshta Windows](Leads/Defense%20Evasion/Hidden-Mshta-Windows.md) |
| [T1218.007](https://attack.mitre.org/techniques/T1218/007/) | Msiexec | [Msiexec.exe Remote Downloads and Execution](Leads/Defense%20Evasion/Msiexec.exe-Remote-Downloads-and-Execution.md) |
| [T1218.007](https://attack.mitre.org/techniques/T1218/007/) | Msiexec | [MSIExec DLLRegisterServer](Leads/Defense%20Evasion/MSIExec-DLLRegisterServer.md) |
| [T1218.010](https://attack.mitre.org/techniques/T1218/010/) | Regsvr32 | [Regsvr32 scrobj.dll Scriptlet Remote Execution](Leads/Defense%20Evasion/Regsvr32-scrobjdll-Scriptlet.md) |
| [T1218.011](https://attack.mitre.org/techniques/T1218/011/) | Rundll32 | [Rundll32 with Suspicious Process Lineage](Leads/Defense%20Evasion/Rundll32-with-Suspicious-Process-Lineage.md) |
| [T1218.011](https://attack.mitre.org/techniques/T1218/011/) | Rundll32 | [Suspicious Rundll32.exe Execution via Scheduled Tasks](Leads/Defense%20Evasion/Suspicious-Rundll32.exe-Execution-via-Scheduled-Tasks.md) |
| [T1218.011](https://attack.mitre.org/techniques/T1218/011/) | Rundll32 | [LSASS Memory Dump via Rundll32 comsvcs.dll](Leads/Credential%20Access/LSASS-Memory-Dump-via-Rundll32-comsvcs.dll.md) |
| [T1220](https://attack.mitre.org/techniques/T1220/) | XSL Script Processing | [WMIC  Malicious Code Execution via /FORMAT XSL](Leads/Defense%20Evasion/WMIC--Malicious-Code-Execution-via-FORMAT-XSL.md) |
| [T1548.002](https://attack.mitre.org/techniques/T1548/002/) | Bypass User Account Control | [UAC Bypass Using COM Objects](Leads/Defense%20Evasion/UAC-Bypass-Using-COM-Objects.md) |
| [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | Disable or Modify Tools | [Kernel Driver Loaded from ProgramData](Leads/Defense%20Evasion/Kernel-Driver-Loaded-from-ProgramData.md) |
| [T1564.002](https://attack.mitre.org/techniques/T1564/002/) | Hidden Users | [Hidden User via SpecialAccounts](Leads/Defense%20Evasion/Hidden-User-via-SpecialAccounts.md) |
| [T1574.002](https://attack.mitre.org/techniques/T1574/002/) | DLL Side-Loading | [Rare Side-loaded DLL Followed by LOLBin Execution](Leads/Defense%20Evasion/Rare-Side-loaded-DLL-Followed-by-LOLBin-Execution.md) |

## 🔑 Credential Access
| Technique ID | Title | Query / Lead |
| :--- | :--- | :--- |
| [T1003](https://attack.mitre.org/techniques/T1003/) | OS Credential Dumping | [Process Memory Dumping via System Utilities](Leads/Credential%20Access/Process-Memory-Dumping-via-System-Utilities.md) |
| [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | LSASS Memory | [LSASS Memory Dump via Rundll32 comsvcs.dll](Leads/Credential%20Access/LSASS-Memory-Dump-via-Rundll32-comsvcs.dll.md) |
| [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | LSASS Memory | [Credential-dumping Tool Command Lines](Leads/Credential%20Access/Credential-dumping-Tool-Command-Lines.md) |
| [T1003.002](https://attack.mitre.org/techniques/T1003/002/) | Security Account Manager | [SAM, SYSTEM or SECURITY Hive Saved to Disk](Leads/Credential%20Access/SAM-SYSTEM-or-SECURITY-Hive-Saved-to-Disk.md) |
| [T1003.006](https://attack.mitre.org/techniques/T1003/006/) | DCSync | [Possible DCSync Attack](Leads/Credential%20Access/Possible-DCSync-Attack.md) |
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Password Guessing | [SMB Password Guessing from One Source](Leads/Credential%20Access/SMB-Password-Guessing-from-One-Source.md) |
| [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Password Spraying | [SMB Password Guessing from One Source](Leads/Credential%20Access/SMB-Password-Guessing-from-One-Source.md) |
| [T1552.001](https://attack.mitre.org/techniques/T1552/001/) | Credentials In Files | [Suspicious Credential File Search](Leads/Credential%20Access/Suspicious-Credential-File-Search.md) |
| [T1555](https://attack.mitre.org/techniques/T1555/) | Credentials from Password Stores | [Shai-Hulud Nx-Console](Leads/Initial%20Access/Shai-Hulud-Nx-Console.md) |

## 📡 Discovery
| Technique ID | Title | Query / Lead |
| :--- | :--- | :--- |
| [T1033](https://attack.mitre.org/techniques/T1033/) | System Owner/User Discovery | [Burst of Discovery Commands](Leads/Discovery/Burst-of-Discovery-Commands.md) |
| [T1082](https://attack.mitre.org/techniques/T1082/) | System Information Discovery | [Burst of Discovery Commands](Leads/Discovery/Burst-of-Discovery-Commands.md) |

## 🏃 Lateral Movement
| Technique ID | Title | Query / Lead |
| :--- | :--- | :--- |
| [T1021](https://attack.mitre.org/techniques/T1021/) | Remote Services | [PsExec Style](Leads/Lateral%20Movement/PsExec-Style.md) |
| [T1021](https://attack.mitre.org/techniques/T1021/) | Remote Services | [Remote Service creation "Simple Version”](Leads/Lateral%20Movement/Remote-Service-creation-Simple-Version”.md) |
| [T1021.001](https://attack.mitre.org/techniques/T1021/001/) | Remote Desktop Protocol | [Execution of Tools Delivered via RDP Sessions](Leads/Lateral%20Movement/Execution-of-Tools-Delivered-via-RDP-Sessions.md) |
| [T1021.001](https://attack.mitre.org/techniques/T1021/001/) | Remote Desktop Protocol | [RDP Baseline Deviation Chained to Post-Logon Execution](Leads/Lateral%20Movement/RDP-Baseline-Deviation-Chained-to-Post-Logon-Execution.md) |
| [T1021.002](https://attack.mitre.org/techniques/T1021/002/) | SMB/Windows Admin Shares | [PsExec Style](Leads/Lateral%20Movement/PsExec-Style.md) |
| [T1021.002](https://attack.mitre.org/techniques/T1021/002/) | SMB/Windows Admin Shares | [PsExec Look-alike Service Binary](Leads/Lateral%20Movement/PsExec-Look-alike-Service-Binary.md) |
| [T1021.006](https://attack.mitre.org/techniques/T1021/006/) | Windows Remote Management | [Lateral Movement via WinRM/Winrs -[Source]](Leads/Lateral%20Movement/Lateral-Movement-via-WinRMWinrs--[Source].md) |
| [T1021.006](https://attack.mitre.org/techniques/T1021/006/) | Windows Remote Management | [Lateral Movement via WinRM/Winrs [Destination]](Leads/Lateral%20Movement/Lateral-Movement-via-WinRMWinrs-[Destination].md) |
| [T1021.006](https://attack.mitre.org/techniques/T1021/006/) | Windows Remote Management | [PowerShell via WinRM Connection Received](Leads/Lateral%20Movement/PowerShell-via-WinRM-Connection-Received.md) |
| [T1570](https://attack.mitre.org/techniques/T1570/) | Lateral Tool Transfer | [Logon Script That Downloads a Payload](Leads/Persistence/Logon-Script-That-Downloads-a-Payload.md) |

## 📦 Collection
| Technique ID | Title | Query / Lead |
| :--- | :--- | :--- |
| [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System | [Decoy File Access](Leads/Collection/Decoy-File-Access.md) |
| [T1114.002](https://attack.mitre.org/techniques/T1114/002/) | Remote Email Collection | [Exchange Mailbox FullAccess Granted via PowerShell](Leads/Persistence/Exchange-Mailbox-FullAccess-Granted-via-PowerShell.md) |

## 🚩 Command and Control
| Technique ID | Title | Query / Lead |
| :--- | :--- | :--- |
| [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Web Protocols | [Suspicious Notepad++ Updater DNS Request](Leads/Command%20and%20Control/Suspicious-Notepad++-Updater-DNS-Request.md) |
| [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Web Protocols | [Rare Non-Browser Processes Using QUIC on UDP 443](Leads/Command%20and%20Control/Rare-Non-Browser-Processes-Using-QUIC-on-UDP-443.md) |
| [T1071.004](https://attack.mitre.org/techniques/T1071/004/) | DNS | [LOLBins DNS](Leads/Command%20and%20Control/LOLBins-DNS.md) |
| [T1071.004](https://attack.mitre.org/techniques/T1071/004/) | DNS | [ClickFix Attack](Leads/Initial%20Access/ClickFix-Attack.md) |
| [T1105](https://attack.mitre.org/techniques/T1105/) | Ingress Tool Transfer | [Certutil Downloading](Leads/Command%20and%20Control/Certutil-Downloading.md) |
| [T1105](https://attack.mitre.org/techniques/T1105/) | Ingress Tool Transfer | [Execution of Tools Delivered via RDP Sessions](Leads/Lateral%20Movement/Execution-of-Tools-Delivered-via-RDP-Sessions.md) |
| [T1219](https://attack.mitre.org/techniques/T1219/) | Remote Access Tools | [Velociraptor and Tunneling Tools on Servers](Leads/Command%20and%20Control/Velociraptor-and-Tunneling-Tools-on-Servers.md) |
| [T1572](https://attack.mitre.org/techniques/T1572/) | Protocol Tunneling | [Velociraptor and Tunneling Tools on Servers](Leads/Command%20and%20Control/Velociraptor-and-Tunneling-Tools-on-Servers.md) |

## 📤 Exfiltration
| Technique ID | Title | Query / Lead |
| :--- | :--- | :--- |
| [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel | [Shai-Hulud Nx-Console](Leads/Initial%20Access/Shai-Hulud-Nx-Console.md) |

## 💥 Impact
*No entries yet.*

---
**Author:** [Muhammad Hassoub](https://www.linkedin.com/in/m-hassoub/)
