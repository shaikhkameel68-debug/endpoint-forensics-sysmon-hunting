# Windows Endpoint Forensics & Sysmon Persistence Hunting Lab

A hands-on **SOC Level 1 Endpoint Forensics & Threat Hunting** lab demonstrating how to detect a multi-stage Windows attack chain using **Sysmon (SwiftOnSecurity config)** and **PowerShell log hunting**.

## Lab Objective
Simulate a realistic post-exploitation attack chain on a Windows endpoint and hunt every stage using **Sysmon Event IDs (1, 11, 13)** mapped to **MITRE ATT&CK**, followed by full remediation and L2 escalation documentation.

## Lab Environment
- **Endpoint:** Windows 10/11 VM (`DESKTOP-3Q58P5N`)
- **Compromised User:** `DESKTOP-3Q58P5N\victim`
- **Telemetry:** Sysmon v15+ with SwiftOnSecurity configuration (`Microsoft-Windows-Sysmon/Operational`)
- **Analysis Tools:** PowerShell (`Get-WinEvent`), Windows Event Viewer

## Attack Chain & MITRE ATT&CK Mapping

| Stage | Technique | MITRE ID | Sysmon Event ID | Key Artifact Detected |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Encoded PowerShell Execution | `T1059.001` | **Event ID 1** | `powershell.exe -NoP -W Hidden -EncodedCommand ...` spawning `HOSTNAME.EXE` |
| 2 | Suspicious Payload Drop | `T1105` | **Event ID 11** | `C:\Users\Public\update_helper.ps1` created by `powershell.exe` |
| 3 | Registry Run Key Persistence | `T1547.001` | **Event ID 13** | `HKCU\...\Run\WindowsUpdateHelper` (`RuleName: T1060,RunKey`) |
| 4 | Scheduled Task Persistence | `T1053.005` | **Event ID 1** | `schtasks.exe /create /tn SystemHealthCheck ... /sc minute /mo 5` |

## Key Findings (UTC Timeline — 2026-12-27)
1. **11:31:34 UTC (Event ID 1):** Hidden encoded PowerShell (`PID 7868`) executed Base64 payload (`whoami; hostname`), spawning `C:\Windows\System32\HOSTNAME.EXE` (`PID 2828`).
2. **11:32:03 UTC (Event ID 11):** PowerShell (`PID 4136`) dropped a script payload to a world-writable staging folder: `C:\Users\Public\update_helper.ps1`.
3. **11:32:11 UTC (Event ID 13):** Same PowerShell process (`PID 4136`) added a persistence entry under `...\Software\Microsoft\Windows\CurrentVersion\Run\WindowsUpdateHelper` using `-ExecutionPolicy Bypass`. Automatically flagged by Sysmon rule `T1060,RunKey`.
4. **11:32:27 UTC (Event ID 1):** PowerShell (`PID 4136`) spawned `schtasks.exe` (`PID 8608`) to create a recurring 5-minute scheduled task named `SystemHealthCheck` pointing to the dropped script.

## Evidence Screenshots

### Stage 1: Encoded PowerShell Execution (Sysmon Event ID 1)
![Stage 1 - Encoded PowerShell](screenshots/01_sysmon_eid1_encoded_powershell.png)

### Stage 2: Suspicious File Drop (Sysmon Event ID 11)
![Stage 2 - Suspicious File Drop](screenshots/02_sysmon_eid11_file_drop.png)

### Stage 3: Registry Run Key Persistence (Sysmon Event ID 13)
![Stage 3 - Registry Run Key Persistence](screenshots/03_sysmon_eid13_registry_persistence.png)

### Stage 4: Scheduled Task Persistence (Sysmon Event ID 1)
![Stage 4 - Scheduled Task Persistence](screenshots/04_sysmon_eid1_scheduled_task.png)

## Containment & Eradication
All simulated persistence mechanisms and dropped files were verified and removed:
```powershell
schtasks /delete /tn "SystemHealthCheck" /f
Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "WindowsUpdateHelper" -Force
Remove-Item -Path "C:\Users\Public\update_helper.ps1" -Force
