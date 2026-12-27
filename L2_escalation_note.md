# SOC L1 to L2 Escalation Note

**Incident Title:** Multi-Stage PowerShell Execution & Dual Persistence Detected via Sysmon  
**Severity:** High  
**Date/Time (UTC):** 2026-12-27 11:31:34 – 11:32:27 UTC  
**Affected Host:** `DESKTOP-3Q58P5N`  
**Affected Account:** `DESKTOP-3Q58P5N\victim` (LogonId: `0x468C3`)  
**Log Source:** `Microsoft-Windows-Sysmon/Operational`

## Executive Summary
During endpoint threat hunting, a 4-stage attack chain was observed under user account `DESKTOP-3Q58P5N\victim`. A hidden, Base64-encoded PowerShell command executed local reconnaissance (`whoami; hostname`), followed by a script drop in `C:\Users\Public\` and two persistence mechanisms (Registry Run Key + Scheduled Task).

## Process Tree & Timeline (UTC)
- **11:31:34** — `powershell.exe` (PID `7868`) executed `-NoP -W Hidden -EncodedCommand dwBoAG8AYQBtAGkAOwAgAGgAbwBzAHQAbgBhAG0AZQA=` → spawned `HOSTNAME.EXE` (PID `2828`)
- **11:32:03** — `powershell.exe` (PID `4136`) created `C:\Users\Public\update_helper.ps1` (Event ID 11)
- **11:32:11** — `powershell.exe` (PID `4136`) modified `HKU\S-1-5-21-3428833407-1504781372-2957696179-1000\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WindowsUpdateHelper` (Event ID 13, `RuleName: T1060,RunKey`)
- **11:32:27** — `powershell.exe` (PID `4136`) spawned `schtasks.exe` (PID `8608`) to create task `SystemHealthCheck` running every 5 minutes (Event ID 1)

## Indicators of Compromise (IOCs)
- **Dropped File:** `C:\Users\Public\update_helper.ps1`
- **Registry Key:** `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WindowsUpdateHelper`
- **Scheduled Task:** `SystemHealthCheck`
- **Encoded Command:** `dwBoAG8AYQBtAGkAOwAgAGgAbwBzAHQAbgBhAG0AZQA=` (Decoded: `whoami; hostname`)

## Actions Taken by L1
- Verified all 4 stages in Sysmon Operational logs.
- Removed scheduled task `SystemHealthCheck`, deleted Registry Run key `WindowsUpdateHelper`, and deleted `C:\Users\Public\update_helper.ps1`.

## Recommended L2 Next Steps
1. Isolate `DESKTOP-3Q58P5N` if unauthorized remote access is suspected.
2. Review PowerShell Script Block Logging (Event ID 4104) and network connections (Sysmon Event ID 3) around `11:31 UTC` to identify initial access.
3. Reset credentials for `victim` and check for lateral movement across the subnet.
