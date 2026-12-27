```powershell
# ==============================================================================
# SOC L1 Sysmon Threat Hunting Queries (Run as Administrator)
# Log Source: Microsoft-Windows-Sysmon/Operational
# ==============================================================================

# 1. Hunt Encoded / Hidden PowerShell Execution (Sysmon Event ID 1 - T1059.001)
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 300 |
    Where-Object { $_.Id -eq 1 -and ($_.Message -like "*EncodedCommand*" -or $_.Message -like "*-W Hidden*") } |
    Select-Object -First 5 TimeCreated, Id, Message | Format-List

# 2. Hunt Suspicious Script Drops in C:\Users\Public (Sysmon Event ID 11 - T1105)
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 300 |
    Where-Object { $_.Id -eq 11 -and $_.Message -like "*C:\Users\Public\*.ps1*" } |
    Select-Object -First 5 TimeCreated, Id, Message | Format-List

# 3. Hunt Registry Run Key Persistence (Sysmon Event ID 13 - T1547.001)
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 300 |
    Where-Object { $_.Id -eq 13 -and $_.Message -like "*CurrentVersion\Run*" } |
    Select-Object -First 5 TimeCreated, Id, Message | Format-List

# 4. Hunt Scheduled Task Creation via schtasks.exe (Sysmon Event ID 1 - T1053.005)
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 300 |
    Where-Object { $_.Id -eq 1 -and $_.Message -like "*schtasks.exe*" -and $_.Message -like "*/create*" } |
    Select-Object -First 5 TimeCreated, Id, Message | Format-List
