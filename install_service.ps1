# Install TrackerProxy as a Scheduled Task that runs at startup
# This ensures the proxy survives session changes and reboots

$TaskName = "TrackerProxy"
$PythonPath = (Get-Command python).Source
$ScriptPath = "C:\TrackerProxy\mitm_proxy.py"
$ConfigPath = "C:\TrackerProxy\proxy-config.json"

# Remove existing task if any
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue

# Create the action - run python directly
$Action = New-ScheduledTaskAction `
    -Execute $PythonPath `
    -Argument "$ScriptPath $ConfigPath" `
    -WorkingDirectory "C:\TrackerProxy"

# Trigger: at system startup
$TriggerStartup = New-ScheduledTaskTrigger -AtStartup

# Settings
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -RestartCount 999 `
    -ExecutionTimeLimit (New-TimeSpan -Days 365)

# Register as SYSTEM to avoid session-dependent issues
$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger $TriggerStartup `
    -Settings $Settings `
    -Principal $Principal `
    -Description "TrackerProxy MITM - SOCKS5/HTTP proxy for qBittorrent and Prowlarr"

Write-Host "Scheduled task '$TaskName' created."

# Start it now
Start-ScheduledTask -TaskName $TaskName
Start-Sleep 5

# Check if running
$task = Get-ScheduledTask -TaskName $TaskName
$info = Get-ScheduledTaskInfo -TaskName $TaskName
Write-Host "Task state: $($task.State)"
Write-Host "Last run: $($info.LastRunTime)"
Write-Host "Last result: $($info.LastTaskResult)"

# Verify proxy is responding
$status = curl.exe -s http://127.0.0.1:8082/api/status 2>$null
if ($status) {
    Write-Host "Proxy is running!"
    Write-Host $status
} else {
    Write-Host "WARNING: Proxy not responding yet, checking process..."
    Get-Process python -ErrorAction SilentlyContinue | Format-Table Id, CPU, WorkingSet -AutoSize
}
