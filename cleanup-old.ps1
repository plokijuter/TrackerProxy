# TrackerProxy - Cleanup old proxy infrastructure
# Run AFTER confirming the new Python proxy works.
# Review each section before running!

$ErrorActionPreference = "Continue"

Write-Host "=== TrackerProxy Cleanup ==="
Write-Host "This will remove the old proxy infrastructure."
Write-Host ""

# --- 1. Restore hosts file ---
Write-Host "--- Hosts File ---"
$hostsPath = "C:\Windows\System32\drivers\etc\hosts"
$hostsBackup = "$hostsPath.trackerproxy.bak"

# Backup current hosts
Copy-Item $hostsPath $hostsBackup -Force -ErrorAction SilentlyContinue

# Remove tracker-related entries
$hostsContent = Get-Content $hostsPath
$cleaned = $hostsContent | Where-Object {
    $_ -notmatch "la-cale\.space" -and
    $_ -notmatch "10\.99\.0\.1" -and
    $_ -notmatch "TrackerProxy"
}
$cleaned | Set-Content $hostsPath -Encoding ASCII
Write-Host "Hosts file cleaned (backup: $hostsBackup)"
ipconfig /flushdns | Out-Null
Write-Host "DNS cache flushed"
Write-Host ""

# --- 2. Remove Hyper-V virtual interface ---
Write-Host "--- Virtual Network Interface ---"
$vSwitch = Get-VMSwitch -Name "TrackerProxy*" -ErrorAction SilentlyContinue
if ($vSwitch) {
    Remove-VMSwitch -Name $vSwitch.Name -Force -ErrorAction SilentlyContinue
    Write-Host "Removed Hyper-V switch: $($vSwitch.Name)"
} else {
    Write-Host "No TrackerProxy Hyper-V switch found (OK)"
}

# Remove any leftover network adapter
$adapter = Get-NetAdapter | Where-Object { $_.Name -like "*TrackerProxy*" }
if ($adapter) {
    Write-Host "Found adapter: $($adapter.Name) - may need manual removal"
} else {
    Write-Host "No TrackerProxy adapter found (OK)"
}
Write-Host ""

# --- 3. Remove weak host model settings ---
Write-Host "--- Weak Host Model ---"
$adapters = Get-NetIPInterface | Where-Object {
    $_.InterfaceAlias -like "*TrackerProxy*" -or
    $_.InterfaceAlias -like "*vEthernet*TrackerProxy*"
}
foreach ($a in $adapters) {
    Set-NetIPInterface -InterfaceIndex $a.ifIndex -WeakHostSend Disabled -WeakHostReceive Disabled -ErrorAction SilentlyContinue
    Write-Host "Reset weak host model on $($a.InterfaceAlias)"
}
if (-not $adapters) {
    Write-Host "No weak host model entries to clean (OK)"
}
Write-Host ""

# --- 4. Remove http.sys SSL bindings ---
Write-Host "--- SSL Certificate Bindings ---"
$bindings = netsh http show sslcert 2>&1
if ($bindings -match "10\.99\.0\.1") {
    netsh http delete sslcert ipport=10.99.0.1:443 2>&1 | Out-Null
    Write-Host "Removed SSL binding for 10.99.0.1:443"
} else {
    Write-Host "No old SSL bindings found (OK)"
}
Write-Host ""

# --- 5. Stop old PowerShell proxy ---
Write-Host "--- Old PowerShell Proxy ---"
$oldProc = Get-WmiObject Win32_Process | Where-Object {
    $_.CommandLine -like "*https-proxy.ps1*" -or
    $_.CommandLine -like "*HttpListener*TrackerProxy*"
}
if ($oldProc) {
    $oldProc | ForEach-Object {
        Write-Host "Stopping old proxy PID $($_.ProcessId)..."
        $_.Terminate() | Out-Null
    }
} else {
    Write-Host "No old proxy process found (OK)"
}
Write-Host ""

# --- 6. Remove old firewall rules ---
Write-Host "--- Firewall Rules ---"
$fwRules = Get-NetFirewallRule -DisplayName "*TrackerProxy*" -ErrorAction SilentlyContinue
if ($fwRules) {
    $fwRules | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    Write-Host "Removed $($fwRules.Count) firewall rules"
} else {
    Write-Host "No TrackerProxy firewall rules found (OK)"
}
Write-Host ""

# --- 7. Update scheduled task ---
Write-Host "--- Scheduled Task ---"
$task = Get-ScheduledTask -TaskName "TrackerProxy*" -ErrorAction SilentlyContinue
if ($task) {
    Write-Host "Found task: $($task.TaskName)"
    Write-Host "Updating to use new Python proxy..."

    $action = New-ScheduledTaskAction `
        -Execute "powershell.exe" `
        -Argument "-ExecutionPolicy Bypass -File C:\TrackerProxy\start-proxy.ps1" `
        -WorkingDirectory "C:\TrackerProxy"

    Set-ScheduledTask -TaskName $task.TaskName -Action $action -ErrorAction SilentlyContinue
    Write-Host "Scheduled task updated"
} else {
    Write-Host "No TrackerProxy scheduled task found"
    Write-Host "Creating new scheduled task..."

    $action = New-ScheduledTaskAction `
        -Execute "powershell.exe" `
        -Argument "-ExecutionPolicy Bypass -WindowStyle Hidden -File C:\TrackerProxy\start-proxy.ps1" `
        -WorkingDirectory "C:\TrackerProxy"

    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

    Register-ScheduledTask -TaskName "TrackerProxy-HTTPS" `
        -Action $action -Trigger $trigger -Principal $principal `
        -Settings $settings -Description "TrackerProxy MITM Python Proxy" `
        -ErrorAction SilentlyContinue

    Write-Host "Scheduled task created: TrackerProxy-HTTPS"
}

Write-Host ""
Write-Host "=== Cleanup Complete ==="
Write-Host ""
Write-Host "Verify:"
Write-Host "  1. curl --proxy socks5://127.0.0.1:8080 https://tracker.la-cale.space"
Write-Host "  2. Check qBittorrent tracker status"
Write-Host "  3. Check Prowlarr indexer sync"
Write-Host "  4. Reboot and verify auto-start"
