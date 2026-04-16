# TrackerProxy - Start MITM Proxy (Python)
# Launches mitm_proxy.py detached via WMI so it survives session close.

$ErrorActionPreference = "Stop"
$ProxyDir = "C:\TrackerProxy"
$PythonExe = "python"
$Script = "$ProxyDir\mitm_proxy.py"
$Config = "$ProxyDir\proxy-config.json"
$LogFile = "$ProxyDir\logs\launcher.log"

function Write-Log($msg) {
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    "$ts $msg" | Out-File -Append -FilePath $LogFile -Encoding utf8
    Write-Host $msg
}

# Kill any existing instance
$existing = Get-WmiObject Win32_Process | Where-Object {
    $_.CommandLine -like "*mitm_proxy.py*"
}
if ($existing) {
    Write-Log "Stopping existing proxy (PID $($existing.ProcessId))..."
    $existing | ForEach-Object { $_.Terminate() | Out-Null }
    Start-Sleep -Seconds 2
}

# Verify files exist
if (-not (Test-Path $Script)) {
    Write-Log "ERROR: $Script not found"
    exit 1
}
if (-not (Test-Path $Config)) {
    Write-Log "ERROR: $Config not found"
    exit 1
}

# Launch detached via WMI
$cmdLine = "$PythonExe `"$Script`" `"$Config`""
Write-Log "Starting: $cmdLine"

$proc = ([wmiclass]"Win32_Process").Create($cmdLine, $ProxyDir, $null)

if ($proc.ReturnValue -eq 0) {
    Write-Log "Proxy started (PID $($proc.ProcessId))"
} else {
    Write-Log "ERROR: Failed to start proxy (return=$($proc.ReturnValue))"
    exit 1
}

# Verify it's running after a brief pause
Start-Sleep -Seconds 3
$check = Get-WmiObject Win32_Process | Where-Object {
    $_.ProcessId -eq $proc.ProcessId
}
if ($check) {
    Write-Log "Proxy confirmed running (PID $($proc.ProcessId))"
} else {
    Write-Log "WARNING: Proxy process not found after start"
}
