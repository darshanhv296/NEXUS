param(
    [switch]$PurgeData,
    [string]$ProjectDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
)

$ErrorActionPreference = "Stop"

$BinDir = Join-Path $env:LOCALAPPDATA "REMOTE296\bin"
$CmdShim = Join-Path $BinDir "arc-link-296.cmd"

# Stop agent if running via CLI before removing launcher
if (Test-Path $CmdShim) {
    try {
        & $CmdShim pc stop | Out-Null
    } catch {
        Write-Warning "Could not stop running agent cleanly: $_"
    }
    Remove-Item -Path $CmdShim -Force -ErrorAction SilentlyContinue
    Write-Host "Removed CLI launcher $CmdShim"
}

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath) {
    $Filtered = $UserPath.Split(";") | Where-Object { $_ -and ($_.Trim() -ne "") -and ($_.Trim() -ne $BinDir) }
    [Environment]::SetEnvironmentVariable("Path", ($Filtered -join ";"), "User")
    Write-Host "Removed $BinDir from User PATH."
}

$TaskName = "REMOTE296-PC-Agent"
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Removed Scheduled Task '$TaskName'."
}

if ($PurgeData) {
    $StorageDir = Join-Path $ProjectDir "storage"
    if (Test-Path $StorageDir) {
        Remove-Item -Path $StorageDir -Recurse -Force
        Write-Host "Purged storage directory $StorageDir"
    }
} else {
    Write-Host "Preserved .env, storage/, and identity keys (pass -PurgeData to delete storage/)."
}
