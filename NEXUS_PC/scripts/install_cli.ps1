param(
    [switch]$AutoStart,
    [string]$ProjectDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
)

$ErrorActionPreference = "Stop"

$PythonExe = Join-Path $ProjectDir ".venv\Scripts\python.exe"
$CliScript = Join-Path $ProjectDir "cli.py"

if (-not (Test-Path $PythonExe)) {
    throw "Virtual environment python.exe not found at $PythonExe"
}
if (-not (Test-Path $CliScript)) {
    throw "CLI script not found at $CliScript"
}

$BinDir = Join-Path $env:LOCALAPPDATA "REMOTE296\bin"
New-Item -ItemType Directory -Path $BinDir -Force | Out-Null

$CmdShim = Join-Path $BinDir "arc-link-296.cmd"
$ShimContent = "@echo off`r`nsetlocal`r`nset `"REMOTE296_BASE_DIR=$ProjectDir`"`r`n`"$PythonExe`" `"$CliScript`" %*`r`nexit /b %ERRORLEVEL%`r`n"
Set-Content -Path $CmdShim -Value $ShimContent -Encoding ASCII

# Register in current user's PATH (no Administrator privileges required)
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
$PathEntries = @()
if ($UserPath) {
    $PathEntries = $UserPath.Split(";") | Where-Object { $_ -and $_.Trim() -ne "" }
}
if ($PathEntries -notcontains $BinDir) {
    $NewPath = (@($PathEntries) + $BinDir) -join ";"
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
    Write-Host "Added $BinDir to User PATH."
} else {
    Write-Host "$BinDir is already in User PATH."
}

if ($env:Path -notlike "*$BinDir*") {
    $env:Path = "$env:Path;$BinDir"
}

if ($AutoStart) {
    $TaskName = "REMOTE296-PC-Agent"
    $Action = New-ScheduledTaskAction -Execute $CmdShim -Argument "pc start"
    $Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $Principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Description "NEXUS PC Agent (User Logon)" -Force | Out-Null
    Write-Host "Registered user-level Scheduled Task '$TaskName'."
}

Write-Host "Installed arc-link-296 CLI launcher at $CmdShim"
Write-Host "Preserved existing .env, storage/, and identity keys."
