param(
    [string]$ProjectDir = $PSScriptRoot,
    [string]$CommandName = ""
)

$ErrorActionPreference = "Stop"

if (-not $ProjectDir) {
    $ProjectDir = (Get-Location).Path
}
$ResolvedProject = (Resolve-Path $ProjectDir -ErrorAction SilentlyContinue)

function Read-EnvValue {
    param([string]$FilePath, [string]$Key)
    if (-not $FilePath -or -not (Test-Path $FilePath)) { return $null }
    foreach ($line in Get-Content $FilePath) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith("#")) { continue }
        $idx = $trimmed.IndexOf("=")
        if ($idx -lt 1) { continue }
        $k = $trimmed.Substring(0, $idx).Trim()
        if ($k -eq $Key) {
            $val = $trimmed.Substring($idx + 1).Trim()
            $hashIdx = $val.IndexOf("#")
            if ($hashIdx -ge 0) { $val = $val.Substring(0, $hashIdx).Trim() }
            return $val.Trim('"').Trim("'")
        }
    }
    return $null
}

if (-not $CommandName -and $ResolvedProject) {
    $CommandName = Read-EnvValue -FilePath (Join-Path $ResolvedProject.Path ".env") -Key "CLI_COMMAND_NAME"
    if (-not $CommandName) {
        $CommandName = Read-EnvValue -FilePath (Join-Path $ResolvedProject.Path ".env.example") -Key "CLI_COMMAND_NAME"
    }
}
if (-not $CommandName) {
    $CommandName = "nexus"
}

$LauncherDir = Join-Path $env:LOCALAPPDATA "Programs\REMOTE296\bin"
$LauncherCmd = Join-Path $LauncherDir "$CommandName.cmd"
$LegacyCmd = Join-Path $LauncherDir "arc-link-296.cmd"
$LegacyBinDir = Join-Path $env:LOCALAPPDATA "REMOTE296\bin"
$LegacyOldCmd = Join-Path $LegacyBinDir "arc-link-296.cmd"

# Remove launcher shims only (never touch project, .venv, .env, pass.txt, DB, or logs)
foreach ($cmdPath in @($LauncherCmd, $LegacyCmd, $LegacyOldCmd)) {
    if (Test-Path $cmdPath) {
        Remove-Item -Path $cmdPath -Force
        Write-Host "Removed global launcher: $cmdPath"
    }
}

foreach ($dirPath in @($LauncherDir, $LegacyBinDir)) {
    if ((Test-Path $dirPath) -and ((Get-ChildItem -Path $dirPath -Force | Measure-Object).Count -eq 0)) {
        Remove-Item -Path $dirPath -Force -ErrorAction SilentlyContinue
    }
}

$UserPathRaw = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPathRaw -and -not (Test-Path $LauncherDir)) {
    $ExistingEntries = $UserPathRaw.Split(";") | Where-Object { $_ -and $_.Trim() -ne "" }
    $Filtered = New-Object System.Collections.Generic.List[string]
    foreach ($entry in $ExistingEntries) {
        $norm = $entry.Trim().TrimEnd("\")
        if (
            $norm.Equals($LauncherDir.TrimEnd("\"), [System.StringComparison]::OrdinalIgnoreCase) -or
            $norm.Equals($LegacyBinDir.TrimEnd("\"), [System.StringComparison]::OrdinalIgnoreCase)
        ) {
            continue
        }
        $Filtered.Add($entry)
    }
    $NewUserPath = ($Filtered -join ";")
    if ($NewUserPath -ne $UserPathRaw) {
        [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
        Write-Host "Removed launcher entry from User PATH."
    }
}

Write-Host "Uninstall complete. Project files, .venv, .env, pass.txt, database, and logs were preserved."
