param(
    [string]$ProjectDir = $PSScriptRoot,
    [string]$CommandName = ""
)

$ErrorActionPreference = "Stop"

if (-not $ProjectDir) {
    $ProjectDir = (Get-Location).Path
}
$ResolvedProject = (Resolve-Path $ProjectDir).Path
$MainPy = Join-Path $ResolvedProject "main.py"
$CliPy = Join-Path $ResolvedProject "cli.py"

if (-not (Test-Path $CliPy) -or -not (Test-Path $MainPy)) {
    Write-Error "NEXUS PC project not found at '$ResolvedProject' (missing main.py or cli.py)."
    exit 1
}

function Read-EnvValue {
    param([string]$FilePath, [string]$Key)
    if (-not (Test-Path $FilePath)) { return $null }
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

if (-not $CommandName) {
    $envCmd = Read-EnvValue -FilePath (Join-Path $ResolvedProject ".env") -Key "CLI_COMMAND_NAME"
    if (-not $envCmd) {
        $envCmd = Read-EnvValue -FilePath (Join-Path $ResolvedProject ".env.example") -Key "CLI_COMMAND_NAME"
    }
    if ($envCmd) {
        $CommandName = $envCmd
    } else {
        $CommandName = "nexus"
    }
}

if ($CommandName -notmatch "^[A-Za-z0-9_-]{2,40}$") {
    Write-Error "Invalid CLI_COMMAND_NAME '$CommandName'. Use 2-40 characters: letters, digits, '-' or '_'."
    exit 1
}

$VenvDir = Join-Path $ResolvedProject ".venv"
$PythonExe = Join-Path $VenvDir "Scripts\python.exe"

if (-not (Test-Path $PythonExe)) {
    $SystemPy = (Get-Command python -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source)
    if (-not $SystemPy) {
        Write-Error "Python not found on PATH and '$PythonExe' does not exist. Install Python 3.11+ first."
        exit 1
    }
    Write-Host "Creating virtual environment at '$VenvDir'..."
    & $SystemPy -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to create .venv (exit code $LASTEXITCODE)."
    }
}

# Bootstrap missing dependencies via main.py
& $PythonExe $MainPy --check-deps
if ($LASTEXITCODE -ne 0) {
    throw "Dependency check/install failed (exit code $LASTEXITCODE)."
}

$LauncherDir = Join-Path $env:LOCALAPPDATA "Programs\REMOTE296\bin"
New-Item -ItemType Directory -Path $LauncherDir -Force | Out-Null
$LauncherCmd = Join-Path $LauncherDir "$CommandName.cmd"

# Generate global Windows CMD launcher pointing to current root folder's main.py
$CmdContent = @"
@echo off
setlocal
set "REMOTE296_HOME=$ResolvedProject"
set "REMOTE296_BASE_DIR=$ResolvedProject"
set "PY_EXE=$PythonExe"
set "MAIN_PY=$MainPy"

if not exist "%MAIN_PY%" (
    echo [NEXUS ERROR] Project entrypoint not found: "%MAIN_PY%" 1>&2
    exit /b 1
)
if not exist "%PY_EXE%" (
    echo [NEXUS ERROR] Virtual environment Python missing: "%PY_EXE%" 1>&2
    echo Run install_global.ps1 from "%REMOTE296_HOME%" to repair the installation. 1>&2
    exit /b 1
)

"%PY_EXE%" "%MAIN_PY%" %*
set "EXIT_CODE=%ERRORLEVEL%"
endlocal & exit /b %EXIT_CODE%
"@
Set-Content -Path $LauncherCmd -Value $CmdContent -Encoding ASCII

# Safely update current user's PATH without duplicating entries
$LegacyBinDir = Join-Path $env:LOCALAPPDATA "REMOTE296\bin"
$UserPathRaw = [Environment]::GetEnvironmentVariable("Path", "User")
$ExistingEntries = @()
if ($UserPathRaw) {
    $ExistingEntries = $UserPathRaw.Split(";") | Where-Object { $_ -and $_.Trim() -ne "" }
}

$CleanedEntries = New-Object System.Collections.Generic.List[string]
$HasLauncher = $false
foreach ($entry in $ExistingEntries) {
    $norm = $entry.Trim().TrimEnd("\")
    if ($norm.Equals($LegacyBinDir.TrimEnd("\"), [System.StringComparison]::OrdinalIgnoreCase)) {
        continue
    }
    if ($norm.Equals($LauncherDir.TrimEnd("\"), [System.StringComparison]::OrdinalIgnoreCase)) {
        if (-not $HasLauncher) {
            $CleanedEntries.Add($LauncherDir)
            $HasLauncher = $true
        }
        continue
    }
    $CleanedEntries.Add($entry)
}

if (-not $HasLauncher) {
    $CleanedEntries.Add($LauncherDir)
}

$NewUserPath = ($CleanedEntries -join ";")
if ($NewUserPath -ne ($UserPathRaw -as [string])) {
    [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
    Write-Host "Updated User PATH with '$LauncherDir'."
} else {
    Write-Host "User PATH already contains '$LauncherDir'."
}

$MachinePathRaw = [Environment]::GetEnvironmentVariable("Path", "Machine")
$env:Path = @($NewUserPath, $MachinePathRaw) -join ";"

Write-Host "Installed global launcher: $LauncherCmd"
Write-Host "Command name             : $CommandName"
Write-Host "Project directory        : $ResolvedProject"

# Verify global command execution outside the project directory
$TempDir = [System.IO.Path]::GetTempPath()
Push-Location $TempDir
try {
    $ResolvedCmd = (Get-Command $CommandName -ErrorAction Stop).Source
    & $ResolvedCmd --help | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Global verification '$CommandName --help' failed with exit code $LASTEXITCODE."
    }
    & $ResolvedCmd status | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Global verification '$CommandName status' failed with exit code $LASTEXITCODE."
    }
    Write-Host "Global verification passed from '$TempDir' -> $ResolvedCmd"
} finally {
    Pop-Location
}

Write-Host ""
Write-Host "Usage examples: '$CommandName start', '$CommandName status', '$CommandName connect pending', '$CommandName stop'"
Write-Host "NOTE: Already-open terminals may need to be restarted to pick up the updated User PATH."
