# ============================================================
# NEXUS - Secure Password Generator
# 128 characters per password
# 400 passwords per execution
# CSPRNG + persistent SHA-256 duplicate detection
# Compatible with Windows PowerShell 5.1 and PowerShell 7+
# ============================================================

$ErrorActionPreference = "Stop"

$PasswordLength = 128
$PasswordCount = 400

# Output: NEXUS_PC\password.txt
$PasswordFile = Join-Path $PSScriptRoot "password.txt"

# Private history outside the GitHub repository
$HistoryDirectory = Join-Path $env:LOCALAPPDATA "NEXUS"
$HistoryFile = Join-Path $HistoryDirectory "password_history.sha256"
$LockFile = Join-Path $HistoryDirectory "generator.lock"

# 90 printable ASCII characters.
# Excludes: double quote, single quote, backslash, backtick.
$Characters = -join (
    33..126 |
    Where-Object { $_ -notin 34, 39, 92, 96 } |
    ForEach-Object { [char]$_ }
)

# Validate character alphabet
if ($Characters.Length -ne 90) {
    throw "Character alphabet validation failed."
}

# Validate environment
if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
    throw "LOCALAPPDATA environment variable is unavailable."
}

# Prepare directories
New-Item -ItemType Directory `
    -Path (Split-Path $PasswordFile) `
    -Force | Out-Null

New-Item -ItemType Directory `
    -Path $HistoryDirectory `
    -Force | Out-Null

$LockStream = $null
$SHA = $null
$RNG = $null

try {

    # --------------------------------------------------------
    # Prevent simultaneous generator executions
    # --------------------------------------------------------

    $LockStream = [System.IO.File]::Open(
        $LockFile,
        [System.IO.FileMode]::OpenOrCreate,
        [System.IO.FileAccess]::ReadWrite,
        [System.IO.FileShare]::None
    )

    # --------------------------------------------------------
    # Initialize cryptographic services
    # --------------------------------------------------------

    $SHA = [System.Security.Cryptography.SHA256]::Create()

    $RNG = [System.Security.Cryptography.RandomNumberGenerator]::Create()

    # --------------------------------------------------------
    # Cryptographically secure random index
    # Rejection sampling prevents modulo bias.
    # Compatible with .NET Framework / Windows PowerShell 5.1
    # --------------------------------------------------------

    function Get-CryptoRandomIndex {

        param(
            [Parameter(Mandatory = $true)]
            [ValidateRange(1, 256)]
            [int]$Max
        )

        $Limit = 256 - (256 % $Max)

        $RandomByte = New-Object byte[] 1

        do {
            $script:RNG.GetBytes($RandomByte)
            $Value = [int]$RandomByte[0]
        }
        while ($Value -ge $Limit)

        return ($Value % $Max)
    }

    # --------------------------------------------------------
    # SHA-256 password hash
    # Used only for duplicate detection.
    # Not the authentication password format.
    # --------------------------------------------------------

    function Get-PasswordHash {

        param(
            [Parameter(Mandatory = $true)]
            [string]$Password
        )

        $Bytes = [System.Text.Encoding]::UTF8.GetBytes($Password)

        $Digest = $script:SHA.ComputeHash($Bytes)

        return [System.BitConverter]::ToString($Digest).Replace("-", "")
    }

    # --------------------------------------------------------
    # Load existing password hashes
    # --------------------------------------------------------

    $UsedHashes = New-Object `
        'System.Collections.Generic.HashSet[string]' `
        ([System.StringComparer]::Ordinal)

    if (Test-Path -LiteralPath $HistoryFile) {

        foreach ($Hash in [System.IO.File]::ReadAllLines($HistoryFile)) {

            $CleanHash = $Hash.Trim()

            if ($CleanHash -match '^[A-Fa-f0-9]{64}$') {
                [void]$UsedHashes.Add($CleanHash.ToUpperInvariant())
            }
        }
    }

    # --------------------------------------------------------
    # Check existing raw passwords in password.txt
    # --------------------------------------------------------

    if (Test-Path -LiteralPath $PasswordFile) {

        foreach ($OldPassword in [System.IO.File]::ReadAllLines($PasswordFile)) {

            if (-not [string]::IsNullOrEmpty($OldPassword)) {

                $OldHash = Get-PasswordHash -Password $OldPassword

                [void]$UsedHashes.Add($OldHash)
            }
        }
    }

    # --------------------------------------------------------
    # Generate unique passwords
    # --------------------------------------------------------

    $NewPasswords = New-Object `
        'System.Collections.Generic.List[string]'

    $NewHashes = New-Object `
        'System.Collections.Generic.List[string]'

    while ($NewPasswords.Count -lt $PasswordCount) {

        $Password = -join (
            1..$PasswordLength | ForEach-Object {

                $Index = Get-CryptoRandomIndex -Max $Characters.Length

                $Characters[$Index]
            }
        )

        $Hash = Get-PasswordHash -Password $Password

        # HashSet.Add returns false if already present
        if ($UsedHashes.Add($Hash)) {

            [void]$NewPasswords.Add($Password)

            [void]$NewHashes.Add($Hash)
        }
    }

    # --------------------------------------------------------
    # Append passwords to password.txt
    # --------------------------------------------------------

    $Encoding = New-Object System.Text.UTF8Encoding($false)

    # Ensure existing file ends with a newline
    # Prevents merging with the first new password.
    if (Test-Path -LiteralPath $PasswordFile) {

        $ExistingBytes = [System.IO.File]::ReadAllBytes($PasswordFile)

        if ($ExistingBytes.Length -gt 0) {

            $LastByte = $ExistingBytes[$ExistingBytes.Length - 1]

            if ($LastByte -ne 10) {

                [System.IO.File]::AppendAllText(
                    $PasswordFile,
                    [Environment]::NewLine,
                    $Encoding
                )
            }
        }
    }

    [System.IO.File]::AppendAllLines(
        $PasswordFile,
        [string[]]$NewPasswords.ToArray(),
        $Encoding
    )

    # --------------------------------------------------------
    # Save hashes only in private history
    # --------------------------------------------------------

    [System.IO.File]::AppendAllLines(
        $HistoryFile,
        [string[]]$NewHashes.ToArray(),
        $Encoding
    )

    # --------------------------------------------------------
    # Final status
    # --------------------------------------------------------

    Write-Host ""
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host " NEXUS PASSWORD GENERATION COMPLETED" -ForegroundColor Green
    Write-Host "========================================" -ForegroundColor Cyan

    Write-Host "New passwords generated : $PasswordCount"
    Write-Host "Password length         : $PasswordLength characters"
    Write-Host "Character alphabet      : $($Characters.Length) characters"
    Write-Host "Duplicate detection     : PASSED"
    Write-Host "Cryptographic RNG       : ENABLED"
    Write-Host "Output file             : $PasswordFile"
    Write-Host "Private hash history    : $HistoryFile"

    Write-Host ""
    Write-Host "Raw passwords were not displayed." -ForegroundColor Green
    Write-Host "========================================" -ForegroundColor Cyan

}
catch {

    Write-Host ""
    Write-Host "PASSWORD GENERATION FAILED" -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Red

    throw
}
finally {

    if ($SHA) {
        $SHA.Dispose()
    }

    if ($RNG) {
        $RNG.Dispose()
    }

    if ($LockStream) {
        $LockStream.Dispose()
    }
}
