
# NEXUS - Secure Password Generator
# 128 characters per password
# 400 passwords per execution
# CSPRNG + persistent SHA-256 duplicate detection

$ErrorActionPreference = "Stop"

$PasswordLength = 128
$PasswordCount = 400

# Output: <repository>\NEXUS_PC\password.txt
$PasswordFile = Join-Path $PSScriptRoot "password.txt"

# Private history outside the GitHub repository
$HistoryDirectory = Join-Path $env:LOCALAPPDATA "NEXUS"
$HistoryFile = Join-Path $HistoryDirectory "password_history.sha256"
$LockFile = Join-Path $HistoryDirectory "generator.lock"

# 90 printable ASCII characters, excluding quotes and escape characters
$Characters = -join (
    33..126 |
    Where-Object { $_ -notin 34, 39, 92, 96 } |
    ForEach-Object { [char]$_ }
)

# Prepare directories
New-Item -ItemType Directory -Path (Split-Path $PasswordFile) -Force |
    Out-Null

New-Item -ItemType Directory -Path $HistoryDirectory -Force |
    Out-Null

# Prevent simultaneous executions of this generator
$LockStream = $null
$SHA = [System.Security.Cryptography.SHA256]::Create()

try {
    $LockStream = [System.IO.File]::Open(
        $LockFile,
        [System.IO.FileMode]::OpenOrCreate,
        [System.IO.FileAccess]::ReadWrite,
        [System.IO.FileShare]::None
    )

    # SHA-256 helper
    function Get-PasswordHash {
        param([string]$Password)

        $Bytes = [System.Text.Encoding]::UTF8.GetBytes($Password)
        $Digest = $script:SHA.ComputeHash($Bytes)

        return [System.BitConverter]::ToString($Digest).Replace("-", "")
    }

    # Load previous password hashes
    $UsedHashes = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::Ordinal
    )

    if (Test-Path $HistoryFile) {
        foreach ($Hash in [System.IO.File]::ReadAllLines($HistoryFile)) {
            if ($Hash) {
                [void]$UsedHashes.Add($Hash.Trim())
            }
        }
    }

    # Also check passwords already present in password.txt
    if (Test-Path $PasswordFile) {
        foreach ($OldPassword in [System.IO.File]::ReadAllLines($PasswordFile)) {
            if ($OldPassword) {
                $OldHash = Get-PasswordHash -Password $OldPassword
                [void]$UsedHashes.Add($OldHash)
            }
        }
    }

    $NewPasswords = [System.Collections.Generic.List[string]]::new()
    $NewHashes = [System.Collections.Generic.List[string]]::new()

    # Generate unique passwords
    while ($NewPasswords.Count -lt $PasswordCount) {

        $Password = -join (1..$PasswordLength | ForEach-Object {
            $Index = [System.Security.Cryptography.RandomNumberGenerator]::GetInt32(
                0, $Characters.Length
            )

            $Characters[$Index]
        })

        $Hash = Get-PasswordHash -Password $Password

        if ($UsedHashes.Add($Hash)) {
            $NewPasswords.Add($Password)
            $NewHashes.Add($Hash)
        }
    }

    # Append passwords to password.txt
    $Encoding = [System.Text.UTF8Encoding]::new($false)

    [System.IO.File]::AppendAllLines(
        $PasswordFile,
        [string[]]$NewPasswords.ToArray(),
        $Encoding
    )

    # Save hashes only in private history
    [System.IO.File]::AppendAllLines(
        $HistoryFile,
        [string[]]$NewHashes.ToArray(),
        $Encoding
    )

    Write-Host "NEXUS password generation completed."
    Write-Host "New passwords generated: $PasswordCount"
    Write-Host "Password length: $PasswordLength characters"
    Write-Host "Unique-password check: Passed"
    Write-Host "Output: $PasswordFile"
    Write-Host "Raw passwords are not displayed in the console."
}
finally {
    if ($SHA) {
        $SHA.Dispose()
    }

    if ($LockStream) {
        $LockStream.Dispose()
    }
}
