# Portable Zero-PII Release Build Script for DS5SenseLink (Windows PowerShell 5.1)
# Remaps local user profile, Rustup/Cargo toolchains, and workspace paths dynamically
# via environment variables without hardcoding any personal developer path in version control.
#
# NOTE: rustc evaluates `--remap-path-prefix` with LAST-MATCH-WINS and case-sensitive string
# matching on Windows. Therefore broadest parent prefixes ($userHome, $repoRoot) MUST come FIRST,
# and specific nested prefixes ($rustupHome, $cargoHome, $rustRoot) MUST come LAST, with
# canonical, uppercase-drive, lowercase-drive, and full-lowercase variants included.
$ErrorActionPreference = "Stop"

$rustRoot = (Resolve-Path (Split-Path -Parent $MyInvocation.MyCommand.Path)).Path
$repoCandidate = Join-Path $rustRoot "..\.."
$repoRoot = if (Test-Path -LiteralPath $repoCandidate) {
    (Resolve-Path -LiteralPath $repoCandidate).Path
} else {
    $rustRoot
}
$userHome = if ($env:USERPROFILE) { $env:USERPROFILE } else { [Environment]::GetFolderPath("UserProfile") }
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $userHome ".cargo" }
$rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $userHome ".rustup" }

function Get-PathCaseVariants {
    param([string]$InputPath)
    $result = New-Object System.Collections.Generic.List[string]
    if ([string]::IsNullOrWhiteSpace($InputPath)) {
        return $result
    }
    $trimmed = $InputPath.TrimEnd('\', '/')
    if ([string]::IsNullOrWhiteSpace($trimmed)) {
        return $result
    }
    $candidates = @($trimmed)
    if ($trimmed.Length -ge 2 -and $trimmed[1] -eq ':') {
        $rest = $trimmed.Substring(1)
        $upperDrive = ([char]::ToUpperInvariant($trimmed[0])).ToString() + $rest
        $lowerDrive = ([char]::ToLowerInvariant($trimmed[0])).ToString() + $rest
        $candidates += $upperDrive
        $candidates += $lowerDrive
    }
    $candidates += $trimmed.ToLowerInvariant()
    foreach ($c in $candidates) {
        if (-not $result.Contains($c)) {
            [void]$result.Add($c)
        }
    }
    return $result
}

$flags = New-Object System.Collections.Generic.List[string]

# 1. Broadest parent prefixes FIRST (fallback when no more specific child rule matches)
foreach ($v in (Get-PathCaseVariants -InputPath $userHome)) {
    $arg = "--remap-path-prefix=$v=/user"
    if (-not $flags.Contains($arg)) { [void]$flags.Add($arg) }
}
if ($repoRoot -ne $rustRoot) {
    foreach ($v in (Get-PathCaseVariants -InputPath $repoRoot)) {
        $arg = "--remap-path-prefix=$v=/workspace"
        if (-not $flags.Contains($arg)) { [void]$flags.Add($arg) }
    }
}

# 2. Specific child prefixes LAST (override parent prefixes under rustc last-match-wins)
foreach ($v in (Get-PathCaseVariants -InputPath $rustupHome)) {
    $arg = "--remap-path-prefix=$v=/rustup"
    if (-not $flags.Contains($arg)) { [void]$flags.Add($arg) }
}
foreach ($v in (Get-PathCaseVariants -InputPath $cargoHome)) {
    $arg = "--remap-path-prefix=$v=/cargo"
    if (-not $flags.Contains($arg)) { [void]$flags.Add($arg) }
}
foreach ($v in (Get-PathCaseVariants -InputPath $rustRoot)) {
    $arg = "--remap-path-prefix=$v=/workspace/ports/rust"
    if (-not $flags.Contains($arg)) { [void]$flags.Add($arg) }
}

$sep = [char]0x1F
$hadEncodedRustflags = Test-Path Env:CARGO_ENCODED_RUSTFLAGS
$origEncodedRustflags = $env:CARGO_ENCODED_RUSTFLAGS
$hadRustflags = Test-Path Env:RUSTFLAGS
$origRustflags = $env:RUSTFLAGS
$hadBuildJobs = Test-Path Env:CARGO_BUILD_JOBS
$origBuildJobs = $env:CARGO_BUILD_JOBS

$cargoExitCode = 1
Push-Location -LiteralPath $rustRoot
try {
    $combinedFlags = New-Object System.Collections.Generic.List[string]
    if ($hadEncodedRustflags -and -not [string]::IsNullOrEmpty($origEncodedRustflags)) {
        foreach ($existing in ($origEncodedRustflags -split [regex]::Escape([string]$sep))) {
            if (-not [string]::IsNullOrWhiteSpace($existing)) {
                [void]$combinedFlags.Add($existing)
            }
        }
    } elseif ($hadRustflags -and -not [string]::IsNullOrWhiteSpace($origRustflags)) {
        foreach ($existing in ($origRustflags -split '\s+')) {
            if (-not [string]::IsNullOrWhiteSpace($existing)) {
                [void]$combinedFlags.Add($existing)
            }
        }
    }
    foreach ($f in $flags) {
        [void]$combinedFlags.Add($f)
    }

    $env:CARGO_ENCODED_RUSTFLAGS = ($combinedFlags -join [string]$sep)
    if (-not $hadBuildJobs -or [string]::IsNullOrWhiteSpace($origBuildJobs)) {
        $env:CARGO_BUILD_JOBS = "3"
    }

    # Scope ErrorActionPreference='Continue' around native cargo invocation so PowerShell 5.1
    # never aborts with NativeCommandError on cargo stderr progress lines under `2>&1` redirection.
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        & cargo build --release --locked --bin DS5SenseLink
        $cargoExitCode = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }
    } finally {
        $ErrorActionPreference = $prevEap
    }
} finally {
    Pop-Location
    if ($hadEncodedRustflags) {
        $env:CARGO_ENCODED_RUSTFLAGS = $origEncodedRustflags
    } else {
        Remove-Item Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue
    }
    if ($hadRustflags) {
        $env:RUSTFLAGS = $origRustflags
    } else {
        Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue
    }
    if ($hadBuildJobs) {
        $env:CARGO_BUILD_JOBS = $origBuildJobs
    } else {
        Remove-Item Env:CARGO_BUILD_JOBS -ErrorAction SilentlyContinue
    }
}

exit $cargoExitCode
