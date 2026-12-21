# Portable Zero-PII Release Build Script for DS5SenseLink (Windows PowerShell 5.1)
# Remaps local user profile, Cargo cache, and workspace paths dynamically via environment variables
# without hardcoding any personal developer path in version control.
$ErrorActionPreference = "Stop"

$rustRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = (Resolve-Path (Join-Path $rustRoot "..\..")).Path
$userHome = if ($env:USERPROFILE) { $env:USERPROFILE } else { [Environment]::GetFolderPath("UserProfile") }
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $userHome ".cargo" }

$flags = @(
    "--remap-path-prefix=$cargoHome=/cargo"
    "--remap-path-prefix=$userHome=/user"
    "--remap-path-prefix=$rustRoot=/workspace/ports/rust"
    "--remap-path-prefix=$repoRoot=/workspace"
    "--remap-path-prefix=$($repoRoot.ToLower())=/workspace"
)

$sep = [char]0x1F
$env:CARGO_ENCODED_RUSTFLAGS = ($flags -join $sep)
if (-not $env:CARGO_BUILD_JOBS) { $env:CARGO_BUILD_JOBS = "3" }

Push-Location $rustRoot
try {
    cargo build --release --locked --bin DS5SenseLink
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
