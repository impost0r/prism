# start_server.ps1 — spawn prism-server truly detached, no log redirect.
#
# Usage:
#   .\start_server.ps1                                        # uses latest .build\
#   .\start_server.ps1 -BuildDir C:\...\prism\.build\16112
#   .\start_server.ps1 -Psk fe6492ced4...                    # override the PSK
#
# IMPORTANT: this script intentionally does NOT use -RedirectStandardOutput /
# -RedirectStandardError. Those cause PowerShell to own the stdout/stderr
# handle and block the calling shell (bash, terminal). The server runs
# headless; query the API for state. Output goes nowhere — that's the
# point. The script returns immediately so the caller can move on.
#
# Idempotent: any existing prism-server.exe is killed first.

[CmdletBinding()]
param(
    [string]$BuildDir = "",
    [string]$Psk      = "",
    [string]$ApiAddr  = "127.0.0.1:8443",
    [string]$DnsAddr  = "127.0.0.1:53530",
    [string]$Domain   = "c2.local"
)

$ErrorActionPreference = 'Stop'

# ---- resolve build dir -----------------------------------------------------
# Flat layout: <prism>\build\ (no numbered subfolders). The build script
# wipes and repopulates this dir on every run.
if (-not $BuildDir) {
    $BuildDir = Join-Path $PSScriptRoot "..\..\build"
}
if (-not (Test-Path $BuildDir)) {
    throw "build dir not found: $BuildDir. Run build.bat first."
}
Write-Host "build dir: $BuildDir"

$exe = Join-Path $BuildDir "prism-server.exe"
if (-not (Test-Path $exe)) { throw "prism-server.exe missing in $BuildDir" }

# ---- read the PSK from the build's config (if not passed) -----------------
if (-not $Psk) {
    $pskFile = Join-Path $BuildDir ".psk.hex"
    if (Test-Path $pskFile) { $Psk = (Get-Content $pskFile -Raw).Trim() }
}
if (-not $Psk) {
    # Fall back to whatever the build printed in stdout. The builder
    # writes the PSK to .psk.hex; if that file is missing, the caller
    # must pass -Psk explicitly.
    throw "no PSK available; pass -Psk <hex> or ensure $BuildDir\.psk.hex exists"
}

# ---- launch detached -------------------------------------------------------
$args = @(
    "--api",$ApiAddr,
    "--dns",$DnsAddr,
    "--domain",$Domain,
    "--psk",$Psk,
    "--cert","$BuildDir\tls\server.crt",
    "--key", "$BuildDir\tls\server.key"
)

Get-Process -Name "prism-server" -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 200

$p = Start-Process -FilePath $exe -ArgumentList $args -WindowStyle Hidden -PassThru
Write-Host "Server PID: $($p.Id)"
