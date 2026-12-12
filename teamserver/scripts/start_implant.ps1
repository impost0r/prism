# start_implant.ps1 — launch the implant headlessly on the local box.
#
# Usage:
#   .\start_implant.ps1
#   .\start_implant.ps1 -BuildDir C:\...\prism\.build\16112
#   .\start_implant.ps1 -ExePath C:\path\to\implant.vxlang.exe
#
# The implant checks in within `default sleep + jitter` seconds of being
# launched. Watch the teamserver logs /api/agents to see it appear.

[CmdletBinding()]
param(
    [string]$BuildDir = "",
    [string]$ExePath  = ""   # override the auto-picked implant.vxlang.exe
)

$ErrorActionPreference = 'Stop'

# ---- resolve build dir -----------------------------------------------------
# Flat layout: <prism>\build\ (no numbered subfolders).
if (-not $BuildDir) {
    $BuildDir = Join-Path $PSScriptRoot "..\..\build"
}
if (-not (Test-Path $BuildDir)) {
    throw "build dir not found: $BuildDir. Run build.bat first."
}

if (-not $ExePath) {
    $ExePath = Join-Path $BuildDir "implant.vxlang.exe"
    if (-not (Test-Path $ExePath)) {
        $ExePath = Join-Path $BuildDir "implant.exe"
    }
}
if (-not (Test-Path $ExePath)) {
    throw "implant not found; build it first or pass -ExePath"
}

# ---- launch ---------------------------------------------------------------
# WindowStyle Hidden keeps the implant from flashing a console window when
# the operator double-clicks it from explorer.exe. WINDOWS subsystem in
# the EXE ensures no console attaches regardless.
$p = Start-Process -FilePath $ExePath -WindowStyle Hidden -PassThru
Write-Host "Implant PID: $($p.Id)"
