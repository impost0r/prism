# upload_all_modules.ps1 — push every built module .dll to the teamserver.
#
# Usage:
#   .\upload_all_modules.ps1 -BuildDir C:\Users\user\Desktop\prism\.build\16112
#   .\upload_all_modules.ps1                                  # auto-picks latest .build\
#   .\upload_all_modules.ps1 -Server https://1.2.3.4:8443
#
# Requires:  curl.exe on PATH (Windows 10+ ships it)
#            login.json next to this script: {"username":"operator","password":"..."}
#
# Side effects:
#   - $BuildDir\modules\**\*.dll are POSTed to /api/modules/upload
#   - on success the teamserver returns 201; the module is held in its
#     in-memory store and served to the implant on demand

[CmdletBinding()]
param(
    [string]$BuildDir  = "",
    [string]$Server    = "https://127.0.0.1:8443",
    [string]$LoginJson = ""   # defaults to scriptdir\login.json
)

$ErrorActionPreference = 'Stop'

# ---- resolve build dir -----------------------------------------------------
if (-not $BuildDir) {
    $buildsRoot = Join-Path $PSScriptRoot "..\..\..\..\..\prism\.build"
    if (Test-Path $buildsRoot) {
        $BuildDir = Get-ChildItem -Directory -Path $buildsRoot -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
    }
}
if (-not $BuildDir -or -not (Test-Path $BuildDir)) {
    throw "build dir not found; pass -BuildDir C:\...\prism\.build\<pid>"
}
Write-Host "build dir: $BuildDir"

# ---- resolve login.json ----------------------------------------------------
if (-not $LoginJson) { $LoginJson = Join-Path $PSScriptRoot "login.json" }
if (-not (Test-Path $LoginJson)) { throw "login.json not found at $LoginJson" }

# ---- auth ------------------------------------------------------------------
# Capture curl output directly to a string (not a file) to avoid any
# PowerShell <-> file encoding/redirect quirks.
$loginResp = & curl.exe -k -s -X POST "$Server/api/auth/login" `
    -H "Content-Type: application/json" `
    --data-binary "@$LoginJson"
Write-Host "login resp: $loginResp"

# Response is a 1-element array (login route returns [{token,username}]).
# ConvertFrom-Json on a single object also works because PowerShell
# enumerates the first property as [0], but be explicit.
$loginObj = $loginResp | ConvertFrom-Json
$tok = $loginObj[0].token
if (-not $tok) { throw "auth failed (no token in: $loginResp)" }
Write-Host "auth ok, token len: $($tok.Length)"

# ---- upload every dll under build/modules ---------------------------------
$dlls = Get-ChildItem -Path "$BuildDir\modules" -Recurse -Filter "*.dll" |
         Sort-Object FullName
Write-Host "Found $($dlls.Count) modules"

$ok = 0; $fail = 0
foreach ($dll in $dlls) {
    $rel      = $dll.FullName.Substring("$BuildDir\modules\".Length)
    $parts    = $rel.Split('\')
    $category = $parts[0]
    $name     = $parts[1]

    $url = "$Server/api/modules/upload?name=$name&category=$category"

    # Capture HTTP status code via curl's -w (suppressed body via -o NUL).
    $codeFile = [System.IO.Path]::GetTempFileName()
    & curl.exe -k -s -o "NUL" -w "%{http_code}" `
        -X POST $url `
        --data-binary "@$($dll.FullName)" `
        -H "Authorization: Bearer $tok" `
        -H "Content-Type: application/octet-stream" `
        > $codeFile
    $code = (Get-Content $codeFile -Raw).Trim()
    Remove-Item $codeFile -Force

    if ($code -eq "201") {
        Write-Host "  [+] $category/$name"
        $ok++
    } else {
        Write-Host "  [!] $category/$name HTTP $code"
        $fail++
    }
}

Write-Host ""
Write-Host "Uploaded: $ok  Failed: $fail"
if ($fail -gt 0) { exit 1 }
