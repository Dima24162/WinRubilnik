$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$TestExe = Join-Path $Root "build\winrubilnik-tests.exe"

if (-not (Test-Path $TestExe)) {
    & (Join-Path $PSScriptRoot "build.ps1")
}

& $TestExe
exit $LASTEXITCODE
