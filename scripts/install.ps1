$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$CliExe = Join-Path $Root "build\winrubilnik-cli.exe"

if (-not (Test-Path $CliExe)) {
    & (Join-Path $PSScriptRoot "build.ps1")
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "🔐 Запрос прав администратора (UAC) для установки WinRubilnikService..."
    $proc = Start-Process -FilePath $CliExe -ArgumentList "--install" -Verb RunAs -Wait -PassThru
    exit $proc.ExitCode
}

& $CliExe --install
exit $LASTEXITCODE
