$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$InstalledCli = "$env:ProgramFiles\WinRubilnik\winrubilnik-cli.exe"
$LocalCli = Join-Path $Root "build\winrubilnik-cli.exe"
$CliExe = if (Test-Path $InstalledCli) { $InstalledCli } else { $LocalCli }

if (-not (Test-Path $CliExe)) {
    throw "Не найден winrubilnik-cli.exe для удаления."
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "🔐 Запрос прав администратора (UAC) для удаления WinRubilnik..."
    $proc = Start-Process -FilePath $CliExe -ArgumentList "--uninstall" -Verb RunAs -Wait -PassThru
    exit $proc.ExitCode
}

& $CliExe --uninstall
exit $LASTEXITCODE
