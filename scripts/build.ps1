param(
    [switch]$Clean
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$NativeBuild = Join-Path $Root "build-native"
$OutDir = Join-Path $Root "build"

if ($Clean) {
    Remove-Item -Recurse -Force $NativeBuild, $OutDir -ErrorAction SilentlyContinue
}

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vcvars = $null
$msbuild = $null

$candidates = @(
    "${env:ProgramFiles(x86)}\Microsoft Visual Studio\18\BuildTools",
    "${env:ProgramFiles}\Microsoft Visual Studio\18\Community",
    "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community",
    "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\BuildTools"
)

foreach ($c in $candidates) {
    if (-not $vcvars -and (Test-Path "$c\VC\Auxiliary\Build\vcvars64.bat")) {
        $vcvars = "$c\VC\Auxiliary\Build\vcvars64.bat"
    }
    if (-not $msbuild -and (Test-Path "$c\MSBuild\Current\Bin\MSBuild.exe")) {
        $msbuild = "$c\MSBuild\Current\Bin\MSBuild.exe"
    }
}

if (-not $vcvars -or -not $msbuild) {
    throw "Не найдены Visual Studio Build Tools (vcvars64.bat / MSBuild.exe)."
}

Write-Host "🔨 Сборка нативных компонентов (WinRubilnikCore, winrubilnik-daemon, winrubilnik-cli, winrubilnik-tests)..."
$compilerFlag = ""
if (Get-Command clang-cl -ErrorAction SilentlyContinue) {
    $compilerFlag = "-DCMAKE_CXX_COMPILER=clang-cl"
}

$cmdLine = "call `"$vcvars`" >nul && cmake -S `"$Root`" -B `"$NativeBuild`" -G `"NMake Makefiles`" -DCMAKE_BUILD_TYPE=Release $compilerFlag && cmake --build `"$NativeBuild`""
cmd /c $cmdLine
if ($LASTEXITCODE -ne 0) { throw "Ошибка сборки нативных модулей." }

Write-Host "🪟 Сборка WPF-приложения (WinRubilnik.exe)..."
& $msbuild "$Root\src\RubilnikApp\RubilnikApp.csproj" /p:Configuration=Release /p:Platform=x64 /v:minimal
if ($LASTEXITCODE -ne 0) { throw "Ошибка сборки WinRubilnik.exe." }

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Copy-Item "$NativeBuild\winrubilnik-daemon.exe" "$OutDir\winrubilnik-daemon.exe" -Force
Copy-Item "$NativeBuild\winrubilnik-cli.exe" "$OutDir\winrubilnik-cli.exe" -Force
Copy-Item "$NativeBuild\winrubilnik-tests.exe" "$OutDir\winrubilnik-tests.exe" -Force
Copy-Item "$Root\src\RubilnikApp\bin\Release\WinRubilnik.exe" "$OutDir\WinRubilnik.exe" -Force

Write-Host "✅ Сборка завершена: $OutDir"
