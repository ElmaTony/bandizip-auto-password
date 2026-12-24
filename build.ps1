param([string]$ZigPath = $env:ZIG_EXE, [switch]$Tests, [string]$OutputDirectory='dist')
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
if (-not $ZigPath) {
    $zigCommand = Get-Command zig -ErrorAction SilentlyContinue
    if ($zigCommand) { $ZigPath = $zigCommand.Source }
    else { $ZigPath = Join-Path $root 'tools\.toolchain\zig-windows-x86_64-0.13.0\zig.exe' }
}
if (-not (Test-Path -LiteralPath $ZigPath)) { throw '未找到 Zig。请运行 tools\bootstrap-zig.ps1，或用 -ZigPath 指定 Zig 0.13.0。' }
$ZigPath = (Resolve-Path -LiteralPath $ZigPath).Path
$version = (& $ZigPath version).Trim()
if ($version -ne '0.13.0') { throw "当前构建固定使用 Zig 0.13.0，找到的是 $version。" }
$build = Join-Path $root 'build'
$dist = Join-Path $root $OutputDirectory
$runtime = Join-Path $build 'runtime'
New-Item -ItemType Directory -Path $runtime,$dist -Force | Out-Null
Push-Location $root
try {
    & $ZigPath cc -target x86_64-windows-gnu -march=x86_64 -O2 -c 'third_party/mbedtls/library/blowfish.c' '-Ithird_party/mbedtls/include' -o 'build/blowfish.o'
    if ($LASTEXITCODE -ne 0) { throw 'Blowfish 组件构建失败。' }
    $common = @('src/common.cpp','src/ark_compat.cpp','src/password_store.cpp','src/liquid_glass.cpp','src/password_dialog.cpp','src/reporting.cpp','src/recycle.cpp','build/blowfish.o')
    $flags = @('-target','x86_64-windows-gnu','-march=x86_64','-std=c++17','-O2','-g0','-s','-DNDEBUG','-static','-Ibuild','-Ithird_party/mbedtls/include','-DUNICODE','-D_UNICODE','-U_WIN32_WINNT','-D_WIN32_WINNT=0x0A00','-DWINVER=0x0A00')
    $libraries = @('-ladvapi32','-luser32','-lgdi32','-lgdiplus','-ldwmapi','-lmsimg32','-limm32','-lcomctl32','-lshell32','-lole32','-luuid','-lversion','-lbcrypt','-lwintrust','-lcrypt32')
    Push-Location (Join-Path $root 'src')
    try {
        & $ZigPath rc /fo '../build/proxy.res' 'proxy.rc'
        if ($LASTEXITCODE -ne 0) { throw '扩展代理资源构建失败。' }
        & $ZigPath rc /fo '../build/manager.res' 'manager.rc'
        if ($LASTEXITCODE -ne 0) { throw '管理器资源构建失败。' }
    } finally { Pop-Location }
    & $ZigPath c++ @flags -shared 'src/proxy.cpp' @common 'build/proxy.res' @libraries -o (Join-Path $runtime 'ark.x64.dll')
    if ($LASTEXITCODE -ne 0) { throw '扩展 DLL 构建失败。' }
    $proxyHash = (Get-FileHash -LiteralPath (Join-Path $runtime 'ark.x64.dll') -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText((Join-Path $build 'package_identity.hpp'), ("#pragma once`ninline constexpr char PackageSha256[]=`"" + $proxyHash + "`";`n"), [Text.UTF8Encoding]::new($false))
    & $ZigPath c++ @flags -municode '-Wl,/subsystem:windows' 'src/manager.cpp' 'src/installer.cpp' @common 'build/manager.res' @libraries -o (Join-Path $runtime 'BandizipAutoPassword.exe')
    if ($LASTEXITCODE -ne 0) { throw '管理器构建失败。' }
    if ($Tests) {
        & $ZigPath c++ @flags -municode '-Isrc' 'tests/unit_tests.cpp' 'src/installer.cpp' @common 'build/manager.res' @libraries -o 'build/unit_tests.exe'
        if ($LASTEXITCODE -ne 0) { throw '单元测试构建失败。' }
        & (Join-Path $root 'build/unit_tests.exe')
        if ($LASTEXITCODE -ne 0) { throw '单元测试失败。' }
        & $ZigPath c++ @flags -municode '-Isrc' 'tests/core_tests.cpp' @common 'build/manager.res' @libraries -o 'build/core_tests.exe'
        if ($LASTEXITCODE -ne 0) { throw '核心流程测试构建失败。' }
        & (Join-Path $root 'build/core_tests.exe')
        if ($LASTEXITCODE -ne 0) { throw '核心流程测试失败。' }
    }
    foreach ($name in @('ark.x64.dll','BandizipAutoPassword.exe')) {
        Copy-Item -LiteralPath (Join-Path $runtime $name) -Destination (Join-Path $dist $name) -Force
    }
    foreach ($name in @('README.md','THIRD_PARTY_NOTICES.txt','LICENSE','docs/AUDIT.md','assets/manager.png')) {
        $destination = Join-Path $dist $name
        New-Item -ItemType Directory -Path (Split-Path -Parent $destination) -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $root $name) -Destination $destination -Force
    }
    Copy-Item -LiteralPath (Join-Path $root 'third_party/mbedtls/LICENSE') -Destination (Join-Path $dist 'MbedTLS-LICENSE.txt') -Force
    Write-Output "构建完成：$dist"
} finally { Pop-Location }
