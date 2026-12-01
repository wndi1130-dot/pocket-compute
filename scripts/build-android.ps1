# Cross-compile pocket-compute (`pcompute`) for non-root Android ARM64 (Termux / API 33+)
param(
    [int]$ApiLevel = 33,
    [string]$NdkPath = ""
)
$ErrorActionPreference = "Stop"

if (-not $NdkPath) {
    if ($env:ANDROID_NDK_HOME -and (Test-Path $env:ANDROID_NDK_HOME)) {
        $NdkPath = $env:ANDROID_NDK_HOME
    } else {
        $sdkNdk = Join-Path $env:LOCALAPPDATA "Android\Sdk\ndk"
        if (Test-Path $sdkNdk) {
            $latest = Get-ChildItem -LiteralPath $sdkNdk -Directory | Sort-Object Name -Descending | Select-Object -First 1
            if ($latest) { $NdkPath = $latest.FullName }
        }
    }
}
if (-not $NdkPath -or -not (Test-Path $NdkPath)) {
    throw "Android NDK not found. Pass -NdkPath or set ANDROID_NDK_HOME."
}

$linker = Join-Path $NdkPath "toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android${ApiLevel}-clang.cmd"
if (-not (Test-Path $linker)) {
    throw "NDK linker not found at $linker"
}

$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = $linker
Write-Output "Building aarch64-linux-android using $linker ..."
cargo build --release --target aarch64-linux-android
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Output "BUILD OK"
