# Build a sideloadable Android APK (release, arm64) from apps/mobile.
#   powershell -File deploy/scripts/build-android.ps1 [-JavaHome C:\Java\jdk-17.0.21+9] [-AndroidHome <sdk>] [-AllAbis]
# Needs JDK 17 (Gradle rejects newer Java such as Android Studio's bundled 25) and the Android SDK.
# The APK is signed with the debug key (fine for installing on your own phone, not for Play Store).
param(
  [string]$JavaHome = $(if ($env:JAVA_HOME) { $env:JAVA_HOME } else { 'C:\Java\jdk-17.0.21+9' }),
  [string]$AndroidHome = $(if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { Join-Path $env:LOCALAPPDATA 'Android\Sdk' }),
  [switch]$AllAbis
)
$ErrorActionPreference = 'Stop'
$env:JAVA_HOME = $JavaHome
$env:ANDROID_HOME = $AndroidHome
$env:PATH = "$JavaHome\bin;$env:PATH"
$mobile = Join-Path $PSScriptRoot '..\..\apps\mobile' | Resolve-Path
Set-Location $mobile
if (-not (Test-Path node_modules)) { npm install --no-audit --no-fund }
$env:CI = '1'
npx expo prebuild --platform android --no-install --clean
Set-Content -Path android\local.properties -Value ('sdk.dir=' + ($AndroidHome -replace '\', '/'))
Set-Location android
$abis = if ($AllAbis) { 'armeabi-v7a,arm64-v8a,x86,x86_64' } else { 'arm64-v8a' }
.\gradlew.bat assembleRelease --no-daemon "-PreactNativeArchitectures=$abis"
$apk = Join-Path $mobile 'android\app\build\outputs\apk\release\app-release.apk'
Write-Host "APK: $apk"
