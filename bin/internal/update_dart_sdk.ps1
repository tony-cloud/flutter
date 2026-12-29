# Copyright 2014 The Flutter Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.


# ---------------------------------- NOTE ---------------------------------- #
#
# Please keep the logic in this file consistent with the logic in the
# `update_dart_sdk.sh` script in the same directory to ensure that Flutter
# continues to work across all platforms!
#
# -------------------------------------------------------------------------- #

$ErrorActionPreference = "Stop"

$progName = Split-Path -parent $MyInvocation.MyCommand.Definition
$flutterRoot = (Get-Item $progName).parent.parent.FullName

$cachePath = "$flutterRoot\bin\cache"
$dartSdkPath = "$cachePath\dart-sdk"
$dartSdkLicense = "$cachePath\LICENSE.dart_sdk_archive.md"
$engineStamp = "$cachePath\engine-dart-sdk.stamp"
# Direct SDK updates also use the installed hardened pins.
. "$flutterRoot\bin\internal\shorebird_bootstrap.ps1"
$pins = Get-ShorebirdBootstrapDescription $PSScriptRoot
if ($pins.Profile -cne 'legacy') {
    Assert-ShorebirdInstallation ([IO.Path]::GetDirectoryName($flutterRoot)) $pins
    return
}

$engineVersion = (Get-Content "$flutterRoot\bin\cache\engine.stamp")
$engineRealm = (Get-Content "$flutterRoot\bin\cache\engine.realm")

$oldDartSdkPrefix = "dart-sdk.old"

# Make sure that PowerShell has expected version.
$psMajorVersionRequired = 5
$psMajorVersionLocal = $PSVersionTable.PSVersion.Major
if ($psMajorVersionLocal -lt $psMajorVersionRequired) {
    Write-Host "Flutter requires PowerShell $psMajorVersionRequired.0 or newer."
    Write-Host "Current version is $psMajorVersionLocal."
    # Use exit code 2 to signal that shared.bat should exit immediately instead of retrying.
    exit 2
}

# Open Shorebird: verified custom Dart SDK resolution (shorebird_dart_sdk.ps1).
. "$flutterRoot\bin\internal\shorebird_dart_sdk.ps1"

if (-not (Test-ShorebirdDartSdkNeedsUpdate)) {
    return
}

# It's important to use the native Dart SDK as the default target architecture
# for Flutter Windows builds depend on the Dart executable's architecture.
$dartZipNameX64 = "dart-sdk-windows-x64.zip"
$dartZipNameArm64 = "dart-sdk-windows-arm64.zip"
$dartZipNames = @($dartZipNameX64)
if ($env:FLUTTER_HOST_ARCH -eq "arm64") {
    $dartZipNames = @($dartZipNameArm64)
} elseif ($env:FLUTTER_HOST_ARCH -ne "x64" -and $env:PROCESSOR_ARCHITECTURE -eq "ARM64") {
    $dartZipNames = @($dartZipNameArm64, $dartZipNameX64)
}
# Open Shorebird: the SDK is patched, so it never comes from
# FLUTTER_STORAGE_BASE_URL's official origin. Exits with the precise reason
# when no verified archive is available.
$dartSdk = Resolve-ShorebirdDartSdk $dartZipNames
$dartZipName = $dartSdk.Zip

$dartSdkPathTemp = "$cachePath\dart-sdk.tmp"
if (Test-Path $dartSdkPathTemp) {
    Remove-Item $dartSdkPathTemp -Recurse -Force
}
New-Item $dartSdkPathTemp -force -type directory | Out-Null
# Content-addressed, so a verified archive left here (or pre-seeded for
# offline use) is reused without network access; verified before expansion.
$dartSdkZip = "$cachePath\$dartZipName"
if ($dartSdk.Pin) {
    $dartSdkZip = "$cachePath\$(($dartSdk.Pin -split ' ')[0])-$dartZipName"
}
Get-ShorebirdDartSdkArchive $dartSdk $dartSdkZip

If (Get-Command 7z -errorAction SilentlyContinue) {
    Write-Host "Expanding downloaded archive with 7z..."
    # The built-in unzippers are painfully slow. Use 7-Zip, if available.
    & 7z x $dartSdkZip "-o$dartSdkPathTemp" -bd | Out-Null
} ElseIf (Get-Command 7za -errorAction SilentlyContinue) {
    Write-Host "Expanding downloaded archive with 7za..."
    # Use 7-Zip's standalone version 7za.exe, if available.
    & 7za x $dartSdkZip "-o$dartSdkPathTemp" -bd | Out-Null
} ElseIf (Get-Command Microsoft.PowerShell.Archive\Expand-Archive -errorAction SilentlyContinue) {
    Write-Host "Expanding downloaded archive with PowerShell..."
    # Use PowerShell's built-in unzipper, if available (requires PowerShell 5+).
    $global:ProgressPreference='SilentlyContinue'
    Microsoft.PowerShell.Archive\Expand-Archive $dartSdkZip -DestinationPath $dartSdkPathTemp
} Else {
    Write-Host "Expanding downloaded archive with Windows..."
    # As last resort: fall back to the Windows GUI.
    $shell = New-Object -com shell.application
    $zip = $shell.NameSpace($dartSdkZip)
    foreach($item in $zip.items()) {
        $shell.Namespace($dartSdkPathTemp).copyhere($item)
    }
}

Remove-Item $dartSdkZip

if (-not (Test-Path "$dartSdkPathTemp\dart-sdk")) {
    Remove-Item $dartSdkPathTemp -Recurse -Force -ErrorAction SilentlyContinue
    Write-Error "Dart SDK extraction failed: '$dartSdkPathTemp\dart-sdk' not found."
    exit 1
}

# Move old SDK to a new location instead of deleting it in case it is still in use (e.g. by IntelliJ).
if ((Test-Path $dartSdkPath) -or (Test-Path $dartSdkLicense)) {
    $oldDartSdkSuffix = 1
    while (Test-Path "$cachePath\$oldDartSdkPrefix$oldDartSdkSuffix") { $oldDartSdkSuffix++ }

    if (Test-Path $dartSdkPath) {
        Rename-Item $dartSdkPath "$oldDartSdkPrefix$oldDartSdkSuffix" -ErrorAction Stop
    }

    if (Test-Path $dartSdkLicense) {
        Rename-Item $dartSdkLicense "$oldDartSdkPrefix$oldDartSdkSuffix.LICENSE.md" -ErrorAction Stop
    }
}

# The unzip might have extracted LICENSE.dart_sdk_archive.md to the temp dir
$tempLicense = "$dartSdkPathTemp\LICENSE.dart_sdk_archive.md"
if (Test-Path $tempLicense) {
    if (Test-Path $dartSdkLicense) {
        Remove-Item $dartSdkLicense -Force -ErrorAction Stop
    }
    Move-Item $tempLicense $dartSdkLicense -ErrorAction Stop
}

# Move the extracted SDK to the final location
try {
    Move-Item "$dartSdkPathTemp\dart-sdk" $dartSdkPath -ErrorAction Stop
} finally {
    Remove-Item $dartSdkPathTemp -Recurse -Force -ErrorAction SilentlyContinue
}
$engineVersion | Out-File $engineStamp -Encoding ASCII

$dartSdk.Identity | Out-File $shorebirdDartSdkIdentity -Encoding ASCII

# Try to delete all old SDKs and license files.
Get-ChildItem -Path $cachePath | Where {$_.BaseName.StartsWith($oldDartSdkPrefix)} | Remove-Item -Recurse -ErrorAction SilentlyContinue
