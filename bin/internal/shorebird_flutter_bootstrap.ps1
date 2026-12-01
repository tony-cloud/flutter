# Copyright 2026 The Open Shorebird Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Called by shared.bat before the snapshot path. Exit 3 selects the original
# bootstrap for a development or legacy installation.
param([switch]$DartOnly)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'shorebird_bootstrap.ps1')
try {
    $flutter = [IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($PSScriptRoot))
    $pins = Get-ShorebirdBootstrapDescription $PSScriptRoot
    if ($pins.Profile -ceq 'legacy') { exit 3 }
    if ([IO.Path]::GetFileName($flutter) -cne 'flutter') { throw 'Use the authenticated public Flutter SDK.' }
    Assert-ShorebirdInstallation ([IO.Path]::GetDirectoryName($flutter)) $pins
    exit 0
} catch {
    [Console]::Error.WriteLine("Shorebird bootstrap: $($_.Exception.Message)")
    exit 2
}
