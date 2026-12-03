# Copyright 2026 The Open Shorebird Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# The CLI ships the same helper in its trusted bin/internal directory.
function Get-ShorebirdBootstrapHost {
    $machine = $env:PROCESSOR_ARCHITEW6432
    if (!$machine) { $machine = $env:PROCESSOR_ARCHITECTURE }
    switch ($machine) {
        AMD64 { return 'windows-x64' }
        ARM64 { return 'windows-arm64' }
        default { throw 'Unsupported SDK host.' }
    }
}

function Assert-ShorebirdBootstrapValue([string]$Name, [string]$Expected) {
    $actual = [Environment]::GetEnvironmentVariable($Name)
    if ($null -ne $actual -and $actual -cne $Expected) {
        throw "$Name disagrees with the installed distribution."
    }
}

function Get-ShorebirdBootstrapBase([string]$Value, [switch]$Loopback) {
    $value = $Value.TrimEnd('/')
    if ($value -cmatch '/releases/latest(/|$)|[?#@]' -or (
        $value -cnotmatch '^https://[^/\s]+(/[^\s]*)?$' -and
        (!$Loopback -or $value -cnotmatch '^http://(localhost|127\.0\.0\.1|\[::1\])(:[0-9]+)?(/[^\s]*)?$'))) {
        throw 'The SDK store must use immutable HTTPS or explicit loopback HTTP.'
    }
    return $value
}

function Get-ShorebirdBootstrapDescription([string]$Internal) {
    $Internal = Get-ShorebirdLongPath $Internal
    $descriptor = [IO.Path]::Combine($Internal, 'toolchain_security.json')
    $lock = [IO.Path]::Combine($Internal, 'shorebird_dart_sdk.pins')
    if ([IO.File]::Exists($lock) -and [IO.File]::ReadAllText($lock) -cmatch '(?m)^\s*contract_version\s+3(?:\s|$)') {
        throw 'SDK lock v3 requires the protected native Darwin arm64 P4 scope.'
    }
    $profile = 'legacy'
    if ([IO.File]::Exists($descriptor)) {
        $text = [IO.File]::ReadAllText($descriptor)
        $description = ConvertFrom-Json -InputObject $text
        $keys = @([regex]::Matches($text, '"([a-z_]+)"\s*:') | ForEach-Object { $_.Groups[1].Value })
        $allowed = @('schema', 'contract_version', 'security_profile', 'toolchain_id', 'development_exceptions',
            'min_delegations_version', 'release_root', 'diversification_profile_id')
        if (!$text.TrimStart().StartsWith('{') -or !$text.TrimEnd().EndsWith('}') -or
            @($description.PSObject.Properties.Name | Where-Object { $_ -cnotin $allowed }).Count -or
            $keys.Count -ne @($keys | Sort-Object -CaseSensitive -Unique).Count -or
            ($description.contract_version -isnot [int] -and $description.contract_version -isnot [long]) -or
            $description.schema -cne 'open-shorebird.toolchain-security' -or
            $description.development_exceptions -isnot [bool] -or $description.security_profile -isnot [string]) {
            throw 'Invalid installed toolchain descriptor.'
        }
        $profile = $description.security_profile
    }
    if ($profile -ceq 'legacy') {
        if ([IO.File]::Exists([IO.Path]::Combine($Internal, 'shorebird_install.tsv')) -or
            ($env:SHOREBIRD_SECURITY_PROFILE -and $env:SHOREBIRD_SECURITY_PROFILE -cne 'legacy') -or
            ([IO.File]::Exists($lock) -and [IO.File]::ReadAllText($lock) -cmatch '(?m)^\s*contract_version\s+2(?:\s|$)')) {
            throw 'A hardened SDK requires an installed hardened toolchain descriptor.'
        }
        return @{ Profile = $profile }
    }
    $lineage = 'none'
    if ($profile -ceq 'hardened') {
        if ($description.contract_version -ne 2 -or 'diversification_profile_id' -cin $keys) {
            throw 'Invalid canonical toolchain descriptor.'
        }
    } elseif ($profile -ceq 'hardened-diversified') {
        $lineage = $description.diversification_profile_id
        if ($description.contract_version -ne 3 -or $lineage -cnotmatch '^sha256:[0-9a-f]{64}$') {
            throw 'Invalid diversified toolchain descriptor.'
        }
    } else {
        throw 'Unknown installed security profile.'
    }
    if ($description.toolchain_id -cnotmatch '^sha256:[0-9a-f]{64}$' -or
        $description.release_root -cnotmatch '^[A-Za-z0-9+/]+={0,2}$' -or
        ($description.min_delegations_version -isnot [int] -and $description.min_delegations_version -isnot [long]) -or
        $description.min_delegations_version -lt 1) {
        throw 'Invalid installed toolchain identity or release root.'
    }
    Assert-ShorebirdBootstrapValue SHOREBIRD_SECURITY_PROFILE $profile
    Assert-ShorebirdBootstrapValue SHOREBIRD_TOOLCHAIN_ID $description.toolchain_id
    $assertedLineage = if ($lineage -ceq 'none') { '' } else { $lineage }
    Assert-ShorebirdBootstrapValue SHOREBIRD_DIVERSIFICATION_PROFILE_ID $assertedLineage
    Assert-ShorebirdBootstrapValue SHOREBIRD_RELEASE_ROOT $description.release_root
    Assert-ShorebirdBootstrapValue SHOREBIRD_RELEASE_MIN_DELEGATIONS_VERSION $description.min_delegations_version
    if (($env:SHOREBIRD_ORIGIN_MODE -and $env:SHOREBIRD_ORIGIN_MODE -cne 'split') -or
        $env:SHOREBIRD_DOWNLOAD_URL -or $env:SHOREBIRD_FLUTTER_STORAGE_BASE_URL -or
        ([string]$env:FLUTTER_STORAGE_BASE_URL).TrimEnd('/') -ceq 'http://localhost:8080/download.flutter.io') {
        throw 'The installed toolchain requires split artifact origins.'
    }

    $sdkHost = Get-ShorebirdBootstrapHost
    $zip = "dart-sdk-$sdkHost.zip"
    $fields = @{}
    $assets = @{}
    $permitted = @('schema', 'contract_version', 'engine_revision', 'upstream_engine_revision',
        'dart_sdk_revision', 'security_profile', 'toolchain_id', 'diversification_profile_id', 'catalog_sha256', 'base_url')
    foreach ($line in [IO.File]::ReadAllLines($lock)) {
        if (!$line -or $line.StartsWith('#')) { continue }
        $row = $line.Trim() -split '\s+'
        if ($row[0] -ceq 'asset') {
            $archiveSize = 0L
            $membersSize = 0L
            if ($row.Count -ne 6 -or $row[1] -cnotmatch '^dart-sdk-(darwin|linux|windows)-(arm64|x64)\.zip$' -or
                $row[2] -cnotmatch '^[0-9a-f]{64}$' -or $row[4] -cnotmatch '^[0-9a-f]{64}$' -or
                $row[3] -cnotmatch '^[1-9][0-9]*$' -or $row[5] -cnotmatch '^[1-9][0-9]*$' -or
                ![long]::TryParse($row[3], [ref]$archiveSize) -or ![long]::TryParse($row[5], [ref]$membersSize) -or
                $assets.ContainsKey($row[1])) {
                throw 'Malformed or duplicate SDK asset pin.'
            }
            $assets[$row[1]] = @{ ArchiveSha = $row[2]; ArchiveSize = $archiveSize; IndexSha = $row[4]; IndexSize = $membersSize }
            continue
        }
        if ($row.Count -ne 2 -or $row[0] -cnotin $permitted -or $fields.ContainsKey($row[0])) {
            throw 'Malformed, unknown or duplicate SDK lock field.'
        }
        $fields[$row[0]] = $row[1]
    }
    if ($fields.schema -cne 'open-shorebird.dart-sdk-lock' -or $fields.contract_version -cne '2' -or
        $fields.security_profile -cne $profile -or $fields.toolchain_id -cne $description.toolchain_id -or
        $fields.diversification_profile_id -cne $lineage -or $fields.catalog_sha256 -cnotmatch '^[0-9a-f]{64}$' -or
        $fields.engine_revision -cnotmatch '^[0-9a-f]{40}$' -or $fields.upstream_engine_revision -cnotmatch '^[0-9a-f]{40}$' -or
        $fields.dart_sdk_revision -cnotmatch '^[0-9a-f]{40}$') {
        throw 'SDK lock v2 disagrees with the installed toolchain descriptor.'
    }
    if ($assets.Count -ne 6) { throw 'SDK lock v2 requires all six host pins.' }
    if (!$assets.ContainsKey($zip)) { throw "No installed SDK asset pin for $sdkHost." }
    $pins = $assets[$zip]
    Assert-ShorebirdBootstrapValue SHOREBIRD_DART_SDK_SHA256 $pins.ArchiveSha
    if ($fields.base_url) { $pins.Flat = Get-ShorebirdBootstrapBase $fields.base_url }
    $pins.Internal = $Internal
    $pins.Profile = $profile
    $pins.ToolchainId = $fields.toolchain_id
    $pins.Id = $fields.toolchain_id.Substring(7)
    $pins.Engine = $fields.engine_revision
    $pins.Dart = $fields.dart_sdk_revision
    $pins.Host = $sdkHost
    $pins.Zip = $zip
    return $pins
}


function Get-ShorebirdLongPath([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    if ([IO.Path]::DirectorySeparatorChar -ne '\' -or $full.StartsWith('\\?\')) { return $full }
    if ($full.StartsWith('\\')) { return '\\?\UNC\' + $full.Substring(2) }
    return '\\?\' + $full
}

function Get-ShorebirdMemberHash([IO.Stream]$Stream) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Stream)).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Assert-ShorebirdInstallation([string]$Root, $Pins) {
    $root = Get-ShorebirdLongPath $Root
    if ([IO.Path]::GetFileName($root) -cne $Pins.Host -or
        [IO.Path]::GetFileName([IO.Path]::GetDirectoryName($root)) -cne $Pins.Id) {
        throw 'Select the authenticated toolchain installation for this host.'
    }
    $marker = Get-ShorebirdLongPath ([IO.Path]::Combine($Pins.Internal, 'shorebird_install.tsv'))
    if ([IO.File]::ReadAllText($marker) -cne "$($Pins.ToolchainId)`t$($Pins.Host)`n") {
        throw 'Select the authenticated toolchain installation for this host.'
    }
    $mutable = @('bin/cache', 'flutter/bin/cache/artifacts', 'flutter/bin/cache/downloads', 'flutter/bin/cache/shorebird')
    $manifest = '.shorebird-install/members.tsv'
    $separator = [IO.Path]::DirectorySeparatorChar
    $manifestFile = [IO.Path]::Combine($root, $manifest.Replace('/', $separator))
    if (([IO.File]::GetAttributes($manifestFile) -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Missing protected member manifest.'
    }

    $expected = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $directories = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $previous = ''
    foreach ($row in [IO.File]::ReadLines($manifestFile)) {
        if ($row -cnotmatch '^([FLX])\t(0|[1-9][0-9]*)\t([a-f0-9]{64})\t([ -~]+)$') {
            throw 'Invalid protected member record.'
        }
        $name = $Matches[4]
        if ([StringComparer]::Ordinal.Compare($name, $previous) -le 0 -or $name -cmatch '\\|^/|//|(^|/)\.\.?(/|$)') {
            throw "Invalid protected member path $name."
        }
        $expected.Add($name, @{ Kind = $Matches[1]; Size = [long]$Matches[2]; Sha = $Matches[3] })
        $previous = $name
        while ($name.Contains('/')) {
            $name = $name.Substring(0, $name.LastIndexOf('/'))
            [void]$directories.Add($name)
        }
    }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $pending = [Collections.Generic.Stack[string]]::new()
    $pending.Push('')
    while ($pending.Count) {
        $parent = $pending.Pop()
        foreach ($member in [IO.Directory]::EnumerateFileSystemEntries([IO.Path]::Combine($root, $parent.Replace('/', $separator)))) {
            $name = $member.Substring($root.Length + 1).Replace('\', '/')
            $attributes = [IO.File]::GetAttributes($member)
            $link = ($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
            $dir = ($attributes -band [IO.FileAttributes]::Directory) -ne 0
            if ($name -cin $mutable) {
                if (!$dir -or $link) { throw "Invalid writable destination $name." }
                [void]$seen.Add($name)
                continue
            }
            if ($name -ceq $manifest) { continue }
            if ($dir -and !$link) {
                if (!$directories.Contains($name)) { throw "Unexpected installed directory $name." }
                $pending.Push($name)
                continue
            }
            $row = $expected[$name]
            if (!$row) { throw "Unexpected installed member $name." }
            if ($row.Kind -ceq 'L') {
                if (!$link) { throw "Expected an installed link at $name." }
                $item = Get-Item -LiteralPath $member -Force
                if ($item.LinkType -cne 'SymbolicLink') { throw "Unexpected installed link kind at $name." }
                $target = ([string]$item.Target).Replace('\', '/')
                $text = [Text.Encoding]::UTF8.GetBytes($target)
                $stream = [IO.MemoryStream]::new($text)
            } else {
                if ($link -or $dir) { throw "Incorrect installed member kind at $name." }
                $stream = [IO.File]::OpenRead($member)
            }
            try {
                if ($stream.Length -ne $row.Size -or (Get-ShorebirdMemberHash $stream) -cne $row.Sha) {
                    throw "Incorrect installed member bytes at $name."
                }
            } finally { $stream.Dispose() }
            [void]$seen.Add($name)
        }
    }
    if ($seen.Count -ne $expected.Count + $mutable.Count) { throw 'Missing installed members or writable destination.' }
}
