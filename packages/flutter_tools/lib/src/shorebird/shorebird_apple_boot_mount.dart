// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:ffi' show Abi;

import 'package:path/path.dart' as p;

import '../base/file_system.dart';
import '../base/io.dart';

const _bootMountProbe = r'''
sub read_boot_mount {
    my ($path) = @_;
    my $buffer = "\0" x 2168;
    CORE::syscall(345, $path, $buffer) == 0 or die "Cannot inspect Apple mount\n";
    my ($owner, $flags, $extended) = map { unpack("L", substr($buffer, $_, 4)) } (56, 64, 2136);
    substr($buffer, 72, 5) eq "apfs\0" && $owner == 0 &&
        ($flags & 0x1000) && !($flags & 0x200000) or die "Invalid Apple mount\n";
    return [substr($buffer, 48, 8), $flags, $extended];
}

sub boot_mounts {
    $^O eq "darwin" && length(pack("J", 0)) == 8 or die "Unsupported Apple mount layout\n";
    my $system = read_boot_mount("/");
    my $data = read_boot_mount("/System/Volumes/Data");
    ($system->[1] & 0x4001) == 0x4001 && ($data->[2] & 1) && $system->[0] ne $data->[0]
        or die "Cannot identify the Apple boot mounts\n";
    return ($system->[0], $data->[0]);
}

sub require_boot_mount {
    my ($role, $path, $system, $data) = @_;
    ($role eq "D" || $role eq "A") && $path =~ m{\A(/[^\x00]*)\z}
        or die "Invalid Apple mount path\n";
    $path = $1;
    $path eq "/" || ($path !~ m{//|/\.\.?(?:/|\z)|/\z}) or die "Invalid Apple mount path\n";
    my @info = lstat($path);
    @info && (-d _ || ($role eq "D" && -f _)) or die "Invalid Apple mount object: $path\n";
    my $mount = read_boot_mount($path);
    ($mount->[0] eq $data && ($mount->[2] & 1)) ||
        ($role eq "A" && $mount->[0] eq $system && ($mount->[1] & 0x4001) == 0x4001)
        or die "Apple path is outside the boot Data volume: $path\n";
}

@ARGV && @ARGV % 2 == 0 or die "Missing Apple mount paths\n";
my @mounts = boot_mounts();
while (@ARGV) {
    require_boot_mount(shift @ARGV, shift @ARGV, @mounts);
}
''';

/// Checks filesystem authority before executing code from an Apple installation.
/// The Perl program belongs to the caller. Candidate paths are data arguments.
bool shorebirdAppleMountsValid(String root, Iterable<String> protectedPaths) {
  if (Abi.current() != Abi.macosArm64 ||
      !p.isAbsolute(root) ||
      root == p.separator ||
      root != p.normalize(root)) {
    return false;
  }
  final protected = <String>{root};
  for (final path in protectedPaths) {
    if (path != p.normalize(path) || (path != root && !p.isWithin(root, path))) {
      return false;
    }
    var current = path;
    while (protected.add(current)) {
      current = p.dirname(current);
    }
  }
  final outside = <String>{};
  String ancestor = p.dirname(root);
  while (outside.add(ancestor)) {
    ancestor = p.dirname(ancestor);
  }
  try {
    final ProcessResult result = Process.runSync('/usr/bin/env', <String>[
      '-i',
      'LC_ALL=C',
      '/usr/bin/perl',
      '-T',
      '-e',
      _bootMountProbe,
      '--',
      for (final String path in protected) ...<String>['D', path],
      for (final String path in outside) ...<String>['A', path],
    ], includeParentEnvironment: false);
    return result.exitCode == 0 && result.stdout == '';
  } on ProcessException {
    return false;
  }
}

/// A claim to the signed, read-only iOS deployment. It conveys no trust.
const shorebirdSignedIosLayout = 'shorebird-apple-signed-ios-v1';

const _signedIosIdentity = '__SHOREBIRD_SIGNED_IOS_IDENTITY__';
const _signedIosRequirement =
    'anchor apple generic and identifier "org.open-shorebird.signed-ios-cli" '
    'and certificate leaf[subject.OU] = "43FN6K7B4C" '
    'and certificate 1[field.1.2.840.113635.100.6.2.6] exists '
    'and certificate leaf[field.1.2.840.113635.100.6.1.13] exists '
    'and certificate leaf = H"$_signedIosIdentity"';

/// Recognize partial claims so a missing marker cannot select legacy policy.
bool shorebirdSignedIosClaimed(Directory root) {
  final FileSystem fs = root.fileSystem;
  final Directory metadata = root.childDirectory('.shorebird-install');
  if (RegExp(r'^[0-9A-F]{40}$').hasMatch(_signedIosIdentity) ||
      fs.typeSync(metadata.childFile('signed-ios.json').path, followLinks: false) !=
          FileSystemEntityType.notFound) {
    return true;
  }
  for (final file in <File>[
    metadata.childFile('cache-authority.json'),
    fs.file(fs.path.join(root.path, 'flutter', 'bin', 'cache', 'shorebird', 'layout')),
  ]) {
    if (file.existsSync() &&
        file.lengthSync() <= 1024 &&
        file.readAsStringSync().contains(shorebirdSignedIosLayout)) {
      return true;
    }
  }
  return false;
}

// Darwin statfs64. Check the current mount even on cache hits. The only
// permitted external link is the writable state directory, never a tool.
const _signedIosMountProbe = r'''
use strict;
use Cwd qw(abs_path);
my ($root, $cli, @paths) = @ARGV;
my ($mount) = $cli =~ m{\A(/.+)/shorebird\z} or die;
$> && $< == $> && abs_path($root) eq $root && abs_path($cli) eq $cli or die;
my $buffer = "\0" x 2168;
CORE::syscall(345, $mount, $buffer) == 0 or die;
my $flags = unpack("L", substr($buffer, 64, 4));
substr($buffer, 72, 5) eq "apfs\0" && ($flags & 0x201001) == 0x1001 &&
    unpack("Z*", substr($buffer, 88, 1024)) eq $mount or die;
my @volume = lstat($mount);
@volume && -d _ or die;
my $state = "$root/flutter/bin/cache/shorebird/state";
my @identity = (unpack("H*", substr($buffer, 48, 8)), $volume[0], $volume[1]);
for my $path ($root, $cli, $state, @paths) {
    my @info = lstat($path);
    @info && $info[0] == $volume[0] or die;
    if ($path eq $state) {
        -l _ or die;
        next;
    }
    ($path eq $cli ? (-f _ && $info[3] == 1) : (-f _ || -d _)) && abs_path($path) eq $path or die;
    push @identity, $info[1] if $path eq $cli || $path eq $root;
}
my $target = readlink($state);
defined($target) && abs_path($target) eq $target or die;
my @owner = lstat($target);
@owner && -d _ && $owner[4] == $> && ($owner[2] & 07777) == 0700 or die;
print join(":", @identity, $owner[0], $owner[1]);
''';

typedef _SignedIosVerification = (String, String, Set<String>, RandomAccessFile);

_SignedIosVerification? _verifiedSignedIos;

/// Verify the launcher independently before asking it to verify the installation.
bool shorebirdSignedIosValid(Directory installation, Iterable<String> protectedPaths) {
  final String root = installation.path;
  if (Abi.current() != Abi.macosArm64 ||
      !RegExp(r'^[0-9A-F]{40}$').hasMatch(_signedIosIdentity) ||
      !p.isAbsolute(root) ||
      root != p.normalize(root) ||
      p.basename(root) != 'darwin-arm64' ||
      !RegExp(r'^[0-9a-f]{64}$').hasMatch(p.basename(p.dirname(root)))) {
    return false;
  }
  final String cli = p.join(p.dirname(p.dirname(root)), 'shorebird');
  final Set<String> paths = protectedPaths.toSet()..remove(root);
  if (paths.any((String path) => path != p.normalize(path) || !p.isWithin(root, path))) {
    return false;
  }
  ProcessResult run(String executable, List<String> arguments) => Process.runSync(
    executable,
    arguments,
    environment: const <String, String>{'LC_ALL': 'C'},
    includeParentEnvironment: false,
  );
  String? mountIdentity() {
    final ProcessResult result = run('/usr/bin/perl', <String>[
      '-T',
      '-e',
      _signedIosMountProbe,
      '--',
      root,
      cli,
      ...paths,
    ]);
    return result.exitCode == 0 ? result.stdout as String : null;
  }

  try {
    final String? identity = mountIdentity();
    if (identity == null || identity.isEmpty) {
      return false;
    }
    // Keeping C open pins the verified filesystem. A forced unmount revokes
    // the descriptor even if a later mount reuses its device number.
    final _SignedIosVerification? cached = _verifiedSignedIos;
    if (cached != null) {
      final (String previous, String stamp, Set<String> admitted, RandomAccessFile handle) = cached;
      _verifiedSignedIos = null;
      try {
        if (previous == root && stamp == identity) {
          handle.setPositionSync(0);
          if (handle.readByteSync() == -1) {
            return false;
          }
          if (admitted.containsAll(paths)) {
            _verifiedSignedIos = (previous, stamp, admitted, handle);
            return true;
          }
          paths.addAll(admitted);
        }
      } finally {
        if (_verifiedSignedIos == null) {
          handle.closeSync();
        }
      }
    }
    final RandomAccessFile handle = installation.fileSystem.file(cli).openSync();
    try {
      final ProcessResult signature = run('/usr/bin/codesign', <String>[
        '--verify',
        '--strict',
        '-R',
        '=$_signedIosRequirement',
        cli,
      ]);
      if (signature.exitCode != 0) {
        return false;
      }
      final ProcessResult verified = run(cli, <String>['--verify-install', root, ...paths]);
      if (verified.exitCode != 0 || verified.stdout != '' || mountIdentity() != identity) {
        return false;
      }
      _verifiedSignedIos = (root, identity, paths, handle);
      return true;
    } finally {
      if (_verifiedSignedIos == null) {
        handle.closeSync();
      }
    }
  } on IOException {
    return false;
  } on FormatException {
    return false;
  }
}
