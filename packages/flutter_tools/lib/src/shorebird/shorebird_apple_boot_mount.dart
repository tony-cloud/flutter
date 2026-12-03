// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:ffi' show Abi;

import 'package:path/path.dart' as p;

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
