// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import '../base/file_system.dart';
import '../base/io.dart';
import '../build_system/build_system.dart';

/// Reserve a fresh output for a read-only SDK framework before running rsync.
/// A writable source uses Flutter's ordinary incremental copy.
Future<Directory?> shorebirdPrepareFrameworkCopy(
  Environment environment,
  String sourcePath,
  String frameworkName,
) async {
  final FileSystem fs = environment.fileSystem;
  final Directory source = fs.directory(sourcePath);
  if (!source.existsSync() || source.statSync().mode & 0x80 != 0) {
    return null;
  }
  final Directory framework = environment.outputDir.childDirectory(frameworkName);
  final FileSystemEntityType type = fs.typeSync(framework.path, followLinks: false);
  if (type != FileSystemEntityType.notFound && type != FileSystemEntityType.directory) {
    throw Exception('Expected a directory at ${framework.path}');
  }
  final String input = source.resolveSymbolicLinksSync();
  final String output = fs.path.join(
    framework.parent.resolveSymbolicLinksSync(),
    framework.basename,
  );
  if (fs.path.equals(input, output) ||
      fs.path.isWithin(input, output) ||
      fs.path.isWithin(output, input)) {
    throw Exception('Flutter framework output overlaps the SDK framework: $output');
  }

  if (type == FileSystemEntityType.directory) {
    // Only directories need write access to unlink old files, which may be hard links.
    await _makeWritable(environment, <String>[
      '/usr/bin/find',
      '-P',
      output,
      '-type',
      'd',
      '-exec',
      '/bin/chmod',
      'u+w',
      '{}',
      '+',
    ]);
    framework.deleteSync(recursive: true);
  }
  return framework;
}

/// Apple openrsync can ignore --chmod. Change only the fresh copy before
/// thinning and signing, without following framework links.
Future<void> shorebirdMakeFrameworkWritable(Environment environment, Directory framework) async {
  if (environment.fileSystem.typeSync(framework.path, followLinks: false) !=
      FileSystemEntityType.directory) {
    throw Exception('Expected a directory at ${framework.path}');
  }
  await _makeWritable(environment, <String>[
    '/bin/chmod',
    '-R',
    '-P',
    'u+w',
    framework.absolute.path,
  ]);
}

Future<void> _makeWritable(Environment environment, List<String> command) async {
  final ProcessResult result = await environment.processManager.run(command);
  if (result.exitCode != 0) {
    throw Exception('Failed to make the copied framework writable: ${result.stderr}');
  }
}
