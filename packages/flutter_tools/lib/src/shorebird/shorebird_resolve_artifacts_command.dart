// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';

import '../base/common.dart';
import '../globals.dart' as globals;
import '../runner/flutter_command.dart';

/// Resolves signed build artifacts for the CLI and Gradle.
class ShorebirdResolveArtifactsCommand extends FlutterCommand {
  ShorebirdResolveArtifactsCommand() {
    argParser
      ..addOption('tool')
      ..addOption('host')
      ..addOption('target')
      ..addFlag('android-maven', negatable: false)
      ..addFlag('offline', negatable: false);
  }

  static const commandName = 'shorebird-resolve-artifacts';

  @override
  String get name => commandName;

  @override
  String get description => 'Verify and resolve the installed Shorebird toolchain artifacts.';

  @override
  bool get hidden => true;

  @override
  bool get shouldUpdateCache => false;

  @override
  // This control command does not prepare a project or update global artifacts.
  // ignore: must_call_super
  Future<FlutterCommandResult> verifyThenRunCommand(String? commandPath) => runCommand();

  @override
  Future<FlutterCommandResult> runCommand() async {
    final bool maven = boolArg('android-maven');
    final bool offline = boolArg('offline');
    final String? tool = stringArg('tool');
    final String? host = stringArg('host');
    final String? target = stringArg('target');
    if (argResults!.rest.isNotEmpty ||
        (maven ? tool != null || host != null || target != null : tool == null || host == null)) {
      throwToolExit(
        'Specify either --android-maven or --tool <name> --host <host> [--target <target>].',
        exitCode: 64,
      );
    }
    try {
      if (!globals.cache.shorebirdArtifactResolver.isHardened) {
        throwToolExit('A pinned hardened Flutter distribution is required.');
      }
      final Map<String, Object> result = maven
          ? await globals.cache.shorebirdArtifactStore.resolveAndroidMaven(offline: offline)
          : await globals.cache.shorebirdArtifactStore.resolveTool(
              tool!,
              host!,
              target,
              offline: offline,
            );
      globals.stdio.stdoutWrite('${jsonEncode(result)}\n');
      return FlutterCommandResult.success();
    } on Exception catch (error) {
      throwToolExit('Could not resolve the selected Shorebird artifacts: $error', exitCode: 1);
    }
  }
}
