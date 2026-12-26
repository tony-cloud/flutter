// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';
import 'dart:typed_data';

import '../base/common.dart';
import '../base/file_system.dart';
import '../globals.dart' as globals;
import '../runner/flutter_command.dart';
import 'shorebird_aot_link.dart';
import 'shorebird_aot_link_selection.dart';
import 'shorebird_artifact_signature.dart';
import 'shorebird_release_artifact.dart';
import 'shorebird_yaml.dart';

/// `flutter shorebird-verify-artifact` (hidden): re-verifies the final
/// distributable of a hardened release against the toolchain's compiled
/// policy (hardening P6, contract §12). The Shorebird CLI runs it after the
/// build and before uploading anything, with the same hardened environment
/// it passed to `flutter build`.
///
/// With `--trust-only`, it checks signing trust before the build.
///
/// Artifact mode prints a JSON report on success. Failure exits with a
/// non-zero status and the gate code.
class ShorebirdVerifyArtifactCommand extends FlutterCommand {
  ShorebirdVerifyArtifactCommand() {
    argParser
      ..addFlag(
        'trust-only',
        negatable: false,
        help: 'Validate release trust and signer authorization before a build.',
      )
      ..addOption('artifact', help: 'The distributable: a file (.aab, .apk, .ipa) or a directory.')
      ..addOption('platform', allowed: kShorebirdVerifiablePlatforms)
      ..addOption(
        'stage',
        defaultsTo: 'build',
        allowed: ShorebirdArtifactStage.values.map((ShorebirdArtifactStage stage) => stage.cliName),
        help:
            'Verify build content, a component, or a final host with native distribution evidence.',
      )
      ..addMultiOption('target-arch', help: 'Architectures requested for the complete build.')
      ..addMultiOption('split-arch', help: 'Architectures in an explicitly selected APK split set.')
      ..addMultiOption(
        'split-apk',
        splitCommas: false,
        help: 'Additional APKs in the installed split set.',
      )
      ..addMultiOption(
        'target-record',
        splitCommas: false,
        help: 'Recorded manifest as LOADER-PATH=SHA256. Supply one per expected loader.',
      )
      ..addMultiOption(
        'record-manifest',
        help: 'The manifest_sha256 for the single loader path in the release record.',
      );
  }

  static const commandName = 'shorebird-verify-artifact';

  @override
  String get name => commandName;

  @override
  final String description =
      'Verify signing trust or the build manifest of a hardened Shorebird release.';

  @override
  bool get hidden => true;

  @override
  String get category => FlutterCommandCategory.tools;

  @override
  bool get shouldUpdateCache => false;

  @override
  Future<Set<DevelopmentArtifact>> get requiredArtifacts async => const <DevelopmentArtifact>{};

  @override
  Future<FlutterCommandResult> runCommand() async {
    final String? artifact = stringArg('artifact');
    final String? platform = stringArg('platform');
    if (boolArg('trust-only')) {
      if (<String>[
        'artifact',
        'platform',
        'stage',
        'record-manifest',
        'target-record',
        'target-arch',
        'split-arch',
        'split-apk',
      ].any(argResults!.wasParsed)) {
        throwToolExit('--trust-only cannot be combined with artifact options', exitCode: 64);
      }
      final Map<String, String> environment = globals.platform.environment;
      try {
        ShorebirdExpectedPolicy.fromEnvironment(environment);
        validateShorebirdReleaseTrustForBuild(
          environment: environment,
          fileSystem: globals.fs,
          now: DateTime.now().toUtc(),
        );
      } on FormatException catch (error) {
        throwToolExit('Hardened release trust verification failed: ${error.message}', exitCode: 1);
      } on FileSystemException catch (error) {
        throwToolExit('Hardened release trust verification failed: $error', exitCode: 1);
      }
      return FlutterCommandResult.success();
    }
    if (artifact == null || platform == null) {
      throwToolExit('--artifact and --platform are required', exitCode: 64);
    }
    final List<String> record = stringsArg('record-manifest');
    final targets = <String, String>{};
    final List<String> arches = stringsArg('target-arch');
    final List<String> splitArches = stringsArg('split-arch');
    final ShorebirdArtifactStage stage = ShorebirdArtifactStage.values.singleWhere(
      (ShorebirdArtifactStage stage) => stage.cliName == stringArg('stage'),
    );
    try {
      for (final String target in stringsArg('target-record')) {
        final int at = target.lastIndexOf('=');
        if (at <= 0 || targets.containsKey(target.substring(0, at))) {
          throw const FormatException(
            'Expected distinct --target-record=LOADER-PATH=SHA256 options',
          );
        }
        targets[target.substring(0, at)] = target.substring(at + 1);
      }
      if (record.length != record.toSet().length ||
          arches.length != arches.toSet().length ||
          splitArches.length != splitArches.toSet().length) {
        throw const FormatException('Duplicate manifest digest or architecture option');
      }
      final Map<String, String> environment = globals.platform.environment;
      final String? sidecar = environment[kShorebirdAotLinkBaseEnvVar];
      String Function(Uint8List)? measureLinkedAot;
      if (platform == 'ios' && stage == ShorebirdArtifactStage.finalHost && sidecar != null) {
        if (!globals.fs.path.isAbsolute(sidecar)) {
          throw const FormatException(
            'The iOS release supplement needs an absolute App.link path.',
          );
        }
        final ShorebirdAotLinkTool tool = await ShorebirdAotLinkTool.resolve(
          globals.fs,
          environment,
          store: globals.cache.shorebirdArtifactStore,
        );
        measureLinkedAot = (Uint8List application) =>
            tool.baselineHash(globals.processManager, application, globals.fs.file(sidecar));
      }
      ShorebirdArtifactReport verify(String selected, List<String> splits) =>
          verifyShorebirdReleaseArtifact(
            fileSystem: globals.fs,
            artifactPath: selected,
            platform: platform,
            expected: ShorebirdExpectedPolicy.fromEnvironment(globals.platform.environment),
            stage: stage,
            recordManifests: record.isEmpty ? null : record.toSet(),
            recordTargets: targets,
            expectedArches: arches.isEmpty ? null : arches.toSet(),
            splitArches: splitArches.isEmpty ? null : splitArches.toSet(),
            splitApks: splits,
            verificationTime: DateTime.now().toUtc(),
            verifyDistribution: verifyShorebirdDistribution,
            measureLinkedAot: measureLinkedAot,
          );
      final List<String> splitApks = stringsArg('split-apk');
      final ShorebirdArtifactReport report = stage == ShorebirdArtifactStage.finalHost
          ? verifyShorebirdHostSnapshot(artifact, splitApks, platform, verify)
          : verify(artifact, splitApks);
      globals.printStatus(jsonEncode(report.toJson()));
    } on ShorebirdArtifactVerificationException catch (error) {
      throwToolExit('Hardened release artifact verification failed: $error', exitCode: 1);
    } on FormatException catch (error) {
      throwToolExit('Hardened release artifact verification failed: ${error.message}', exitCode: 1);
    } on FileSystemException catch (error) {
      throwToolExit('Hardened release artifact verification failed: $error', exitCode: 1);
    }
    return FlutterCommandResult.success();
  }
}
