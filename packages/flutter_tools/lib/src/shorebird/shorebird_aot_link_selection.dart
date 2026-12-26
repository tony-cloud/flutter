// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:process/process.dart';
import 'package:yaml/yaml.dart';

import '../artifacts.dart';
import '../base/file_system.dart';
import '../base/io.dart';
import '../build_info.dart';
import 'shorebird_aot_link.dart';
import 'shorebird_artifact_store.dart';
import 'shorebird_build_manifest.dart';
import 'shorebird_deployment_trust.dart';
import 'shorebird_json.dart';
import 'shorebird_native_selection.dart';
import 'shorebird_selection.dart';

const kShorebirdAotLinkScopeAsset = 'shorebird_release_scope_ios_aarch64.json';

ShorebirdArtifactStore? shorebirdAotLinkStore(Artifacts artifacts) =>
    artifacts is CachedArtifacts ? artifacts.shorebirdManagedIosStore : null;

/// Development builds without a selection protocol retain the local linker.
Future<ShorebirdAotLinkTool?> shorebirdAotLinkSnapshotTool(
  Directory project,
  Map<String, String> environment,
  Artifacts artifacts,
  List<String> options,
) async {
  final config = loadYaml(project.childFile('shorebird.yaml').readAsStringSync()) as YamlMap;
  final ShorebirdArtifactStore? store = shorebirdAotLinkStore(artifacts);
  if (store == null &&
      !config.containsKey('selection_protocol') &&
      !environment.containsKey('SHOREBIRD_SELECTION_PROTOCOL') &&
      const <String?>{null, '', 'legacy'}.contains(environment['SHOREBIRD_SECURITY_PROFILE'])) {
    return null;
  }
  final forbidden = RegExp(
    r'^--(?:link[-_]base|link[-_]dd[-_]targets|print[-_]link[-_]info[-_]to|obfuscate)(?:=|$)',
  );
  if (options.any(forbidden.hasMatch)) {
    throw const FormatException('ios-aot-link requires the managed compiler and link inputs.');
  }
  return ShorebirdAotLinkTool.resolve(
    project.fileSystem,
    environment,
    store: store,
    compiler: artifacts,
  );
}

/// The executable is selected by the installed catalog. The CLI path is only
/// an assertion that both processes selected the same member.
class ShorebirdAotLinkTool {
  ShorebirdAotLinkTool._(this._executable, this._digest);

  final File _executable;
  final String _digest;

  static Future<ShorebirdAotLinkTool> resolve(
    FileSystem fs,
    Map<String, String> environment, {
    required ShorebirdArtifactStore? store,
    Artifacts? compiler,
  }) async {
    if (store == null || !store.resolver.isManagedIosAotLink) {
      throw const FormatException('ios-aot-link requires the protected iOS toolchain.');
    }
    if (compiler != null) {
      String path(Artifact artifact) =>
          compiler.getArtifactPath(artifact, platform: TargetPlatform.ios, mode: BuildMode.release);
      final paths = <String, String>{
        'ios-gen-snapshot': path(Artifact.genSnapshotArm64),
        'ios-engine': fs.path.join(
          path(Artifact.flutterXcframework),
          'ios-arm64/Flutter.framework/Flutter',
        ),
      };
      for (final MapEntry<String, String> entry in paths.entries) {
        final Map<String, Object> selected = await store.resolveTool(
          entry.key,
          'darwin-arm64',
          null,
          offline: true,
        );
        if (compiler.localEngineInfo != null || selected['path'] != entry.value) {
          throw const FormatException('The iOS build requires its pinned compiler and engine.');
        }
      }
    }
    final Map<String, Object> tool = await store.resolveTool(
      'ios-linker',
      'darwin-arm64',
      null,
      offline: true,
    );
    final path = tool['path']! as String;
    final String? asserted = environment[kShorebirdAotLinkToolEnvVar];
    if (!fs.path.isAbsolute(path) ||
        fs.path.basename(path) != 'ios_linker' ||
        (asserted != null && asserted != path) ||
        tool['toolchain_id'] != environment['SHOREBIRD_TOOLCHAIN_ID']) {
      throw const FormatException('The iOS linker differs from the selected toolchain.');
    }
    return ShorebirdAotLinkTool._(fs.file(path), tool['sha256']! as String);
  }

  String get verifiedPath {
    if (_executable.fileSystem.typeSync(_executable.path, followLinks: false) !=
            FileSystemEntityType.file ||
        sha256.convert(_executable.readAsBytesSync()).toString() != _digest) {
      throw const FormatException('The installed iOS linker differs from its signed member.');
    }
    return _executable.path;
  }

  /// Measure a private copy of the exact application bytes selected by the
  /// asset builder or final-host verifier. The framework is never loaded.
  String baselineHash(ProcessManager processes, Uint8List application, File sidecar) {
    if (!shorebirdIsIosDeviceEngine(application) ||
        !sidecar.existsSync() ||
        sidecar.lengthSync() == 0) {
      throw const FormatException('ios-aot-link requires an arm64 device App and its App.link.');
    }
    final Directory work = _executable.fileSystem.systemTempDirectory.createTempSync('aot_link.');
    try {
      final File app = work.childFile('App')..writeAsBytesSync(application);
      final File link = sidecar.copySync(work.childFile('App.link').path);
      final File output = work.childFile('diff-base');
      final ProcessResult result = processes.runSync(<String>[
        verifiedPath,
        'diff-base',
        '--base',
        app.path,
        '--link',
        link.path,
        '--out',
        output.path,
      ], includeParentEnvironment: false);
      if (result.exitCode != 0 ||
          !output.existsSync() ||
          output.lengthSync() > application.length) {
        throw const FormatException('Cannot measure the packaged iOS AOT snapshot.');
      }
      return shorebirdAotLinkDiffBaseHash(output.readAsBytesSync());
    } finally {
      work.deleteSync(recursive: true);
    }
  }
}

/// Match Dart_SnapshotDataSize and Dart_SnapshotInstrSize on arm64. Linker
/// padding or a mismatched sidecar must not change the bytes the VM will hash.
String shorebirdAotLinkDiffBaseHash(Uint8List bytes) {
  const invalid = FormatException('Invalid iOS AOT data or instructions image.');
  final data = ByteData.sublistView(bytes);
  if (bytes.length < 20 ||
      data.getUint32(0, Endian.little) != 0xdcdcf5f5 ||
      data.getInt64(12, Endian.little) != 2) {
    throw invalid;
  }
  final int length = data.getInt64(4, Endian.little);
  if (length < 16 || length > bytes.length - 4) {
    throw invalid;
  }
  final int offset = (length + 4 + 63) & ~63;
  if (offset > bytes.length - 128) {
    throw invalid;
  }
  final int size = data.getInt64(offset, Endian.little);
  if (size < 64 || size > bytes.length - offset - 64) {
    throw invalid;
  }
  final int text = offset + size;
  if (data.getInt64(text, Endian.little) != bytes.length - text) {
    throw invalid;
  }
  return sha256.convert(bytes).toString();
}

bool shorebirdValidAotLinkPolicy(Map<Object?, Object?> policy) {
  final Object? appId = policy['app_id'];
  final Object? version = policy['aot_patch_app_build_id'];
  return policy['aot_patch_runtime_mode'] == kShorebirdAotLinkRuntimeMode &&
      policy['selection_protocol'] == 3 &&
      appId is String &&
      RegExp(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$').hasMatch(appId) &&
      version is String &&
      shorebirdValidReleaseVersion(version) &&
      (!policy.containsKey('aot_patch_structural_updates') ||
          policy['aot_patch_structural_updates'] == false) &&
      (!policy.containsKey('aot_patch_full_replacement') ||
          policy['aot_patch_full_replacement'] == false) &&
      !policy.keys.any(
        (Object? key) =>
            key is String &&
            key.startsWith('aot_patch_') &&
            !const <String>{
              'aot_patch_runtime_mode',
              'aot_patch_app_build_id',
              'aot_patch_structural_updates',
              'aot_patch_full_replacement',
            }.contains(key),
      );
}

/// The release scope is generated after AOT compilation. A patch reuses the
/// original seven fields because its own framework is not the release host.
Map<String, Object?> shorebirdAotLinkScope({
  required Map<String, dynamic> compiled,
  required Map<String, String> environment,
  required TargetPlatform target,
  required Map<String, String> defines,
  required String Function() measureRelease,
}) {
  if (!shorebirdValidAotLinkPolicy(compiled) ||
      target != TargetPlatform.ios ||
      (defines[kIosArchs] ?? 'arm64') != 'arm64' ||
      (defines[kSdkRoot]?.toLowerCase().contains('iphonesimulator') ?? false)) {
    throw const FormatException('ios-aot-link requires an arm64 iOS device release.');
  }
  final String? original = environment[kShorebirdReleaseScopeEnvVar];
  final bool patch = environment[kShorebirdAotLinkBaseEnvVar]?.trim().isNotEmpty ?? false;
  if (patch != (original != null)) {
    throw const FormatException('Only a patch build requires the original iOS release scope.');
  }
  final Object? decoded = original == null
      ? null
      : decodeShorebirdJson(original, document: 'iOS release scope');
  final Object? digest = original == null
      ? measureRelease()
      : decoded is Map<String, Object?>
      ? decoded['base_artifact_hash']
      : null;
  final scope = <String, Object?>{
    'app_id': compiled['app_id'],
    'release_version': compiled['aot_patch_app_build_id'],
    'platform': 'ios',
    'arch': 'aarch64',
    'base_artifact_hash': digest,
    'host_abi_hash': null,
    'runtime_profile': kShorebirdAotLinkRuntimeMode,
  };
  if (digest is! String ||
      !shorebirdLowerHexDigest.hasMatch(digest) ||
      (original != null &&
          (decoded is! Map<String, Object?> ||
              decoded.length != scope.length ||
              !decoded.entries.every(
                (MapEntry<String, Object?> e) =>
                    scope.containsKey(e.key) && scope[e.key] == e.value,
              )))) {
    throw const FormatException('Invalid original iOS linked AOT release scope.');
  }
  return scope;
}
