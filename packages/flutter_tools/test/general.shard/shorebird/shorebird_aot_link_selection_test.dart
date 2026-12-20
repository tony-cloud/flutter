// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:file/memory.dart';
import 'package:flutter_tools/src/artifacts.dart';
import 'package:flutter_tools/src/base/file_system.dart';
import 'package:flutter_tools/src/base/io.dart';
import 'package:flutter_tools/src/build_info.dart';
import 'package:flutter_tools/src/shorebird/shorebird_aot_link.dart';
import 'package:flutter_tools/src/shorebird/shorebird_aot_link_selection.dart';
import 'package:flutter_tools/src/shorebird/shorebird_artifact_origins.dart';
import 'package:flutter_tools/src/shorebird/shorebird_artifact_store.dart';
import 'package:flutter_tools/src/shorebird/shorebird_selection.dart';
import 'package:flutter_tools/src/shorebird/shorebird_yaml.dart';
import 'package:process/process.dart';
import 'package:test/fake.dart';
import 'package:test/test.dart';
import 'package:yaml/yaml.dart';

import 'shorebird_engine_fixtures.dart';

const _app = '00000000-0000-4000-8000-000000000001';
const _version = '1.0.0+4';
const _source =
    '''
app_id: $_app
base_url: https://updates.example.com
aot_patch_runtime_mode: ios-aot-link
''';
final _environment = <String, String>{
  kShorebirdSecurityProfileEnvVar: 'hardened',
  kShorebirdToolchainIdEnvVar: 'sha256:${'f' * 64}',
  kShorebirdSelectionProtocolEnvVar: '3',
  'SHOREBIRD_AOT_PATCH_APP_BUILD_ID': _version,
};

Uint8List _diffBase() {
  final bytes = Uint8List(192);
  ByteData.sublistView(bytes)
    ..setUint32(0, 0xdcdcf5f5, Endian.little)
    ..setInt64(4, 60, Endian.little)
    ..setInt64(12, 2, Endian.little)
    ..setInt64(64, 64, Endian.little)
    ..setInt64(128, 64, Endian.little);
  return bytes;
}

class _Resolver extends Fake implements ShorebirdArtifactResolver {
  @override
  bool get isManagedIosAotLink => true;
}

class _Store extends Fake implements ShorebirdArtifactStore {
  _Store(this.executable);

  final File executable;

  @override
  ShorebirdArtifactResolver get resolver => _Resolver();

  @override
  Future<Map<String, Object>> resolveTool(
    String name,
    String requestedHost,
    String? target, {
    required bool offline,
  }) async {
    expect((name, requestedHost, target, offline), ('ios-linker', 'darwin-arm64', null, true));
    return <String, Object>{
      'toolchain_id': _environment[kShorebirdToolchainIdEnvVar]!,
      'path': executable.path,
      'sha256': sha256.convert(executable.readAsBytesSync()).toString(),
    };
  }
}

class _Processes extends Fake implements ProcessManager {
  _Processes(this.fs, this.application);

  final FileSystem fs;
  final Uint8List application;
  late Directory work;

  @override
  ProcessResult runSync(
    List<dynamic> command, {
    String? workingDirectory,
    Map<String, String>? environment,
    bool includeParentEnvironment = true,
    bool runInShell = false,
    Encoding? stdoutEncoding,
    Encoding? stderrEncoding,
  }) {
    expect(command.take(3), <String>['/signed/ios_linker', 'diff-base', '--base']);
    expect(includeParentEnvironment, isFalse);
    expect(runInShell, isFalse);
    final File app = fs.file(command[3]);
    work = app.parent;
    expect(app.readAsBytesSync(), application);
    expect(command[4], '--link');
    expect(fs.file(command[5]).readAsStringSync(), 'sidecar');
    expect(command[6], '--out');
    fs.file(command[7]).writeAsBytesSync(_diffBase());
    return ProcessResult(1, 0, '', '');
  }
}

void main() {
  Map<String, dynamic> compile({String source = _source, Map<String, String>? environment}) =>
      compileShorebirdYaml(
        loadYaml(source) as YamlMap,
        flavor: null,
        environment: environment ?? _environment,
      );

  test('compiles the production policy without interpreter fields or a YAML hash', () {
    final Map<String, dynamic> policy = compile();
    expect(policy['selection_protocol'], 3);
    expect(policy['aot_patch_runtime_mode'], kShorebirdAotLinkRuntimeMode);
    expect(policy['aot_patch_app_build_id'], _version);
    expect(policy['patch_verification'], 'strict');
    expect(policy['patch_response_verification'], 'required');
    expect(policy, isNot(contains('aot_patch_host_abi')));
    expect(policy, isNot(contains('aot_patch_base_snapshot_hash')));
    expect(compile(environment: const <String, String>{})['selection_protocol'], isNull);
  });

  test('refuses conflicting source, protocol, host and development settings', () {
    for (final extra in <String>[
      'aot_patch_full_replacement: true',
      'aot_patch_structural_updates: true',
      'aot_patch_host_abi: bogus',
      'aot_patch_base_snapshot_hash: ${'a' * 64}',
      'aot_patch_app_build_id: stale',
    ]) {
      expect(() => compile(source: '$_source$extra\n'), throwsFormatException, reason: extra);
    }
    for (final protocol in <String>['1', '2']) {
      expect(
        () => compile(
          source: '${_source}selection_protocol: $protocol\n',
          environment: const <String, String>{},
        ),
        throwsFormatException,
      );
    }
    for (final extra in <Map<String, String>>[
      <String, String>{kShorebirdSecurityProfileEnvVar: 'legacy'},
      <String, String>{kShorebirdSecurityProfileEnvVar: 'hardened-diversified'},
      <String, String>{kShorebirdSecurityDevelopmentExceptionsEnvVar: 'true'},
      <String, String>{'SHOREBIRD_AOT_PATCH_RUNTIME_MODE': 'native-aot'},
      <String, String>{kShorebirdAotBaseSnapshotHashEnvVar: 'b' * 64},
    ]) {
      expect(
        () => compile(environment: <String, String>{..._environment, ...extra}),
        throwsFormatException,
      );
    }
  });

  test('release measures the VM images once and a patch reuses exactly its original scope', () {
    final digest = sha256.convert(_diffBase()).toString();
    Map<String, Object?> scope({
      Map<String, String> env = const <String, String>{},
      TargetPlatform target = TargetPlatform.ios,
      String arch = 'arm64',
    }) => shorebirdAotLinkScope(
      compiled: compile(),
      environment: env,
      target: target,
      defines: <String, String>{kIosArchs: arch},
      measureRelease: () {
        expect(env, isEmpty);
        return digest;
      },
    );
    final Map<String, Object?> release = scope();
    expect(release, <String, Object?>{
      'app_id': _app,
      'release_version': _version,
      'platform': 'ios',
      'arch': 'aarch64',
      'runtime_profile': 'ios-aot-link',
      'host_abi_hash': null,
      'base_artifact_hash': digest,
    });
    Map<String, String> patch(Map<String, Object?> original) => <String, String>{
      kShorebirdAotLinkBaseEnvVar: '/release/App.link',
      kShorebirdReleaseScopeEnvVar: jsonEncode(original),
    };
    expect(scope(env: patch(release)), release);
    expect(() => scope(target: TargetPlatform.darwin), throwsFormatException);
    expect(() => scope(arch: 'x86_64'), throwsFormatException);
    for (final change in <Map<String, Object?>>[
      <String, Object?>{'release_version': 'other'},
      <String, Object?>{'base_artifact_hash': 'bad'},
      <String, Object?>{'host_abi_hash': digest},
      <String, Object?>{'runtime_profile': 'interpreter-body'},
      <String, Object?>{'unexpected': null},
    ]) {
      expect(
        () => scope(env: patch(<String, Object?>{...release, ...change})),
        throwsFormatException,
      );
    }
    expect(
      () => scope(env: patch(release)..remove(kShorebirdReleaseScopeEnvVar)),
      throwsFormatException,
    );
    expect(
      () => scope(env: patch(release)..remove(kShorebirdAotLinkBaseEnvVar)),
      throwsFormatException,
    );
  });

  test('a protocol or hardened declaration requires the managed compiler before linking', () async {
    final fs = MemoryFileSystem.test();
    final File yaml = fs.file('shorebird.yaml')..writeAsStringSync(_source);
    Future<ShorebirdAotLinkTool?> select(Map<String, String> env) =>
        shorebirdAotLinkSnapshotTool(fs.currentDirectory, env, Artifacts.test(), const <String>[]);
    final local = <String, String>{kShorebirdAotLinkToolEnvVar: '/tmp/ios_linker'};
    expect(await select(local), isNull);
    await expectLater(select(<String, String>{...local, ..._environment}), throwsFormatException);
    yaml.writeAsStringSync('${_source}selection_protocol: 3\n');
    await expectLater(select(local), throwsFormatException);
  });

  test('rejects padding, truncation, overflow and non-AOT snapshot kinds', () {
    for (final invalid in <Uint8List>[
      Uint8List(0),
      Uint8List.fromList(<int>[..._diffBase(), 0]),
      _diffBase()..[4] = 61,
      _diffBase()..[12] = 1,
      _diffBase()..[71] = 255,
      _diffBase()..[128] = 63,
    ]) {
      expect(() => shorebirdAotLinkDiffBaseHash(invalid), throwsFormatException);
    }
  });

  test('executes only the signed linker on the packaged bytes and cleans up', () async {
    final fs = MemoryFileSystem.test();
    final File executable = fs.file('/signed/ios_linker')
      ..createSync(recursive: true)
      ..writeAsStringSync('signed');
    final store = _Store(executable);
    await expectLater(
      ShorebirdAotLinkTool.resolve(fs, <String, String>{
        ..._environment,
        kShorebirdAotLinkToolEnvVar: '/fake/ios_linker',
      }, store: store),
      throwsFormatException,
    );
    final ShorebirdAotLinkTool tool = await ShorebirdAotLinkTool.resolve(
      fs,
      _environment,
      store: store,
    );
    final Uint8List application = machoEngineFixture();
    ByteData.sublistView(application)
      ..setUint32(16, 3, Endian.little)
      ..setUint32(20, 408, Endian.little)
      ..setUint32(416, 0x32, Endian.little)
      ..setUint32(420, 24, Endian.little)
      ..setUint32(424, 2, Endian.little);
    final processes = _Processes(fs, application);
    final File link = fs.file('/App.link')..writeAsStringSync('sidecar');
    expect(tool.baselineHash(processes, application, link), sha256.convert(_diffBase()).toString());
    expect(processes.work.existsSync(), isFalse);
    executable.writeAsStringSync('substitution');
    expect(() => tool.baselineHash(processes, application, link), throwsFormatException);
  });
}
