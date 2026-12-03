// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:file/memory.dart';
import 'package:flutter_tools/src/base/file_system.dart';
import 'package:flutter_tools/src/base/io.dart';
import 'package:flutter_tools/src/base/logger.dart';
import 'package:flutter_tools/src/base/os.dart';
import 'package:flutter_tools/src/base/platform.dart';
import 'package:flutter_tools/src/cache.dart';
import 'package:flutter_tools/src/flutter_cache.dart';
import 'package:flutter_tools/src/runner/flutter_command_runner.dart';
import 'package:flutter_tools/src/shorebird/shorebird_artifact_catalog.dart';
import 'package:flutter_tools/src/shorebird/shorebird_artifact_origins.dart';
import 'package:flutter_tools/src/shorebird/shorebird_artifact_pins.dart';
import 'package:flutter_tools/src/shorebird/shorebird_artifact_routes.dart';
import 'package:flutter_tools/src/shorebird/shorebird_artifact_store.dart';

import '../../src/common.dart';
import '../../src/context.dart' show FakeSignals;
import '../../src/fake_http_client.dart';
import '../../src/fake_process_manager.dart';
import '../../src/fakes.dart';

class _Cache implements Cache {
  _Cache({required this.shorebirdManagedAppleInterpreter});

  @override
  final bool shorebirdManagedAppleInterpreter;

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _Resolver implements ShorebirdArtifactResolver {
  _Resolver([this.catalog]);

  final ShorebirdArtifactCatalog? catalog;

  @override
  bool get isManagedAppleInterpreter => catalog != null;

  @override
  ShorebirdArtifactCatalog get protectedAppleCatalog => catalog!;

  @override
  void verifyProtectedApplePaths(Iterable<String> paths) {}

  @override
  ShorebirdArtifactPins get pins => _Pins();

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _Pins implements ShorebirdArtifactPins {
  @override
  String get toolchainId => 'sha256:${'a' * 64}';

  @override
  String get catalogSha256 => 'b' * 64;

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _Catalog implements ShorebirdArtifactCatalog {
  _Catalog(this.artifacts);

  @override
  final Map<String, ShorebirdCatalogArtifact> artifacts;

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  test('a broken Apple install claim cannot fall back to ordinary Flutter', () async {
    final fs = MemoryFileSystem.test();
    final resolver = ShorebirdArtifactResolver(
      environment: <String, String>{},
      fileSystem: fs,
      flutterRoot: '/install/flutter',
      engineRevision: () => 'unused',
      warn: (String message) {},
    );
    expect(resolver.isManagedAppleInterpreter, isFalse);
    expect(resolver.isHardened, isFalse);
    final File authority = fs.file('/install/.shorebird-install/cache-authority.json')
      ..createSync(recursive: true)
      ..writeAsStringSync('{"layout":"shorebird-apple-immutable-v1"}');
    final Matcher invalid = throwsA(isA<ShorebirdOriginException>());
    expect(resolver.isHardened, isTrue);
    expect(() => resolver.isManagedAppleInterpreter, invalid);
    authority.deleteSync();
    expect(() => resolver.isManagedAppleInterpreter, invalid);
    expect(resolver.isHardened, isTrue);
    final fetched = <Uri>[];
    await expectLater(
      resolver.resolve(
        Uri.parse(
          '$kShorebirdOfficialStorageUrl/flutter_infra_release/flutter/unused/engine_stamp.json',
        ),
        (Uri url) async {
          fetched.add(url);
          return null;
        },
      ),
      invalid,
    );
    expect(fetched, isEmpty);
  });

  test('the protected Apple cache projects just its ARM64 release archive', () {
    final platform = FakePlatform(operatingSystem: 'macos');
    final scoped = MacOSEngineArtifacts(
      _Cache(shorebirdManagedAppleInterpreter: true),
      platform: platform,
    );
    expect(scoped.getBinaryDirs(), <List<String>>[
      <String>['darwin-x64-release', shorebirdAppleInterpreterArchive],
    ]);
    final ordinary = MacOSEngineArtifacts(
      _Cache(shorebirdManagedAppleInterpreter: false),
      platform: platform,
    );
    expect(
      ordinary.getBinaryDirs().map((List<String> row) => row[1]),
      isNot(contains(shorebirdAppleInterpreterArchive)),
    );
    for (final host in <String>['any', 'darwin-x64', 'linux-arm64']) {
      expect(
        shorebirdValidV4Route(
          shorebirdAppleInterpreterRoute,
          host: host,
          platform: 'darwin-arm64',
          custom: true,
          indexed: true,
          requiredArtifact: true,
        ),
        isFalse,
      );
    }
  });

  test('hosted resolution cannot request macOS full replacement tools', () async {
    final fs = MemoryFileSystem.test();
    final store = ShorebirdArtifactStore(
      resolver: _Resolver(),
      flutterRoot: fs.directory('/flutter'),
      os: OperatingSystemUtils(
        fileSystem: fs,
        logger: BufferLogger.test(),
        platform: FakePlatform(operatingSystem: 'macos'),
        processManager: FakeProcessManager.empty(),
      ),
      client: FakeHttpClient.any(),
      host: 'darwin-arm64',
    );
    for (final tool in <String>['macos-full-engine', 'macos-full-gen-snapshot']) {
      await expectLater(
        store.resolveTool(tool, 'darwin-arm64', 'arm64', offline: true),
        throwsA(isA<ShorebirdOriginException>()),
      );
    }
  });

  test('Apple resolver returns only the canonical protected member', () async {
    final fs = MemoryFileSystem.test();
    final Directory root = fs.directory('/flutter');
    final bytes = ByteData(32)
      ..setUint32(0, 0xfeedfacf, Endian.little)
      ..setUint32(4, 0x0100000c, Endian.little)
      ..setUint32(12, 6, Endian.little);
    final Uint8List binary = bytes.buffer.asUint8List();
    final File file =
        fs.file(
            '/flutter/bin/cache/artifacts/engine/darwin-x64-release/$shorebirdAppleInterpreterEngine',
          )
          ..createSync(recursive: true)
          ..writeAsBytesSync(binary);
    final digest = sha256.convert(binary).toString();
    final List<int> index =
        'F\t${binary.length}\t$digest\t$shorebirdAppleInterpreterEngine\n'.codeUnits;
    final indexSha = sha256.convert(index).toString();
    fs.file('/flutter/bin/internal/members/$indexSha.tsv')
      ..createSync(recursive: true)
      ..writeAsBytesSync(index);
    final artifact = ShorebirdCatalogArtifact(
      path: shorebirdAppleInterpreterRoute,
      origin: ShorebirdCatalogOrigin('project-artifacts', false, 'https://invalid.test'),
      custom: true,
      revision: 'c' * 40,
      platform: 'darwin-arm64',
      sha256: 'd' * 64,
      size: 1,
      required: true,
      host: 'darwin-arm64',
      members: (sha256: indexSha, size: index.length),
    );
    final store = ShorebirdArtifactStore(
      resolver: _Resolver(_Catalog(<String, ShorebirdCatalogArtifact>{artifact.path: artifact})),
      flutterRoot: root,
      os: OperatingSystemUtils(
        fileSystem: fs,
        logger: BufferLogger.test(),
        platform: FakePlatform(operatingSystem: 'macos'),
        processManager: FakeProcessManager.empty(),
      ),
      client: FakeHttpClient.any(),
      host: 'darwin-arm64',
    );
    final Map<String, Object> resolved = await store.resolveTool(
      'macos-full-engine',
      'darwin-arm64',
      'arm64',
      offline: false,
    );
    expect(resolved['path'], file.path);
    expect(resolved['sha256'], digest);
    expect(fs.directory('/flutter/bin/cache/shorebird').existsSync(), isFalse);
    fs.file('/flutter/bin/cache/shorebird/state/FlutterMacOS')
      ..createSync(recursive: true)
      ..writeAsBytesSync(binary);
    file.deleteSync();
    await expectLater(
      store.resolveTool('macos-full-engine', 'darwin-arm64', 'arm64', offline: false),
      throwsA(isA<ShorebirdOriginException>()),
    );
    expect(fs.directory('/flutter/bin/cache/shorebird/installed').existsSync(), isFalse);
  });

  testWithoutContext(
    'CocoaPods uses its ARM64 release projection only after the installed verifier',
    () {
      final fs = LocalFileSystem.test(signals: FakeSignals());
      addTearDown(fs.dispose);
      final Directory temporary = fs.systemTempDirectory.createTempSync('shorebird-apple-pods');
      addTearDown(() => temporary.deleteSync(recursive: true));
      final Directory flutter = fs
          .directory(temporary.resolveSymbolicLinksSync())
          .childDirectory('slot')
          .childDirectory('flutter');
      final Directory tools = fs.directory(
        fs.path.join(
          const LocalPlatform().environment['FLUTTER_ROOT']!,
          'packages/flutter_tools/bin',
        ),
      );
      final Directory scripts =
          flutter.childDirectory('packages').childDirectory('flutter_tools').childDirectory('bin')
            ..createSync(recursive: true);
      for (final name in <String>['podhelper.rb', 'shorebird_podhelper.rb']) {
        tools.childFile(name).copySync(scripts.childFile(name).path);
      }
      final Directory internal = flutter.childDirectory('bin').childDirectory('internal')
        ..createSync(recursive: true);
      final File provider = internal.childFile('shorebird_sdk_members.pl')
        ..writeAsStringSync('fixture');
      final File lock = internal.childFile('shorebird_dart_sdk.pins')
        ..writeAsStringSync('local_scope darwin-arm64-macos-arm64-interpreter-full\n');
      final Directory metadata = flutter.parent.childDirectory('.shorebird-install')..createSync();
      metadata.childFile('local-scope.json').writeAsStringSync('{}');
      metadata.childFile('cache-authority.json').writeAsStringSync('{}');
      final Directory artifactCache = flutter
          .childDirectory('bin')
          .childDirectory('cache')
          .childDirectory('artifacts')
          .childDirectory('engine');
      Directory framework(String directory) => artifactCache
          .childDirectory(directory)
          .childDirectory('FlutterMacOS.xcframework')
          .childDirectory('macos-arm64');
      framework('darwin-x64-release')
          .childDirectory('FlutterMacOS.framework')
          .childDirectory('Versions')
          .childDirectory('A')
          .childFile('FlutterMacOS')
          .createSync(recursive: true);
      const ruby = r'''
require ARGV[0]
class String
  def blank?; strip.empty?; end
end
Config = Struct.new(:type, :build_settings)
Dependency = Struct.new(:name)
Target = Struct.new(:platform_name, :deployment_target, :dependencies, :build_configurations)
configs = [:debug, :profile, :release].map { |type| Config.new(type, {}) }
target = Target.new(:osx, '12.0', [Dependency.new('FlutterMacOS')], configs)
if ARGV[1] != 'real-owner'
  stat = File.method(:lstat)
  File.define_singleton_method(:lstat) do |path|
    info = stat.call(path)
    info.define_singleton_method(:uid) { 0 }
    info
  end
  define_singleton_method(:system) do |*command|
    raise 'Unexpected verification command' unless command == [
      '/usr/bin/env', '-i', 'LC_ALL=C', '/usr/bin/perl', ARGV[2], ARGV[3], '--apple', {unsetenv_others: true}
    ]
    puts 'verified immutable payload'
    ARGV[1] != 'rejected'
  end
end
if ARGV[1] == 'wrong-mount'
  define_singleton_method(:shorebird_apple_mounts_valid?) { |_paths| false }
end
flutter_additional_macos_build_settings(target)
if ARGV[1] == 'changed-slot'
  root = ARGV[3]
  previous = root + '.old'
  File.rename(root, previous)
  Dir.mkdir(root)
  ['flutter', '.shorebird-install'].each { |dir| File.rename(File.join(previous, dir), File.join(root, dir)) }
  flutter_additional_macos_build_settings(target)
elsif ARGV[1] == 'changed-mount'
  define_singleton_method(:shorebird_apple_mounts_valid?) { |_paths| false }
  flutter_additional_macos_build_settings(target)
end
configs.each { |config| puts config.build_settings['FRAMEWORK_SEARCH_PATHS'] }
''';
      ProcessResult run(String outcome) => Process.runSync('/usr/bin/ruby', <String>[
        '-e',
        ruby,
        scripts.childFile('podhelper.rb').path,
        outcome,
        provider.path,
        flutter.parent.path,
      ]);
      final ProcessResult accepted = run('verified');
      expect(accepted.exitCode, 0, reason: '${accepted.stderr}');
      expect(
        (accepted.stdout as String)
            .split('\n')
            .where((String row) => row.contains('darwin-x64-release')),
        hasLength(3),
      );
      expect(run('rejected').exitCode, isNot(0));
      final ProcessResult wrongMount = run('wrong-mount');
      expect(wrongMount.exitCode, isNot(0));
      expect(wrongMount.stderr, contains('boot Data volume'));
      expect(wrongMount.stdout, isNot(contains('verified immutable payload')));
      final ProcessResult changedSlot = run('changed-slot');
      expect(changedSlot.exitCode, 0, reason: '${changedSlot.stderr}');
      expect('verified immutable payload'.allMatches(changedSlot.stdout as String), hasLength(2));
      final ProcessResult changedMount = run('changed-mount');
      expect(changedMount.exitCode, isNot(0));
      expect(changedMount.stderr, contains('boot Data volume'));
      expect('verified immutable payload'.allMatches(changedMount.stdout as String), hasLength(1));
      final ProcessResult unprotected = run('real-owner');
      expect(unprotected.exitCode, isNot(0));
      expect(unprotected.stderr, contains('enrolled build account'));

      lock.deleteSync();
      framework('darwin-x64').createSync(recursive: true);
      final ProcessResult ordinary = run('real-owner');
      expect(ordinary.exitCode, 0, reason: '${ordinary.stderr}');
      expect((ordinary.stdout as String).split('\n').first, contains('darwin-x64/'));
    },
    skip: !const LocalPlatform().isMacOS,
  );

  test('control startup applies only to actual top-level Shorebird commands', () {
    expect(
      FlutterCommandRunner.shorebirdControlCommand(<String>[
        '--no-version-check',
        'shorebird-resolve-artifacts',
        '--android-maven',
      ]),
      'shorebird-resolve-artifacts',
    );
    expect(
      FlutterCommandRunner.shorebirdControlCommand(<String>[
        'shorebird-verify-artifact',
        '--trust-only',
      ]),
      'shorebird-verify-artifact',
    );
    expect(
      FlutterCommandRunner.shorebirdControlCommand(<String>[
        'analyze',
        'shorebird-resolve-artifacts',
      ]),
      isNull,
    );
    expect(
      FlutterCommandRunner.shorebirdControlCommand(<String>[
        '--device-id',
        'shorebird-resolve-artifacts',
        'analyze',
      ]),
      isNull,
    );
    expect(
      FlutterCommandRunner.shorebirdControlCommand(<String>[
        '--version',
        'shorebird-resolve-artifacts',
      ]),
      isNull,
    );
  });

  test('managed stamps write only within the allocated state directory', () {
    final fs = MemoryFileSystem.test();
    final Directory root = fs.directory('/flutter');
    final Directory cacheRoot = fs.directory('/flutter/bin/cache');
    final Directory state = fs.directory('/flutter/bin/cache/shorebird/state')
      ..createSync(recursive: true);
    fs.file('/flutter/bin/internal/shorebird_install.tsv')
      ..createSync(recursive: true)
      ..writeAsStringSync('sha256:${'a' * 64}\tdarwin-arm64\n');
    cacheRoot.childFile('engine.stamp').writeAsStringSync('protected-engine');
    final cache = Cache.test(rootOverride: root, processManager: FakeProcessManager.any());

    cache.setStampFor('ios-sdk', 'artifact-version');
    expect(cacheRoot.childFile('ios-sdk.stamp').existsSync(), isFalse);
    expect(state.childFile('ios-sdk.stamp').readAsStringSync(), 'artifact-version');
    expect(cache.getStampFor('engine'), 'protected-engine');

    fs
        .link('/flutter/bin/cache/shorebird/state/redirected.stamp')
        .createSync(cacheRoot.childFile('engine.stamp').path);
    expect(() => cache.setStampFor('redirected', 'other'), throwsToolExit());
    expect(cache.getStampFor('engine'), 'protected-engine');
  });

  test('an incomplete installed tool package config cannot trigger a Pub rewrite', () async {
    final fs = MemoryFileSystem.test();
    final logger = BufferLogger.test();
    final processManager = FakeProcessManager.any();
    final os = OperatingSystemUtils(
      fileSystem: fs,
      logger: logger,
      platform: FakePlatform(),
      processManager: processManager,
    );
    final dependencies = PubDependencies(
      flutterRoot: () => '/flutter',
      hardenedToolchain: () => true,
      logger: logger,
      pub: () => throw StateError('Managed tools must not use ambient Pub dependencies'),
      projectFactory: FakeFlutterProjectFactory(),
    );

    expect(await dependencies.isUpToDate(fs), isFalse);
    await expectLater(
      dependencies.update(
        ArtifactUpdater(
          operatingSystemUtils: os,
          logger: logger,
          fileSystem: fs,
          tempStorage: fs.directory('/downloads'),
          httpClient: FakeHttpClient.any(),
          platform: FakePlatform(),
          allowedBaseUrls: <String>[],
        ),
        logger,
        fs,
        os,
      ),
      throwsToolExit(message: 'The installed Flutter tool package configuration is incomplete.'),
    );
  });
}
