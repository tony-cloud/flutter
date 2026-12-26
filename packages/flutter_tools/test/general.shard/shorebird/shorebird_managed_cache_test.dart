// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:ffi' show Abi;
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
import 'package:flutter_tools/src/shorebird/shorebird_apple_boot_mount.dart';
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
  _Cache({this.shorebirdManagedAppleInterpreter = false, this.shorebirdManagedIosAotLink = false});

  @override
  final bool shorebirdManagedIosAotLink;

  @override
  final bool shorebirdManagedAppleInterpreter;

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _Resolver implements ShorebirdArtifactResolver {
  _Resolver([this.catalog]) : isManagedIosAotLink = false;
  _Resolver.ios(this.catalog) : isManagedIosAotLink = true;

  final ShorebirdArtifactCatalog? catalog;

  @override
  bool get isManagedApple => catalog != null;

  @override
  final bool isManagedIosAotLink;

  @override
  bool get isManagedAppleInterpreter => isManagedApple && !isManagedIosAotLink;

  @override
  ShorebirdArtifactCatalog get protectedAppleCatalog => catalog!;

  @override
  void verifyProtectedApplePaths(Iterable<String> paths) {}

  @override
  final pins = _Pins();

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _Pins implements ShorebirdArtifactPins {
  @override
  final environment = <String, String>{};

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

  for (final ShorebirdSignedApple target in ShorebirdSignedApple.values) {
    test('each signed ${target.name} marker prevents an ordinary Flutter fallback', () {
      for (final MapEntry<String, String> entry in <String, String>{
        target.record: '{}',
        '.shorebird-install/cache-authority.json': '{"layout":"${target.layout}"}',
        'flutter/bin/cache/shorebird/layout': '${target.layout}\n',
      }.entries) {
        final fs = MemoryFileSystem.test();
        final File marker = fs.file('/install/${entry.key}')
          ..createSync(recursive: true)
          ..writeAsStringSync(entry.value);
        final resolver = ShorebirdArtifactResolver(
          environment: <String, String>{'SHOREBIRD_SECURITY_PROFILE': 'legacy'},
          fileSystem: fs,
          flutterRoot: '/install/flutter',
          engineRevision: () => 'unused',
          warn: (String message) {},
        );
        expect(resolver.isHardened, isTrue);
        marker.deleteSync();
        expect(() => resolver.isManagedIosAotLink, throwsA(isA<ShorebirdOriginException>()));
        expect(() => resolver.isManagedAppleInterpreter, throwsA(isA<ShorebirdOriginException>()));
      }
    });
  }

  test('an iOS scope claim requires the protected Apple installation', () {
    final fs = MemoryFileSystem.test();
    fs.file('/install/flutter/bin/internal/shorebird_dart_sdk.pins')
      ..createSync(recursive: true)
      ..writeAsStringSync('local_scope $shorebirdIosAotLinkScope\n');
    final resolver = ShorebirdArtifactResolver(
      environment: <String, String>{},
      fileSystem: fs,
      flutterRoot: '/install/flutter',
      engineRevision: () => 'unused',
      warn: (String message) {},
    );
    expect(resolver.isHardened, isTrue);
    expect(() => resolver.isManagedIosAotLink, throwsA(isA<ShorebirdOriginException>()));
  });

  test('the managed iOS cache only selects the ARM64 release archive', () {
    final platform = FakePlatform(operatingSystem: 'macos');
    final scoped = IOSEngineArtifacts(_Cache(shorebirdManagedIosAotLink: true), platform: platform);
    expect(scoped.getBinaryDirs(), <List<String>>[
      <String>['ios-release', shorebirdIosReleaseArchive],
    ]);
    expect(scoped.getLicenseDirs(), <String>['ios-release']);
    final ordinary = IOSEngineArtifacts(_Cache(), platform: platform);
    expect(ordinary.getLicenseDirs(), <String>['ios', 'ios-profile', 'ios-release']);
    expect(ordinary.getBinaryDirs(), hasLength(3));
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
    final ordinary = MacOSEngineArtifacts(_Cache(), platform: platform);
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

  test('hosted resolution cannot request protected Apple tools', () async {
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
    await expectLater(
      store.resolveTool('ios-linker', 'darwin-arm64', null, offline: true),
      throwsA(isA<ShorebirdOriginException>()),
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
    await expectLater(
      store.resolveTool('ios-linker', 'darwin-arm64', null, offline: true),
      throwsA(isA<ShorebirdOriginException>()),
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
    'the iOS linker must be a signed executable in the protected release directory',
    () async {
      final fs = LocalFileSystem.test(signals: FakeSignals());
      addTearDown(fs.dispose);
      final Directory temporary = fs.systemTempDirectory.createTempSync('shorebird-ios-tools');
      addTearDown(() => temporary.deleteSync(recursive: true));
      final Directory root = temporary.childDirectory('flutter');
      final Directory release = fs.directory(
        fs.path.join(root.path, 'bin/cache/artifacts/engine/ios-release'),
      )..createSync(recursive: true);
      final File linker = release.childFile('ios_linker');
      final bytes = ByteData(32)
        ..setUint32(0, 0xfeedfacf, Endian.little)
        ..setUint32(4, 0x0100000c, Endian.little)
        ..setUint32(12, 2, Endian.little);
      final Uint8List binary = bytes.buffer.asUint8List();
      linker.writeAsBytesSync(binary);
      final digest = sha256.convert(binary).toString();
      final List<int> index = 'F\t${binary.length}\t$digest\tios_linker\n'.codeUnits;
      final indexSha = sha256.convert(index).toString();
      final File members = fs.file(fs.path.join(root.path, 'bin/internal/members/$indexSha.tsv'))
        ..createSync(recursive: true)
        ..writeAsBytesSync(index);
      final artifact = ShorebirdCatalogArtifact(
        path: shorebirdIosReleaseRoute,
        origin: ShorebirdCatalogOrigin('project-artifacts', false, 'https://invalid.test'),
        custom: true,
        revision: 'c' * 40,
        platform: 'ios-arm64',
        sha256: 'd' * 64,
        size: 1,
        required: true,
        members: (sha256: indexSha, size: index.length),
      );
      final resolver = _Resolver.ios(
        _Catalog(<String, ShorebirdCatalogArtifact>{artifact.path: artifact}),
      );
      final store = ShorebirdArtifactStore(
        resolver: resolver,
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
      Future<Map<String, Object>> resolve() =>
          store.resolveTool('ios-linker', 'darwin-arm64', null, offline: false);
      final Matcher invalid = throwsA(isA<ShorebirdOriginException>());
      await expectLater(resolve(), invalid);
      expect(Process.runSync('/bin/chmod', <String>['755', linker.path]).exitCode, 0);
      store.verifyAppleInstallation();
      expect(await resolve(), <String, Object>{
        'toolchain_id': resolver.pins.toolchainId,
        'catalog_sha256': resolver.pins.catalogSha256,
        'host': 'darwin-arm64',
        'path': linker.absolute.path,
        'sha256': digest,
        'size': binary.length,
      });
      expect(root.childDirectory('bin/cache/shorebird').existsSync(), isFalse);
      await expectLater(
        store.resolveTool('ios-linker', 'darwin-arm64', 'arm64', offline: true),
        invalid,
      );
      await expectLater(
        store.resolveTool('ios-linker', 'darwin-x64', null, offline: true),
        invalid,
      );
      await expectLater(
        store.resolveTool('macos-full-engine', 'darwin-arm64', 'arm64', offline: true),
        invalid,
      );
      await expectLater(
        store.resolveTool('ios-gen-snapshot', 'darwin-arm64', null, offline: true),
        invalid,
      );
      await expectLater(store.resolveAndroidMaven(offline: true), invalid);
      await expectLater(store.fetchMetadata(Uri.parse('https://invalid.test')), invalid);
      resolver.pins.environment['SHOREBIRD_IOS_LINKER'] = '/other/ios_linker';
      await expectLater(resolve(), invalid);
      resolver.pins.environment['SHOREBIRD_IOS_LINKER'] = linker.absolute.path;
      expect((await resolve())['sha256'], digest);

      members.writeAsBytesSync(index.reversed.toList());
      await expectLater(resolve(), invalid);
      members.writeAsBytesSync(index);
      linker.writeAsBytesSync(binary.reversed.toList());
      await expectLater(resolve(), invalid);
      linker.writeAsBytesSync(binary);
      final File other = linker.renameSync(temporary.childFile('ios_linker').path);
      fs.link(linker.path).createSync(other.path);
      await expectLater(resolve(), invalid);
    },
    skip: const LocalPlatform().isWindows,
  );

  testWithoutContext('native iOS bootstrap uses the immutable Apple launcher and member verifier', () {
    final fs = LocalFileSystem.test(signals: FakeSignals());
    addTearDown(fs.dispose);
    final Directory temp = fs.systemTempDirectory.createTempSync('shorebird-ios-bootstrap');
    addTearDown(() => temp.deleteSync(recursive: true));
    final String id = 'a' * 64;
    final String sha = 'b' * 64;
    final String revision = 'c' * 40;
    final Directory root = fs
        .directory(temp.resolveSymbolicLinksSync())
        .childDirectory(id)
        .childDirectory('darwin-arm64');
    final Directory internal =
        root.childDirectory('flutter').childDirectory('bin').childDirectory('internal')
          ..createSync(recursive: true);
    final Directory scripts = fs.directory(
      fs.path.join(const LocalPlatform().environment['FLUTTER_ROOT']!, 'bin/internal'),
    );
    internal.childFile('shorebird_install.tsv').writeAsStringSync('sha256:$id\tdarwin-arm64\n');
    internal.childFile('shorebird_dart_sdk.pins').writeAsStringSync('''
schema open-shorebird.dart-sdk-lock
contract_version 3
engine_revision $revision
dart_sdk_revision $revision
upstream_engine_revision $revision
toolchain_id sha256:$id
security_profile hardened
diversification_profile_id none
catalog_sha256 $sha
local_scope $shorebirdIosAotLinkScope
local_scope_sha256 $sha
asset dart-sdk-darwin-arm64.zip $sha 12 $sha 8
''');
    internal
        .childFile('toolchain_security.json')
        .writeAsStringSync(
          '{"schema":"open-shorebird.toolchain-security","contract_version":2,"security_profile":"hardened","toolchain_id":"sha256:$id","development_exceptions":false,"release_root":"cm9vdA==","min_delegations_version":1}',
        );
    root.childDirectory('.shorebird-install').childFile('members.tsv').createSync(recursive: true);
    final ProcessResult shell = Process.runSync('/bin/bash', <String>[
      '-c',
      r'source "$1"; shorebird_bootstrap_describe "$2"; DART_VM_OPTIONS=override; shorebird_bootstrap_verify_installation "$3"',
      'test',
      scripts.childFile('shorebird_bootstrap.sh').path,
      internal.path,
      root.path,
    ], includeParentEnvironment: false);
    expect(shell.exitCode, 2);
    expect(shell.stderr, contains('The protected Apple toolchain uses its installed Dart'));
    final ProcessResult perl = Process.runSync('/usr/bin/perl', <String>[
      scripts.childFile('shorebird_sdk_members.pl').path,
      root.path,
      sha,
      'sha256:$id',
      sha,
      revision,
      revision,
      revision,
      'cm9vdA==',
      '1',
      sha,
      '12',
      sha,
      '8',
      shorebirdIosAotLinkScope,
    ], includeParentEnvironment: false);
    expect(perl.exitCode, isNot(0));
    expect(perl.stdout, isEmpty);
    // The verifier checks the volume before the user-owned temporary directory.
    if (shorebirdAppleMountsValid(root.path, const <String>[])) {
      expect(
        perl.stderr,
        'Shorebird installed members: Unprotected ancestor of the Apple managed installation.\n',
      );
    } else {
      expect(
        perl.stderr,
        anyOf(
          'Invalid Apple mount\n',
          'Apple path is outside the boot Data volume: ${root.path}\n',
        ),
      );
    }
  }, skip: Abi.current() != Abi.macosArm64);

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
ios = ARGV[4] == 'ios'
target = Target.new(ios ? :ios : :osx, '15.0', [Dependency.new(ios ? 'Flutter' : 'FlutterMacOS')], configs)
if ARGV[1] == 'real-owner'
  define_singleton_method(:system) { |*| raise 'Unexpected verifier for an unprotected installation' }
else
  # Model a protected installation independently of the temporary volume.
  # Keep real file types and inode numbers for the slot replacement check.
  stat = File.method(:lstat)
  File.define_singleton_method(:lstat) do |path|
    info = stat.call(path)
    permissions = info.directory? ? 0o755 : 0o644
    permissions = 0o775 if ARGV[1] == 'writable-ancestor' && path == File.dirname(ARGV[3])
    mode = (info.mode & ~0o7777) | permissions
    info.define_singleton_method(:uid) { 0 }
    info.define_singleton_method(:mode) { mode }
    info
  end
  popen = IO.method(:popen)
  IO.define_singleton_method(:popen) do |command, &block|
    raise 'Unexpected ACL probe' unless command.take(3) == ['/bin/ls', '-lde', ARGV[2]] && command.last == '/'
    popen.call(['/usr/bin/true'], &block)
  end
  define_singleton_method(:shorebird_apple_mounts_valid?) do |paths|
    pairs = paths.each_slice(2).to_a
    raise 'Incomplete mount probe' unless pairs.include?(['D', ARGV[2]]) && pairs.include?(['D', ARGV[3]]) &&
                                          pairs.include?(['A', File.dirname(ARGV[3])]) && pairs.include?(['A', '/'])
    ARGV[1] != 'wrong-mount'
  end
  define_singleton_method(:system) do |*command|
    raise 'Unexpected verification command' unless command == [
      '/usr/bin/env', '-i', 'LC_ALL=C', '/usr/bin/perl', ARGV[2], ARGV[3], '--apple', {unsetenv_others: true}
    ]
    puts 'verified immutable payload'
    ARGV[1] != 'rejected'
  end
end
ios ? flutter_additional_ios_build_settings(target) : flutter_additional_macos_build_settings(target)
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
key = ios ? 'FRAMEWORK_SEARCH_PATHS[sdk=iphoneos*]' : 'FRAMEWORK_SEARCH_PATHS'
configs.each { |config| puts config.build_settings[key] }
''';
      ProcessResult run(String outcome, {bool ios = false}) =>
          Process.runSync('/usr/bin/ruby', <String>[
            '-e',
            ruby,
            scripts.childFile('podhelper.rb').path,
            outcome,
            provider.path,
            flutter.parent.path,
            if (ios) 'ios',
          ], includeParentEnvironment: false);
      final ProcessResult accepted = run('verified');
      expect(accepted.exitCode, 0, reason: '${accepted.stderr}');
      expect(
        (accepted.stdout as String)
            .split('\n')
            .where((String row) => row.contains('darwin-x64-release')),
        hasLength(3),
      );
      expect(run('rejected').exitCode, isNot(0));
      final ProcessResult writable = run('writable-ancestor');
      expect(writable.exitCode, isNot(0));
      expect(writable.stderr, contains('enrolled build account'));
      expect(writable.stdout, isEmpty);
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

      final Directory xcframework = artifactCache
          .childDirectory('ios-release')
          .childDirectory('Flutter.xcframework');
      xcframework
          .childDirectory('ios-arm64')
          .childDirectory('Flutter.framework')
          .childFile('Flutter')
          .createSync(recursive: true);
      expect(run('verified', ios: true).exitCode, isNot(0));
      lock.writeAsStringSync('local_scope $shorebirdIosAotLinkScope\n');
      final ProcessResult ios = run('verified', ios: true);
      expect(ios.exitCode, 0, reason: '${ios.stderr}');
      expect(
        'ios-release/Flutter.xcframework/ios-arm64'.allMatches(ios.stdout as String),
        hasLength(3),
      );
      expect(run('rejected', ios: true).exitCode, isNot(0));
      expect(run('wrong-mount', ios: true).exitCode, isNot(0));
      xcframework.childDirectory('ios-arm64_x86_64-simulator').createSync();
      expect(run('verified', ios: true).exitCode, isNot(0));

      lock.deleteSync();
      artifactCache
          .childDirectory('ios')
          .childDirectory('Flutter.xcframework')
          .childDirectory('ios-arm64')
          .createSync(recursive: true);
      final ProcessResult ordinaryIos = run('real-owner', ios: true);
      expect(ordinaryIos.exitCode, 0, reason: '${ordinaryIos.stderr}');
      expect(
        (ordinaryIos.stdout as String).split('\n').first,
        contains('ios/Flutter.xcframework/ios-arm64'),
      );
      framework('darwin-x64').createSync(recursive: true);
      final ProcessResult ordinary = run('real-owner');
      expect(ordinary.exitCode, 0, reason: '${ordinary.stderr}');
      expect((ordinary.stdout as String).split('\n').first, contains('darwin-x64/'));
    },
    skip: !const LocalPlatform().isMacOS,
  );

  for (final ShorebirdSignedApple target in ShorebirdSignedApple.values) {
    testWithoutContext(
      'CocoaPods checks the pinned CLI before verifying the installed ${target.name} framework',
      () {
        final fs = LocalFileSystem.test(signals: FakeSignals());
        addTearDown(fs.dispose);
        final Directory temporary = fs.systemTempDirectory.createTempSync('shorebird-signed-pods');
        addTearDown(() => temporary.deleteSync(recursive: true));
        final Directory mount = fs.directory(temporary.resolveSymbolicLinksSync());
        final File helper = mount.childFile('shorebird_podhelper.rb');
        final File source = fs.file(
          fs.path.join(
            const LocalPlatform().environment['FLUTTER_ROOT']!,
            'packages/flutter_tools/bin/shorebird_podhelper.rb',
          ),
        );
        const ruby = r'''
require ARGV[0]
require 'fileutils'
mount = File.dirname(ARGV[0])
root = File.join(mount, 'a' * 64, 'darwin-arm64')
flutter = File.join(root, 'flutter')
internal = File.join(flutter, 'bin', 'internal')
metadata = File.join(root, '.shorebird-install')
cache = File.join(flutter, 'bin', 'cache')
platform = ARGV[2].to_sym
other = platform == :ios ? :macos : :ios
layout = "shorebird-apple-signed-#{platform}-v1"
scopes = {ios: 'darwin-arm64-ios-arm64-aot-link', macos: 'darwin-arm64-macos-arm64-interpreter-full'}
framework = if platform == :ios
              File.join(cache, 'artifacts/engine/ios-release/Flutter.xcframework/ios-arm64/Flutter.framework/Flutter')
            else
              File.join(cache, 'artifacts/engine/darwin-x64-release/FlutterMacOS.xcframework/macos-arm64/FlutterMacOS.framework/Versions/A/FlutterMacOS')
            end
FileUtils.mkdir_p([internal, metadata, File.join(cache, 'shorebird'), File.dirname(framework)])
scope = scopes.fetch(ARGV[1] == 'wrong-scope' ? other : platform)
File.write(File.join(internal, 'shorebird_dart_sdk.pins'), "local_scope #{scope}\n")
File.write(File.join(metadata, "signed-#{platform}.json"), '{}')
conflict = File.join(metadata, "signed-#{other}.json")
FileUtils.rm_f(conflict)
File.write(conflict, '{}') if ARGV[1] == 'conflict'
layout = "shorebird-apple-signed-#{other}-v1" if ARGV[1] == 'wrong-layout'
File.write(File.join(metadata, 'cache-authority.json'), %({"build_uid":#{Process.uid},"layout":"#{layout}","schema_version":1}))
File.write(File.join(cache, 'shorebird', 'layout'), layout + "\n")
File.write(framework, 'engine')
cli = File.join(mount, 'shorebird')
File.write(cli, 'fixture')
File.chmod(0755, cli)
unless ARGV[1] == 'writable'
  define_singleton_method(:shorebird_signed_apple_mount?) { |m, paths| m == mount && paths.include?(framework) }
end
define_singleton_method(:system) do |*command|
  raise 'unclean environment' unless command.shift(3) == ['/usr/bin/env', '-i', 'LC_ALL=C'] &&
                                    command.pop == {unsetenv_others: true}
  case command[0]
  when '/usr/bin/perl'
    raise 'unexpected verifier' unless command[1, 2] == ['-T', '-e']
    Kernel.system('/usr/bin/env', '-i', 'LC_ALL=C', *command, unsetenv_others: true)
  when '/usr/bin/codesign'
    raise 'bad signature check' unless command[1, 3] == ['--verify', '--strict', '-R'] &&
      command[4].start_with?("=anchor apple generic and identifier \"org.open-shorebird.signed-#{platform}-cli\"") &&
      command[4].end_with?('certificate leaf = H"' + 'B'*40 + '"') && command[5] == cli
    puts 'signature'
    ARGV[1] != 'signature'
  when cli
    raise 'bad verification path' unless command == [cli, '--verify-install', root, framework]
    puts 'inventory'
    ARGV[1] != 'inventory'
  else
    raise 'unexpected candidate execution'
  end
end
2.times { raise 'ordinary fallback' unless shorebird_apple_release_only?(flutter, platform) }
''';
        ProcessResult run(String mode) => Process.runSync('/usr/bin/ruby', <String>[
          '-e',
          ruby,
          helper.path,
          mode,
          target.name,
        ], includeParentEnvironment: false);
        helper.writeAsStringSync(source.readAsStringSync());
        final ProcessResult unpinned = run('unpinned');
        expect(unpinned.exitCode, isNot(0));
        expect(unpinned.stdout, isEmpty);
        helper.writeAsStringSync(
          source.readAsStringSync().replaceFirst('__SHOREBIRD_SIGNED_IOS_IDENTITY__', 'B' * 40),
        );
        for (final mode in <String>['writable', 'wrong-scope', 'wrong-layout', 'conflict']) {
          final ProcessResult rejected = run(mode);
          expect(rejected.exitCode, isNot(0), reason: mode);
          expect(rejected.stdout, isEmpty, reason: mode);
        }
        final ProcessResult signature = run('signature');
        expect(signature.exitCode, isNot(0));
        expect(signature.stdout, 'signature\n');
        final ProcessResult inventory = run('inventory');
        expect(inventory.exitCode, isNot(0));
        expect(inventory.stdout, 'signature\ninventory\n');
        final ProcessResult accepted = run('verified');
        expect(accepted.exitCode, 0, reason: '${accepted.stderr}');
        expect(accepted.stdout, 'signature\ninventory\n');
      },
      skip: !const LocalPlatform().isMacOS,
    );
  }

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
