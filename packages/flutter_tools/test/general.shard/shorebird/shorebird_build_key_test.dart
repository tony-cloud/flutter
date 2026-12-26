// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';

import 'package:analyzer/dart/analysis/utilities.dart';
import 'package:analyzer/dart/ast/ast.dart';
import 'package:analyzer/dart/ast/visitor.dart';
import 'package:file/local.dart' as local;
import 'package:file/memory.dart';
import 'package:flutter_tools/src/artifacts.dart';
import 'package:flutter_tools/src/base/file_system.dart';
import 'package:flutter_tools/src/base/logger.dart';
import 'package:flutter_tools/src/base/platform.dart';
import 'package:flutter_tools/src/build_info.dart';
import 'package:flutter_tools/src/build_system/build_system.dart';
import 'package:flutter_tools/src/build_system/targets/android.dart';
import 'package:flutter_tools/src/build_system/targets/assets.dart';
import 'package:flutter_tools/src/build_system/targets/common.dart';
import 'package:flutter_tools/src/build_system/targets/ios.dart';
import 'package:flutter_tools/src/build_system/targets/linux.dart';
import 'package:flutter_tools/src/build_system/targets/macos.dart';
import 'package:flutter_tools/src/build_system/targets/web.dart';
import 'package:flutter_tools/src/build_system/targets/windows.dart';
import 'package:flutter_tools/src/shorebird/shorebird_aot_link.dart';
import 'package:flutter_tools/src/shorebird/shorebird_build_key.dart';
import 'package:flutter_tools/src/shorebird/shorebird_build_manifest.dart';
import 'package:flutter_tools/src/shorebird/shorebird_dd.dart';
import 'package:flutter_tools/src/shorebird/shorebird_yaml.dart';
import 'package:flutter_tools/src/web/compile.dart';
import 'package:unified_analytics/unified_analytics.dart';

import '../../src/common.dart';
import '../../src/context.dart';
import '../../src/shorebird_replacement.dart';

const _keyA = 'PUBLIC-KEY-AAAA';
const _keyB = 'PUBLIC-KEY-BBBB';
const _token = 'SECRET-TOKEN-VALUE';
const _ddMaxBytes = '9876543';

void main() {
  late FileSystem fileSystem;

  setUp(() {
    fileSystem = MemoryFileSystem.test();
  });

  Environment environmentWith(Map<String, String> processEnvironment) {
    return Environment.test(
      fileSystem.currentDirectory,
      outputDir: fileSystem.directory('output'),
      artifacts: Artifacts.test(),
      processManager: FakeProcessManager.any(),
      fileSystem: fileSystem,
      logger: BufferLogger.test(),
      platform: FakePlatform(environment: processEnvironment),
      defines: <String, String>{kBuildMode: BuildMode.release.cliName},
    );
  }

  group('ShorebirdPublicKeyBuildKey', () {
    late FlutterBuildSystem buildSystem;
    late _CompileShorebirdYaml target;

    setUp(() {
      buildSystem = FlutterBuildSystem(
        fileSystem: fileSystem,
        logger: BufferLogger.test(),
        platform: FakePlatform(),
      );
      target = _CompileShorebirdYaml();
      fileSystem.file('shorebird.yaml').writeAsStringSync('app_id: fake-app-id\n');
    });

    /// Builds [target] and returns whether it ran rather than being skipped.
    Future<bool> build(Map<String, String> processEnvironment) async {
      final BuildResult result = await buildSystem.build(
        target,
        environmentWith(processEnvironment),
      );
      expect(result.success, isTrue);
      return !result.performance[target.name]!.skipped;
    }

    String compiled() => environmentWith(
      const <String, String>{},
    ).outputDir.childFile('shorebird.yaml').readAsStringSync();

    testUsingContext(
      'reruns only when SHOREBIRD_PUBLIC_KEY changes',
      () async {
        expect(await build(const <String, String>{}), isTrue);
        expect(compiled(), isNot(contains('patch_public_key')));
        expect(await build(const <String, String>{}), isFalse);

        expect(await build(const <String, String>{kShorebirdPublicKeyEnvVar: _keyA}), isTrue);
        expect(compiled(), contains('patch_public_key: $_keyA'));
        expect(await build(const <String, String>{kShorebirdPublicKeyEnvVar: _keyA}), isFalse);

        expect(await build(const <String, String>{kShorebirdPublicKeyEnvVar: _keyB}), isTrue);
        expect(compiled(), contains('patch_public_key: $_keyB'));

        expect(await build(const <String, String>{}), isTrue);
        expect(compiled(), isNot(contains('patch_public_key')));

        // Other variables, such as the CI credential, are not tracked.
        expect(await build(const <String, String>{'SHOREBIRD_TOKEN': _token}), isFalse);
      },
      overrides: <Type, Generator>{
        FileSystem: () => fileSystem,
        ProcessManager: () => FakeProcessManager.any(),
      },
    );

    testUsingContext(
      'never writes the raw values to the build directory',
      () async {
        await build(const <String, String>{
          kShorebirdPublicKeyEnvVar: _keyA,
          kShorebirdDdMaxBytesEnvVar: _ddMaxBytes,
          'SHOREBIRD_TOKEN': _token,
        });
        final Directory buildDir = environmentWith(const <String, String>{}).rootBuildDir;
        final List<File> files = buildDir.listSync(recursive: true).whereType<File>().toList();
        // The stamp and the file cache, at least.
        expect(
          files.map((File file) => file.basename),
          containsAll(<String>['${target.name}.stamp', '.filecache']),
        );
        for (final file in files) {
          final contents = String.fromCharCodes(file.readAsBytesSync());
          expect(contents, isNot(contains(_keyA)), reason: file.path);
          expect(contents, isNot(contains(_ddMaxBytes)), reason: file.path);
          expect(contents, isNot(contains(_token)), reason: file.path);
        }
      },
      overrides: <Type, Generator>{
        FileSystem: () => fileSystem,
        ProcessManager: () => FakeProcessManager.any(),
      },
    );
  });

  group('buildKeyFor', () {
    final noValues = <String, String>{};
    final withKey = <String, String>{kShorebirdPublicKeyEnvVar: _keyA};
    final withDd = <String, String>{kShorebirdDdMaxBytesEnvVar: '100000'};
    final withToken = <String, String>{'SHOREBIRD_TOKEN': _token};
    final withLegacyLinker = <String, String>{kShorebirdLegacyAotToolsEnvVar: '1'};

    bool changes(Target target, Map<String, String> processEnvironment) =>
        target.buildKeyFor(environmentWith(processEnvironment)) !=
        target.buildKeyFor(environmentWith(noValues));

    test('linked iOS targets track release sidecar contents at a reused path', () {
      final File sidecar = fileSystem.file('/App.link')..writeAsStringSync('first');
      final env = <String, String>{
        kShorebirdAotLinkBaseEnvVar: sidecar.path,
        kShorebirdSelectionProtocolEnvVar: '3',
      };
      fileSystem.file('shorebird.yaml').writeAsStringSync('aot_patch_runtime_mode: ios-aot-link');
      final Environment build = environmentWith(env)..defines[kTargetPlatform] = 'ios';
      for (final target in const <Target>[AotAssemblyRelease(), ReleaseIosApplicationBundle()]) {
        sidecar.writeAsStringSync('first');
        final String before = target.buildKeyFor(build)!;
        expect(before, isNot(contains(sidecar.path)));
        sidecar.writeAsStringSync('other');
        expect(target.buildKeyFor(build), isNot(before));
      }
    });

    for (final mode in <BuildMode>[BuildMode.debug, BuildMode.profile, BuildMode.release]) {
      test('hardened Android ${mode.cliName} assets track every jar and the NDK strip tool', () {
        final AndroidAssetBundle target = mode == BuildMode.debug
            ? const DebugAndroidApplication()
            : const AotAndroidAssetBundle();
        final File first = fileSystem.file('/arm.jar')..writeAsStringSync('arm');
        final File second = fileSystem.file('/arm64.jar')..writeAsStringSync('arm64');
        final File tool = fileSystem.file('/llvm-strip')..writeAsStringSync('NDK');
        final env = <String, String>{
          kShorebirdAndroidEngineJarsEnvVar: jsonEncode(<String>[first.path, second.path]),
          kShorebirdAndroidEngineStripEnvVar: tool.path,
        };
        String? key() =>
            target.buildKeyFor(environmentWith(env)..defines[kBuildMode] = mode.cliName);
        expect(
          key(),
          target.buildKeyFor(environmentWith(noValues)..defines[kBuildMode] = mode.cliName),
        );
        for (final profile in <String>['hardened', 'hardened-diversified']) {
          env[kShorebirdSecurityProfileEnvVar] = profile;
          expect(changes(const CopyAssets(), env), isFalse);
          final String before = key()!;
          expect(key(), before);
          expect(before, isNot(contains(tool.path)));
          expect(before, isNot(contains(first.path)));
          for (final file in <File>[first, second, tool]) {
            final String value = file.readAsStringSync();
            file.writeAsStringSync('x' * value.length);
            expect(key(), isNot(before), reason: file.path);
            file.writeAsStringSync(value);
            expect(key(), before);
          }
          final String all = env[kShorebirdAndroidEngineJarsEnvVar]!;
          env[kShorebirdAndroidEngineJarsEnvVar] = jsonEncode(<String>[first.path]);
          expect(key(), isNot(before));
          env[kShorebirdAndroidEngineJarsEnvVar] = all;
        }
        tool.deleteSync();
        expect(key, throwsFormatException);
      });
    }

    test('baseline policy overrides invalidate asset stamps without secrets', () {
      const target = CopyAssets();
      final String? before = target.buildKeyFor(
        environmentWith(<String, String>{'SHOREBIRD_AOT_BASE_SNAPSHOT_HASH': 'a' * 64}),
      );
      final String? after = target.buildKeyFor(
        environmentWith(<String, String>{'SHOREBIRD_AOT_BASE_SNAPSHOT_HASH': 'b' * 64}),
      );
      expect(before, isNot(after));
      expect(before, isNot(contains('a' * 64)));
      expect(changes(target, <String, String>{'SHOREBIRD_AOT_PATCH_KEY_HEX': _token}), isFalse);
    });

    test('switching iOS interpreter mode invalidates cached kernel', () {
      const target = KernelSnapshot();
      final Environment environment = environmentWith(noValues);
      environment.defines[kTargetPlatform] = 'ios';
      final String? before = target.buildKeyFor(environment);
      fileSystem
          .file('shorebird.yaml')
          .writeAsStringSync('aot_patch_runtime_mode: dart-bytecode-interpreter\n');
      expect(target.buildKeyFor(environment), isNot(before));
      environment.defines[kTargetPlatform] = 'android-arm64';
      expect(target.buildKeyFor(environment), before);
    });

    test('structural profile invalidates iOS kernel and AOT output', () {
      final Environment environment = environmentWith(noValues);
      environment.defines[kTargetPlatform] = 'ios';
      final File config = environment.projectDir.childFile('shorebird.yaml');
      // Build keys read the explicit project directory, not the process cwd.
      fileSystem.currentDirectory = fileSystem.directory('/elsewhere')..createSync();
      for (final target in const <Target>[
        KernelSnapshot(),
        AotAssemblyRelease(),
        AotAssemblyProfile(),
      ]) {
        config.writeAsStringSync('aot_patch_runtime_mode: dart-bytecode-interpreter\n');
        final String? bodyOnly = target.buildKeyFor(environment);
        config.writeAsStringSync(
          'aot_patch_runtime_mode: dart-bytecode-interpreter\n'
          'aot_patch_structural_updates: false\n',
        );
        expect(target.buildKeyFor(environment), bodyOnly, reason: target.name);
        config.writeAsStringSync(
          'aot_patch_runtime_mode: dart-bytecode-interpreter\n'
          'aot_patch_structural_updates: true\n',
        );
        expect(target.buildKeyFor(environment), isNot(bodyOnly), reason: target.name);
        environment.defines[kTargetPlatform] = 'android-arm64';
        final String? android = target.buildKeyFor(environment);
        config.writeAsStringSync('aot_patch_runtime_mode: dart-bytecode-interpreter\n');
        expect(target.buildKeyFor(environment), android, reason: target.name);
        environment.defines[kTargetPlatform] = 'ios';
        expect(target.buildKeyFor(environment), bodyOnly, reason: target.name);
      }
    });

    test('full replacement bytes and host ABI invalidate kernel, AOT and assets', () {
      fileSystem
          .file('shorebird.yaml')
          .writeAsStringSync(
            'aot_patch_runtime_mode: dart-bytecode-interpreter\naot_patch_full_replacement: true\n',
          );
      for (final target in const <Target>[
        KernelSnapshot(),
        AotAssemblyRelease(),
        AotAssemblyProfile(),
        CopyAssets(),
        ReleaseIosApplicationBundle(),
      ]) {
        final String hostAbi = writeShorebirdReplacementHost(fileSystem, Artifacts.test());
        Environment environment = environmentWith(
          writeShorebirdReplacementBase(fileSystem, hostAbi: hostAbi),
        );
        environment.defines[kTargetPlatform] = 'ios';
        final String? before = target.buildKeyFor(environment);
        environment = environmentWith(
          writeShorebirdReplacementBase(fileSystem, content: 2, hostAbi: hostAbi),
        );
        environment.defines[kTargetPlatform] = 'ios';
        final String? changedBytes = target.buildKeyFor(environment);
        expect(changedBytes, isNot(before), reason: target.name);
        environment = environmentWith(
          writeShorebirdReplacementBase(
            fileSystem,
            content: 2,
            hostAbi: writeShorebirdReplacementHost(fileSystem, Artifacts.test(), content: 2),
          ),
        );
        environment.defines[kTargetPlatform] = 'ios';
        expect(target.buildKeyFor(environment), isNot(changedBytes), reason: target.name);
        expect(before, isNot(contains('/private/base.sbr')));
        expect(before, isNot(contains('a' * 64)));
      }
    });

    test('macOS full profile tracks base and selected host artifacts across all stages', () {
      final artifacts = Artifacts.testLocalEngine(
        localEngine: '/engine/macos_release_arm64',
        localEngineHost: '/engine/host',
      );
      fileSystem.file('/engine/macos_release_arm64/args.gn')
        ..createSync(recursive: true)
        ..writeAsStringSync(shorebirdMacOSReplacementArgs);
      fileSystem
          .file('shorebird.yaml')
          .writeAsStringSync(
            'aot_patch_runtime_mode: dart-bytecode-interpreter\naot_patch_full_replacement: true\n',
          );
      Environment macEnvironment({int content = 1, int hostContent = 1}) {
        final String host = writeShorebirdReplacementHost(
          fileSystem,
          artifacts,
          targetOS: 'macos',
          content: hostContent,
        );
        return Environment.test(
          fileSystem.currentDirectory,
          outputDir: fileSystem.directory('output'),
          artifacts: artifacts,
          processManager: FakeProcessManager.any(),
          fileSystem: fileSystem,
          logger: BufferLogger.test(),
          platform: FakePlatform(
            environment: writeShorebirdReplacementBase(fileSystem, hostAbi: host, content: content),
          ),
          defines: <String, String>{
            kBuildMode: 'release',
            kTargetPlatform: 'darwin',
            kDarwinArchs: 'arm64',
          },
        );
      }

      for (final target in const <Target>[
        KernelSnapshot(),
        CompileMacOSFramework(),
        ReleaseMacOSBundleFlutterAssets(),
      ]) {
        final Environment environment = macEnvironment();
        final String? before = target.buildKeyFor(environment);
        final String? changedBase = target.buildKeyFor(macEnvironment(content: 2));
        expect(changedBase, isNot(before), reason: target.name);
        expect(
          target.buildKeyFor(macEnvironment(content: 2, hostContent: 2)),
          isNot(changedBase),
          reason: target.name,
        );
        environment.defines.remove(kDarwinArchs);
        expect(() => target.buildKeyFor(environment), throwsFormatException, reason: target.name);
      }
    });

    test('asset bundling targets track SHOREBIRD_PUBLIC_KEY only', () {
      final assetTargets = <Target>[
        const CopyAssets(),
        const CopyFlutterBundle(),
        const AotAndroidAssetBundle(),
        const DebugAndroidApplication(),
        const ReleaseIosApplicationBundle(),
        const ReleaseMacOSBundleFlutterAssets(),
        const ReleaseBundleLinuxAssets(TargetPlatform.linux_x64),
        const ReleaseBundleWindowsAssets(TargetPlatform.windows_x64),
        WebReleaseBundle(<WebCompilerConfig>[const JsCompilerConfig()], const NoOpAnalytics()),
      ];
      for (final target in assetTargets) {
        expect(changes(target, withKey), isTrue, reason: target.name);
        expect(changes(target, withDd), isFalse, reason: target.name);
        expect(changes(target, withToken), isFalse, reason: target.name);
      }
    });

    test('iOS AOT tracks SHOREBIRD_DD_MAX_BYTES', () {
      const target = AotAssemblyRelease();
      expect(changes(target, withDd), isTrue);
      expect(changes(target, <String, String>{kShorebirdDdMaxBytesEnvVar: '0'}), isFalse);
      expect(changes(target, withKey), isFalse);
      expect(changes(target, withToken), isFalse);
      expect(target.buildKeyFor(environmentWith(withDd)), isNot(contains('100000')));
    });

    test('Apple AOT tracks the explicit legacy native linker opt-in', () {
      for (final target in const <Target>[AotAssemblyRelease(), CompileMacOSFramework()]) {
        expect(changes(target, withLegacyLinker), isTrue, reason: target.name);
        expect(
          changes(target, <String, String>{kShorebirdLegacyAotToolsEnvVar: '0'}),
          isFalse,
          reason: target.name,
        );
      }
    });

    test('compilation targets track neither', () {
      const otherTargets = <Target>[
        KernelSnapshot(),
        AotElfRelease(TargetPlatform.linux_x64),
        androidArm64Release,
        CompileMacOSFramework(),
      ];
      for (final target in otherTargets) {
        for (final processEnvironment in <Map<String, String>>[withKey, withDd, withToken]) {
          expect(changes(target, processEnvironment), isFalse, reason: target.name);
        }
        if (target is! CompileMacOSFramework) {
          expect(changes(target, withLegacyLinker), isFalse, reason: target.name);
        }
      }
    });
  });

  test('every target that calls copyAssets mixes in ShorebirdPublicKeyBuildKey', () {
    // copyAssets writes SHOREBIRD_PUBLIC_KEY into the generated shorebird.yaml,
    // so a target that calls it without the mixin skips when the key changes
    // and ships the previous key. This catches a new upstream caller.
    const FileSystem localFileSystem = local.LocalFileSystem();
    final Directory targetsDir = localFileSystem.directory(
      localFileSystem.path.join(
        getFlutterRoot(),
        'packages',
        'flutter_tools',
        'lib',
        'src',
        'build_system',
        'targets',
      ),
    );
    final callers = <String>{};
    final missingMixin = <String>[];
    for (final File file in targetsDir.listSync().whereType<File>()) {
      if (!file.path.endsWith('.dart')) {
        continue;
      }
      final CompilationUnit unit = parseString(
        content: file.readAsStringSync(),
        path: file.path,
        throwIfDiagnostics: false,
      ).unit;
      for (final ClassDeclaration declaration in unit.declarations.whereType<ClassDeclaration>()) {
        final finder = _CopyAssetsCallFinder();
        declaration.accept(finder);
        if (!finder.found) {
          continue;
        }
        final String name = declaration.namePart.typeName.lexeme;
        callers.add(name);
        final bool hasMixin =
            declaration.withClause?.mixinTypes.any(
              (NamedType type) => type.name.lexeme == 'ShorebirdPublicKeyBuildKey',
            ) ??
            false;
        if (!hasMixin) {
          missingMixin.add('$name (${file.basename})');
        }
      }
    }
    // Guards against the scan silently finding nothing.
    expect(
      callers,
      containsAll(<String>[
        'CopyAssets',
        'CopyFlutterBundle',
        'AndroidAssetBundle',
        'IosAssetBundle',
        'MacOSBundleFlutterAssets',
        'BundleLinuxAssets',
        'BundleWindowsAssets',
        'WebReleaseBundle',
      ]),
    );
    expect(missingMixin, isEmpty, reason: 'These call copyAssets without the mixin.');
  });
}

/// Records whether a node contains a call to `copyAssets`.
class _CopyAssetsCallFinder extends RecursiveAstVisitor<void> {
  bool found = false;

  @override
  void visitMethodInvocation(MethodInvocation node) {
    if (node.methodName.name == 'copyAssets') {
      found = true;
    }
    super.visitMethodInvocation(node);
  }
}

/// Compiles shorebird.yaml into the output directory the way `copyAssets`
/// does, with no other inputs.
class _CompileShorebirdYaml extends Target with ShorebirdPublicKeyBuildKey {
  @override
  String get name => 'compile_shorebird_yaml';

  @override
  List<Target> get dependencies => const <Target>[];

  @override
  List<Source> get inputs => const <Source>[Source.pattern('{PROJECT_DIR}/shorebird.yaml')];

  @override
  List<Source> get outputs => const <Source>[Source.pattern('{OUTPUT_DIR}/shorebird.yaml')];

  @override
  Future<void> build(Environment environment) async {
    final File output = environment.outputDir.childFile('shorebird.yaml')
      ..parent.createSync(recursive: true);
    environment.projectDir.childFile('shorebird.yaml').copySync(output.path);
    updateShorebirdYaml(null, output.path, environment: environment.platform.environment);
  }
}
