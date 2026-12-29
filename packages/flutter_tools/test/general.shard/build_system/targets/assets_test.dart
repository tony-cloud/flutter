// Copyright 2014 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:async';
import 'dart:convert';

import 'package:args/args.dart';
import 'package:collection/collection.dart' show IterableExtension;
import 'package:file/memory.dart';
import 'package:file_testing/file_testing.dart';
import 'package:flutter_tools/src/artifacts.dart';
import 'package:flutter_tools/src/base/file_system.dart';
import 'package:flutter_tools/src/base/logger.dart';
import 'package:flutter_tools/src/base/platform.dart';
import 'package:flutter_tools/src/base/user_messages.dart';
import 'package:flutter_tools/src/build_info.dart';
import 'package:flutter_tools/src/build_system/build_system.dart';
import 'package:flutter_tools/src/build_system/depfile.dart';
import 'package:flutter_tools/src/build_system/targets/assets.dart';
import 'package:flutter_tools/src/cache.dart';
import 'package:flutter_tools/src/globals.dart' as globals;
import 'package:flutter_tools/src/shorebird/shorebird_native_assets.dart';
import 'package:flutter_tools/src/shorebird/shorebird_selection.dart';
import 'package:flutter_tools/src/shorebird/shorebird_yaml.dart';
import 'package:yaml/yaml.dart';

import '../../../src/common.dart';
import '../../../src/context.dart';
import '../../../src/fake_process_manager.dart';
import '../../../src/package_config.dart';
import '../../../src/shorebird_replacement.dart';

void main() {
  late Environment environment;
  late FileSystem fileSystem;
  late BufferLogger logger;

  setUp(() {
    fileSystem = MemoryFileSystem.test();
    logger = BufferLogger.test();
    environment = Environment.test(
      fileSystem.currentDirectory,
      processManager: FakeProcessManager.any(),
      artifacts: Artifacts.test(),
      fileSystem: fileSystem,
      logger: logger,
      platform: FakePlatform(),
      defines: <String, String>{kBuildMode: BuildMode.debug.cliName},
    );
    fileSystem.file(environment.buildDir.childFile('app.dill')).createSync(recursive: true);
    fileSystem
        .file(environment.buildDir.childFile('native_assets.json'))
        .createSync(recursive: true);
    fileSystem
        .file('packages/flutter_tools/lib/src/build_system/targets/assets.dart')
        .createSync(recursive: true);
    fileSystem.file('assets/foo/bar.png').createSync(recursive: true);
    fileSystem.file('assets/wildcard/#bar.png').createSync(recursive: true);
    fileSystem.file('pubspec.yaml')
      ..createSync()
      ..writeAsStringSync('''
name: example

flutter:
  assets:
    - assets/foo/bar.png
    - assets/wildcard/
''');
  });

  testUsingContext(
    'includes LICENSE file inputs in dependencies',
    () async {
      writePackageConfigFiles(
        directory: globals.fs.currentDirectory,
        mainLibName: 'example',
        packages: <String, String>{'foo': 'bar'},
      );
      fileSystem.file('bar/LICENSE')
        ..createSync(recursive: true)
        ..writeAsStringSync('THIS IS A LICENSE');

      await const CopyAssets().build(environment);

      final File depfile = environment.buildDir.childFile('flutter_assets.d');

      expect(depfile, exists);

      final Depfile dependencies = environment.depFileService.parse(depfile);

      expect(
        dependencies.inputs.firstWhereOrNull((File file) => file.path == '/bar/LICENSE'),
        isNotNull,
      );
    },
    overrides: <Type, Generator>{
      FileSystem: () => fileSystem,
      ProcessManager: () => FakeProcessManager.any(),
    },
  );

  testUsingContext(
    'Copies files to correct asset directory',
    () async {
      writePackageConfigFiles(directory: globals.fs.currentDirectory, mainLibName: 'example');
      await const CopyAssets().build(environment);

      expect(
        fileSystem.file('${environment.buildDir.path}/flutter_assets/FontManifest.json'),
        exists,
      );
      expect(fileSystem.file('${environment.buildDir.path}/flutter_assets/NOTICES.Z'), exists);
      // See https://github.com/flutter/flutter/issues/35293
      expect(
        fileSystem.file('${environment.buildDir.path}/flutter_assets/assets/foo/bar.png'),
        exists,
      );
      // See https://github.com/flutter/flutter/issues/46163
      expect(
        fileSystem.file('${environment.buildDir.path}/flutter_assets/assets/wildcard/%23bar.png'),
        exists,
      );
    },
    overrides: <Type, Generator>{
      FileSystem: () => fileSystem,
      ProcessManager: () => FakeProcessManager.any(),
    },
  );

  group(
    "Only copies assets with a flavor if the assets' flavor matches the flavor in the environment",
    () {
      testUsingContext(
        'When the environment does not have a flavor defined',
        () async {
          fileSystem.file('pubspec.yaml')
            ..createSync()
            ..writeAsStringSync('''
  name: example
  flutter:
    assets:
      - assets/common/
      - path: assets/vanilla/
        flavors:
          - vanilla
      - path: assets/strawberry/
        flavors:
          - strawberry
  ''');
          writePackageConfigFiles(directory: globals.fs.currentDirectory, mainLibName: 'example');

          fileSystem.file('assets/common/image.png').createSync(recursive: true);
          fileSystem.file('assets/vanilla/ice-cream.png').createSync(recursive: true);
          fileSystem.file('assets/strawberry/ice-cream.png').createSync(recursive: true);

          await const CopyAssets().build(environment);

          expect(
            fileSystem.file('${environment.buildDir.path}/flutter_assets/assets/common/image.png'),
            exists,
          );
          expect(
            fileSystem.file(
              '${environment.buildDir.path}/flutter_assets/assets/vanilla/ice-cream.png',
            ),
            isNot(exists),
          );
          expect(
            fileSystem.file(
              '${environment.buildDir.path}/flutter_assets/assets/strawberry/ice-cream.png',
            ),
            isNot(exists),
          );
          expect(
            logger.traceText,
            contains('Skipping assets entry "assets/vanilla/ice-cream.png"'),
          );
          expect(
            logger.traceText,
            contains('Skipping assets entry "assets/strawberry/ice-cream.png"'),
          );
          expect(
            logger.traceText,
            isNot(contains('Skipping assets entry "assets/common/image.png"')),
          );
        },
        overrides: <Type, Generator>{
          FileSystem: () => fileSystem,
          ProcessManager: () => FakeProcessManager.any(),
        },
      );

      testUsingContext(
        'When the environment has a flavor defined',
        () async {
          environment.defines[kFlavor] = 'strawberry';
          fileSystem.file('pubspec.yaml')
            ..createSync()
            ..writeAsStringSync('''
  name: example
  flutter:
    assets:
      - assets/common/
      - path: assets/vanilla/
        flavors:
          - vanilla
      - path: assets/strawberry/
        flavors:
          - strawberry
  ''');
          writePackageConfigFiles(directory: globals.fs.currentDirectory, mainLibName: 'example');

          fileSystem.file('assets/common/image.png').createSync(recursive: true);
          fileSystem.file('assets/vanilla/ice-cream.png').createSync(recursive: true);
          fileSystem.file('assets/strawberry/ice-cream.png').createSync(recursive: true);

          await const CopyAssets().build(environment);

          expect(
            fileSystem.file('${environment.buildDir.path}/flutter_assets/assets/common/image.png'),
            exists,
          );
          expect(
            fileSystem.file(
              '${environment.buildDir.path}/flutter_assets/assets/vanilla/ice-cream.png',
            ),
            isNot(exists),
          );
          expect(
            fileSystem.file(
              '${environment.buildDir.path}/flutter_assets/assets/strawberry/ice-cream.png',
            ),
            exists,
          );
          expect(
            logger.traceText,
            contains('Skipping assets entry "assets/vanilla/ice-cream.png"'),
          );
          expect(
            logger.traceText,
            isNot(contains('Skipping assets entry "assets/strawberry/ice-cream.png"')),
          );
        },
        overrides: <Type, Generator>{
          FileSystem: () => fileSystem,
          ProcessManager: () => FakeProcessManager.any(),
        },
      );
    },
  );

  group("Only compiles shaders with a flavor if the shaders' flavor matches the flavor in the environment", () {
    testUsingContext(
      'When the environment does not have a flavor defined',
      () async {
        // Re-create the environment with the correct process manager for this test.
        environment = Environment.test(
          fileSystem.currentDirectory,
          processManager: globals.processManager,
          artifacts: Artifacts.test(),
          fileSystem: fileSystem,
          logger: BufferLogger.test(),
          platform: FakePlatform(),
          defines: <String, String>{kBuildMode: BuildMode.debug.cliName},
        );

        final artifacts = Artifacts.test();
        final String impellercPath = artifacts.getHostArtifact(HostArtifact.impellerc).path;
        fileSystem.file(impellercPath).createSync(recursive: true);

        fileSystem.file('pubspec.yaml')
          ..createSync()
          ..writeAsStringSync('''
name: example
flutter:
  shaders:
    - shaders/common.frag
    - path: shaders/premium.frag
      flavors:
        - premium
''');
        writePackageConfigFiles(directory: globals.fs.currentDirectory, mainLibName: 'example');

        fileSystem.file('shaders/common.frag').createSync(recursive: true);
        fileSystem.file('shaders/premium.frag').createSync(recursive: true);

        // Manually create expected output files since FakeProcessManager.any() won't create them
        fileSystem
            .file('${environment.buildDir.path}/flutter_assets/shaders/common.frag')
            .createSync(recursive: true);

        await const CopyAssets().build(environment);

        expect(
          fileSystem.file('${environment.buildDir.path}/flutter_assets/shaders/common.frag'),
          exists,
        );
        expect(
          fileSystem.file('${environment.buildDir.path}/flutter_assets/shaders/premium.frag'),
          isNot(exists),
        );
      },
      overrides: <Type, Generator>{
        FileSystem: () => fileSystem,
        ProcessManager: () => FakeProcessManager.any(),
      },
    );

    testUsingContext(
      'When the environment has a matching flavor defined',
      () async {
        // Re-create the environment with the correct process manager for this test.
        environment = Environment.test(
          fileSystem.currentDirectory,
          processManager: globals.processManager,
          artifacts: Artifacts.test(),
          fileSystem: fileSystem,
          logger: BufferLogger.test(),
          platform: FakePlatform(),
          defines: <String, String>{kBuildMode: BuildMode.debug.cliName},
        );

        final artifacts = Artifacts.test();
        final String impellercPath = artifacts.getHostArtifact(HostArtifact.impellerc).path;
        fileSystem.file(impellercPath).createSync(recursive: true);

        environment.defines[kFlavor] = 'premium';
        fileSystem.file('pubspec.yaml')
          ..createSync()
          ..writeAsStringSync('''
name: example
flutter:
  shaders:
    - shaders/common.frag
    - path: shaders/premium.frag
      flavors:
        - premium
''');
        writePackageConfigFiles(directory: globals.fs.currentDirectory, mainLibName: 'example');

        fileSystem.file('shaders/common.frag').createSync(recursive: true);
        fileSystem.file('shaders/premium.frag').createSync(recursive: true);

        // Manually create expected output files since FakeProcessManager.any() won't create them
        fileSystem
            .file('${environment.buildDir.path}/flutter_assets/shaders/common.frag')
            .createSync(recursive: true);
        fileSystem
            .file('${environment.buildDir.path}/flutter_assets/shaders/premium.frag')
            .createSync(recursive: true);

        await const CopyAssets().build(environment);

        expect(
          fileSystem.file('${environment.buildDir.path}/flutter_assets/shaders/common.frag'),
          exists,
        );
        expect(
          fileSystem.file('${environment.buildDir.path}/flutter_assets/shaders/premium.frag'),
          exists,
        );
      },
      overrides: <Type, Generator>{
        FileSystem: () => fileSystem,
        ProcessManager: () => FakeProcessManager.any(),
      },
    );

    testUsingContext(
      'When the environment has a mismatching flavor defined',
      () async {
        // Re-create the environment with the correct process manager for this test.
        environment = Environment.test(
          fileSystem.currentDirectory,
          processManager: globals.processManager,
          artifacts: Artifacts.test(),
          fileSystem: fileSystem,
          logger: BufferLogger.test(),
          platform: FakePlatform(),
          defines: <String, String>{kBuildMode: BuildMode.debug.cliName},
        );

        final artifacts = Artifacts.test();
        final String impellercPath = artifacts.getHostArtifact(HostArtifact.impellerc).path;
        fileSystem.file(impellercPath).createSync(recursive: true);

        environment.defines[kFlavor] = 'free'; // Mismatch
        fileSystem.file('pubspec.yaml')
          ..createSync()
          ..writeAsStringSync('''
name: example
flutter:
  shaders:
    - shaders/common.frag
    - path: shaders/premium.frag
      flavors:
        - premium
''');
        writePackageConfigFiles(directory: globals.fs.currentDirectory, mainLibName: 'example');

        fileSystem.file('shaders/common.frag').createSync(recursive: true);
        fileSystem.file('shaders/premium.frag').createSync(recursive: true);

        // Manually create expected output files for the ones that SHOULD exist
        fileSystem
            .file('${environment.buildDir.path}/flutter_assets/shaders/common.frag')
            .createSync(recursive: true);

        await const CopyAssets().build(environment);

        expect(
          fileSystem.file('${environment.buildDir.path}/flutter_assets/shaders/common.frag'),
          exists,
        );
        expect(
          fileSystem.file('${environment.buildDir.path}/flutter_assets/shaders/premium.frag'),
          isNot(exists),
        );
      },
      overrides: <Type, Generator>{
        FileSystem: () => fileSystem,
        ProcessManager: () => FakeProcessManager.any(),
      },
    );
  });

  group('CopyAssets compiles shorebird.yaml using the environment flavor', () {
    const shorebirdYamlContents = '''
app_id: base-app-id
flavors:
  internal: internal-app-id
  stable: stable-app-id
''';

    void writeProjectWithShorebirdYaml() {
      fileSystem.file('pubspec.yaml')
        ..createSync()
        ..writeAsStringSync('''
name: example
flutter:
  assets:
    - shorebird.yaml
''');
      fileSystem.file('shorebird.yaml')
        ..createSync()
        ..writeAsStringSync(shorebirdYamlContents);
      writePackageConfigFiles(directory: globals.fs.currentDirectory, mainLibName: 'example');
    }

    testUsingContext(
      'falls back to top-level app_id when no flavor is set',
      () async {
        writeProjectWithShorebirdYaml();

        await const CopyAssets().build(environment);

        final File compiled = fileSystem.file(
          '${environment.buildDir.path}/flutter_assets/shorebird.yaml',
        );
        expect(compiled.readAsStringSync(), 'app_id: base-app-id');
      },
      overrides: <Type, Generator>{
        FileSystem: () => fileSystem,
        ProcessManager: () => FakeProcessManager.any(),
      },
    );

    testUsingContext(
      'uses the flavor app_id when flavor is set',
      () async {
        environment.defines[kFlavor] = 'internal';
        writeProjectWithShorebirdYaml();

        await const CopyAssets().build(environment);

        final File compiled = fileSystem.file(
          '${environment.buildDir.path}/flutter_assets/shorebird.yaml',
        );
        expect(compiled.readAsStringSync(), 'app_id: internal-app-id');
      },
      overrides: <Type, Generator>{
        FileSystem: () => fileSystem,
        ProcessManager: () => FakeProcessManager.any(),
      },
    );
  });

  for (final (targetPlatform, targetArch, protocol) in <(TargetPlatform, String, int)>[
    (TargetPlatform.ios, 'arm64', 1),
    (TargetPlatform.ios, 'arm64', 2),
    (TargetPlatform.darwin, 'arm64', 1),
    (TargetPlatform.darwin, 'arm64', 2),
    (TargetPlatform.darwin, 'x64', 1),
    (TargetPlatform.darwin, 'x64', 2),
  ]) {
    testUsingContext(
      'full replacement $targetPlatform/$targetArch/v$protocol copies exact base and compiler descriptor bytes',
      () async {
        final processEnvironment = <String, String>{
          ...writeShorebirdReplacementBase(fileSystem),
          'SHOREBIRD_PUBLIC_KEY': 'publisher',
        };
        if (protocol == 2) {
          processEnvironment[kShorebirdReleaseScopeEnvVar] = jsonEncode(<String, Object?>{
            'app_id': '11111111-1111-4111-8111-111111111111',
            'release_version': '1.0.0+1',
            'platform': targetPlatform == TargetPlatform.ios ? 'ios' : 'macos',
            'arch': targetArch == 'x64' ? 'x86_64' : 'aarch64',
            'base_artifact_hash': processEnvironment[kShorebirdAotBaseSnapshotHashEnvVar],
            'host_abi_hash': processEnvironment['SHOREBIRD_AOT_HOST_ABI'],
            'runtime_profile': 'interpreter-full',
          });
          processEnvironment[kShorebirdInterpreterBaseEnvVar] =
              processEnvironment['SHOREBIRD_AOT_REPLACEMENT_BASE']!;
        }
        environment = Environment.test(
          fileSystem.currentDirectory,
          processManager: FakeProcessManager.any(),
          artifacts: Artifacts.test(),
          fileSystem: fileSystem,
          logger: logger,
          platform: FakePlatform(environment: processEnvironment),
          defines: <String, String>{
            kBuildMode: 'release',
            kTargetPlatform: targetPlatform == TargetPlatform.ios ? 'ios' : 'darwin',
            if (targetPlatform == TargetPlatform.darwin)
              kDarwinArchs: targetArch == 'x64' ? 'x86_64' : 'arm64',
          },
        );
        fileSystem
            .file('pubspec.yaml')
            .writeAsStringSync('name: example\nflutter:\n  assets:\n    - shorebird.yaml\n');
        fileSystem
            .file('shorebird.yaml')
            .writeAsStringSync(
              'app_id: 11111111-1111-4111-8111-111111111111\naot_patch_runtime_mode: dart-bytecode-interpreter\n'
              'aot_patch_full_replacement: true\n'
              '${protocol == 2 ? 'selection_protocol: 2\naot_patch_app_build_id: 1.0.0+1\n' : ''}',
            );
        writePackageConfigFiles(directory: globals.fs.currentDirectory, mainLibName: 'example');
        final File descriptor = environment.buildDir.childFile(kShorebirdNativeAssetsDescriptor)
          ..createSync(recursive: true)
          ..writeAsStringSync(
            '{"schema":1,"target":"${targetPlatform == TargetPlatform.ios ? 'ios' : 'macos'}_$targetArch","carrier_present":true,'
            '"mapping_sha256":"${'a' * 64}"}\n',
          );
        // Bundling consumes the compiler result, never the YAML that produced it.
        fileSystem.file('/native_assets.yaml').writeAsStringSync('malformed: [');
        await const CopyAssets().build(environment, targetPlatform: targetPlatform);
        final File base = fileSystem.file('/private/base.sbr');
        final Directory assets = environment.buildDir.childDirectory('flutter_assets');
        expect(
          assets.childFile('shorebird_replacement_base.sbr').readAsBytesSync(),
          base.readAsBytesSync(),
        );
        if (protocol == 2) {
          final wireArch = targetArch == 'x64' ? 'x86_64' : 'aarch64';
          final os = targetPlatform == TargetPlatform.ios ? 'ios' : 'macos';
          final File scope = assets.childFile('shorebird_release_scope_${os}_$wireArch.json');
          expect(
            jsonDecode(scope.readAsStringSync()),
            jsonDecode(processEnvironment[kShorebirdReleaseScopeEnvVar]!),
          );
          expect(
            assets.listSync().whereType<File>().where(
              (File file) => file.basename.startsWith('shorebird_release_scope_'),
            ),
            hasLength(1),
          );
        }
        final compiled = loadYaml(assets.childFile('shorebird.yaml').readAsStringSync()) as YamlMap;
        expect(compiled['aot_patch_replacement_base'], 'shorebird_replacement_base.sbr');
        final Depfile dependencies = environment.depFileService.parse(
          environment.buildDir.childFile('flutter_assets.d'),
        );
        expect(dependencies.inputs.map((File file) => file.path), contains(base.path));
        expect(dependencies.inputs.map((File file) => file.path), contains(descriptor.path));
        expect(
          assets.childFile(kShorebirdNativeAssetsDescriptor).readAsBytesSync(),
          descriptor.readAsBytesSync(),
        );
        expect(
          dependencies.outputs.map((File file) => file.path),
          contains(assets.childFile(kShorebirdNativeAssetsDescriptor).path),
        );
        expect(
          dependencies.outputs.map((File file) => file.path),
          contains(assets.childFile('shorebird_replacement_base.sbr').path),
        );
        environment.defines[kBuildMode] = 'debug';
        await expectLater(
          const CopyAssets().build(environment, targetPlatform: targetPlatform),
          throwsFormatException,
        );
      },
      overrides: <Type, Generator>{
        FileSystem: () => fileSystem,
        ProcessManager: () => FakeProcessManager.any(),
      },
    );
  }

  for (final descriptorContents in <String?>[
    null,
    'not json',
    '{"schema":1,"target":"ios_arm64","carrier_present":true}',
    '{"schema":1,"target":"ios_x64","carrier_present":false}',
  ]) {
    testUsingContext(
      'full replacement refuses missing or invalid compiler descriptor: $descriptorContents',
      () async {
        environment = Environment.test(
          fileSystem.currentDirectory,
          processManager: FakeProcessManager.any(),
          artifacts: Artifacts.test(),
          fileSystem: fileSystem,
          logger: logger,
          platform: FakePlatform(environment: writeShorebirdReplacementBase(fileSystem)),
          defines: <String, String>{kBuildMode: 'release', kTargetPlatform: 'ios'},
        );
        fileSystem
            .file('pubspec.yaml')
            .writeAsStringSync('name: example\nflutter:\n  assets:\n    - shorebird.yaml\n');
        fileSystem
            .file('shorebird.yaml')
            .writeAsStringSync(
              'app_id: app\naot_patch_runtime_mode: dart-bytecode-interpreter\n'
              'aot_patch_full_replacement: true\n',
            );
        writePackageConfigFiles(directory: globals.fs.currentDirectory, mainLibName: 'example');
        if (descriptorContents != null) {
          environment.buildDir.childFile(kShorebirdNativeAssetsDescriptor)
            ..createSync(recursive: true)
            ..writeAsStringSync(descriptorContents);
        }
        // A previous bundle cannot substitute for missing compiler output.
        environment.buildDir
            .childDirectory('flutter_assets')
            .childFile(kShorebirdNativeAssetsDescriptor)
          ..createSync(recursive: true)
          ..writeAsStringSync('{"schema":1,"target":"ios_arm64","carrier_present":false}');
        await expectLater(
          const CopyAssets().build(environment, targetPlatform: TargetPlatform.ios),
          throwsFormatException,
        );
      },
      overrides: <Type, Generator>{
        FileSystem: () => fileSystem,
        ProcessManager: () => FakeProcessManager.any(),
      },
    );
  }

  testUsingContext(
    'generic asset copy removes a stale full replacement descriptor without reading it',
    () async {
      writePackageConfigFiles(directory: globals.fs.currentDirectory, mainLibName: 'example');
      final Directory assets = environment.buildDir.childDirectory('flutter_assets');
      assets.childFile(kShorebirdNativeAssetsDescriptor)
        ..createSync(recursive: true)
        ..writeAsStringSync('stale bundled descriptor');
      environment.buildDir
          .childFile(kShorebirdNativeAssetsDescriptor)
          .writeAsStringSync('invalid compiler descriptor');
      await const CopyAssets().build(environment);
      expect(assets.childFile(kShorebirdNativeAssetsDescriptor), isNot(exists));
      final Depfile dependencies = environment.depFileService.parse(
        environment.buildDir.childFile('flutter_assets.d'),
      );
      expect(
        dependencies.inputs.map((File file) => file.path),
        isNot(contains(environment.buildDir.childFile(kShorebirdNativeAssetsDescriptor).path)),
      );
    },
    overrides: <Type, Generator>{
      FileSystem: () => fileSystem,
      ProcessManager: () => FakeProcessManager.any(),
    },
  );

  testUsingContext(
    'transforms assets declared with transformers',
    () async {
      Cache.flutterRoot = Cache.defaultFlutterRoot(
        platform: globals.platform,
        fileSystem: fileSystem,
        userMessages: UserMessages(),
      );

      final environment = Environment.test(
        fileSystem.currentDirectory,
        processManager: globals.processManager,
        artifacts: Artifacts.test(),
        fileSystem: fileSystem,
        logger: logger,
        platform: globals.platform,
        defines: <String, String>{kBuildMode: BuildMode.debug.cliName},
      );

      fileSystem.file('pubspec.yaml')
        ..createSync()
        ..writeAsStringSync('''
name: example
flutter:
  assets:
    - path: input.txt
      transformers:
        - package: my_capitalizer_transformer
          args: ["-a", "-b", "--color", "green"]
''');

      writePackageConfigFiles(directory: globals.fs.currentDirectory, mainLibName: 'example');

      fileSystem.file('input.txt')
        ..createSync(recursive: true)
        ..writeAsStringSync('abc');

      await const CopyAssets().build(environment);

      expect(logger.errorText, isEmpty);
      expect(globals.processManager, hasNoRemainingExpectations);
      expect(fileSystem.file('${environment.buildDir.path}/flutter_assets/input.txt'), exists);
    },
    overrides: <Type, Generator>{
      Logger: () => logger,
      FileSystem: () => fileSystem,
      Platform: () => FakePlatform(),
      ProcessManager: () => FakeProcessManager.list(<FakeCommand>[
        FakeCommand(
          command: <Pattern>[
            Artifacts.test().getArtifactPath(Artifact.engineDartBinary),
            'run',
            'my_capitalizer_transformer',
            RegExp('--input=.*'),
            RegExp('--output=.*'),
            '-a',
            '-b',
            '--color',
            'green',
          ],
          onRun: (List<String> args) {
            final ArgResults parsedArgs =
                (ArgParser()
                      ..addOption('input')
                      ..addOption('output')
                      ..addOption('color')
                      ..addFlag('aaa', abbr: 'a')
                      ..addFlag('bbb', abbr: 'b'))
                    .parse(args);

            expect(parsedArgs['aaa'], true);
            expect(parsedArgs['bbb'], true);
            expect(parsedArgs['color'], 'green');

            final File input = fileSystem.file(parsedArgs['input'] as String);
            expect(input, exists);
            final String inputContents = input.readAsStringSync();
            expect(inputContents, 'abc');
            fileSystem.file(parsedArgs['output'])
              ..createSync()
              ..writeAsStringSync(inputContents.toUpperCase());
          },
        ),
      ]),
    },
  );

  testUsingContext(
    'transforms shaders declared with transformers before compilation',
    () async {
      Cache.flutterRoot = Cache.defaultFlutterRoot(
        platform: globals.platform,
        fileSystem: fileSystem,
        userMessages: UserMessages(),
      );

      final environment = Environment.test(
        fileSystem.currentDirectory,
        processManager: globals.processManager,
        artifacts: Artifacts.test(),
        fileSystem: fileSystem,
        logger: logger,
        platform: globals.platform,
        defines: <String, String>{kBuildMode: BuildMode.debug.cliName},
      );

      final artifacts = Artifacts.test();
      final String impellercPath = artifacts.getHostArtifact(HostArtifact.impellerc).path;
      fileSystem.file(impellercPath).createSync(recursive: true);

      fileSystem.file('pubspec.yaml')
        ..createSync()
        ..writeAsStringSync('''
name: example
flutter:
  shaders:
    - path: shaders/test.frag
      transformers:
        - package: my_capitalizer_transformer
''');

      writePackageConfigFiles(directory: globals.fs.currentDirectory, mainLibName: 'example');

      fileSystem.file('shaders/test.frag')
        ..createSync(recursive: true)
        ..writeAsStringSync('abc');

      await const CopyAssets().build(environment);

      expect(logger.errorText, isEmpty);
      expect(globals.processManager, hasNoRemainingExpectations);
      expect(
        fileSystem.file('${environment.buildDir.path}/flutter_assets/shaders/test.frag'),
        exists,
      );
    },
    overrides: <Type, Generator>{
      Logger: () => logger,
      FileSystem: () => fileSystem,
      Platform: () => FakePlatform(),
      ProcessManager: () {
        final artifacts = Artifacts.test();

        return FakeProcessManager.list(<FakeCommand>[
          FakeCommand(
            command: <Pattern>[
              artifacts.getArtifactPath(Artifact.engineDartBinary),
              'run',
              'my_capitalizer_transformer',
              RegExp('--input=.*'),
              RegExp('--output=.*'),
            ],
            onRun: (List<String> args) {
              final ArgResults parsedArgs =
                  (ArgParser()
                        ..addOption('input')
                        ..addOption('output'))
                      .parse(args);

              final File input = fileSystem.file(parsedArgs['input'] as String);
              expect(input, exists);
              expect(input.readAsStringSync(), 'abc');

              fileSystem.file(parsedArgs['output'])
                ..createSync(recursive: true)
                ..writeAsStringSync('ABC');
            },
          ),
          FakeCommand(
            command: <Pattern>[
              RegExp(r'.*impellerc.*'),
              // Match the 11 arguments generated by ShaderCompiler.compileShader.
              ...List<Pattern>.filled(11, RegExp(r'.*')),
            ],
            onRun: (List<String> args) {
              String? inputPath;
              String? outputPath;
              String? outputSpirvPath;
              for (final arg in args) {
                if (arg.startsWith('--input=')) {
                  inputPath = arg.substring('--input='.length);
                } else if (arg.startsWith('--sl=')) {
                  outputPath = arg.substring('--sl='.length);
                } else if (arg.startsWith('--spirv=')) {
                  outputSpirvPath = arg.substring('--spirv='.length);
                }
              }

              expect(inputPath, isNotNull);
              expect(outputPath, isNotNull);
              expect(outputSpirvPath, isNotNull);

              final File input = fileSystem.file(inputPath);
              expect(input, exists);
              expect(input.readAsStringSync(), 'ABC');

              fileSystem.file(outputPath).createSync(recursive: true);
              fileSystem.file(outputSpirvPath).createSync(recursive: true);
            },
          ),
        ]);
      },
    },
  );

  testUsingContext(
    'exits tool if an asset transformation fails',
    () async {
      Cache.flutterRoot = Cache.defaultFlutterRoot(
        platform: globals.platform,
        fileSystem: fileSystem,
        userMessages: UserMessages(),
      );

      final environment = Environment.test(
        fileSystem.currentDirectory,
        processManager: globals.processManager,
        artifacts: Artifacts.test(),
        fileSystem: fileSystem,
        logger: logger,
        platform: globals.platform,
        defines: <String, String>{kBuildMode: BuildMode.debug.cliName},
      );

      fileSystem.file('pubspec.yaml')
        ..createSync()
        ..writeAsStringSync('''
name: example
flutter:
  assets:
    - path: input.txt
      transformers:
        - package: my_transformer
          args: ["-a", "-b", "--color", "green"]
''');

      writePackageConfigFiles(directory: globals.fs.currentDirectory, mainLibName: 'example');

      await fileSystem.file('input.txt').create(recursive: true);

      await expectToolExitLater(
        const CopyAssets().build(environment),
        startsWith('User-defined transformation of asset "input.txt" failed.\n'),
      );
      expect(globals.processManager, hasNoRemainingExpectations);
    },
    overrides: <Type, Generator>{
      Logger: () => logger,
      FileSystem: () => fileSystem,
      Platform: () => FakePlatform(),
      ProcessManager: () => FakeProcessManager.list(<FakeCommand>[
        FakeCommand(
          command: <Pattern>[
            Artifacts.test().getArtifactPath(Artifact.engineDartBinary),
            'run',
            'my_transformer',
            RegExp('--input=.*'),
            RegExp('--output=.*'),
            '-a',
            '-b',
            '--color',
            'green',
          ],
          exitCode: 1,
        ),
      ]),
    },
  );

  testUsingContext(
    'asset transformation, per each asset, uses unique paths for temporary files',
    () async {
      final inputFilePaths = <String>[];
      final outputFilePaths = <String>[];

      final transformerCommand = FakeCommand(
        command: <Pattern>[
          Artifacts.test().getArtifactPath(Artifact.engineDartBinary),
          'run',
          'my_capitalizer_transformer',
          RegExp('--input=.*'),
          RegExp('--output=.*'),
        ],
        onRun: (List<String> args) {
          final ArgResults parsedArgs =
              (ArgParser()
                    ..addOption('input')
                    ..addOption('output'))
                  .parse(args);

          final input = parsedArgs['input'] as String;
          final output = parsedArgs['output'] as String;

          inputFilePaths.add(input);
          outputFilePaths.add(output);

          fileSystem.file(output)
            ..createSync()
            ..writeAsStringSync('foo');
        },
      );

      Cache.flutterRoot = Cache.defaultFlutterRoot(
        platform: globals.platform,
        fileSystem: fileSystem,
        userMessages: UserMessages(),
      );

      final environment = Environment.test(
        fileSystem.currentDirectory,
        processManager: FakeProcessManager.list(<FakeCommand>[
          transformerCommand,
          transformerCommand,
        ]),
        artifacts: Artifacts.test(),
        fileSystem: fileSystem,
        logger: logger,
        platform: globals.platform,
        defines: <String, String>{kBuildMode: BuildMode.debug.cliName},
      );

      fileSystem.file('pubspec.yaml')
        ..createSync()
        ..writeAsStringSync('''
  name: example
  flutter:
    assets:
      - path: input.txt
        transformers:
          - package: my_capitalizer_transformer
  ''');

      writePackageConfigFiles(directory: globals.fs.currentDirectory, mainLibName: 'example');

      fileSystem.file('input.txt')
        ..createSync(recursive: true)
        ..writeAsStringSync('abc');

      fileSystem.directory('2x').childFile('input.txt')
        ..createSync(recursive: true)
        ..writeAsStringSync('def');

      await const CopyAssets().build(environment);

      expect(inputFilePaths.toSet(), hasLength(inputFilePaths.length));
      expect(outputFilePaths.toSet(), hasLength(outputFilePaths.length));
    },
    overrides: <Type, Generator>{
      Logger: () => logger,
      FileSystem: () => fileSystem,
      Platform: () => FakePlatform(numberOfProcessors: 64),
      ProcessManager: () => FakeProcessManager.empty(),
    },
  );

  group('platform-specific assets', () {
    /// All supported platforms that should be validated.
    const kValidPluginPlatforms = <String>{'android', 'ios', 'web', 'windows', 'linux', 'macos'};

    TargetPlatform targetFor(String platform) =>
        TargetPlatform.values.firstWhere((p) => p.osName == platform);

    /// Writes a `pubspec.yaml` with an asset, optionally restricted to
    /// certain [platforms], then runs the build for [targetPlatform] and
    /// returns whether the asset was bundled.
    ///
    /// This helper reflects how Flutter decides which assets to include
    /// depending on the `platforms:` key in `pubspec.yaml`.
    Future<bool> setupAndBuildPlatformAsset(String platform, TargetPlatform targetPlatform) async {
      final filePath = 'assets/test-$platform.txt';

      final pubspec = platform.isEmpty
          ? '''
name: example
flutter:
  assets:
    - path: $filePath
'''
          : '''
name: example
flutter:
  assets:
    - path: $filePath
      platforms:
        - $platform
''';

      fileSystem.file('pubspec.yaml')
        ..createSync()
        ..writeAsStringSync(pubspec);
      writePackageConfigFiles(directory: globals.fs.currentDirectory, mainLibName: 'example');
      fileSystem.file(filePath).createSync(recursive: true);

      await const CopyAssets().build(environment, targetPlatform: targetPlatform);

      final File file = fileSystem.file('${environment.buildDir.path}/flutter_assets/$filePath');
      return file.existsSync();
    }

    group('includes assets only for matching platform', () {
      for (final platform in kValidPluginPlatforms) {
        testUsingContext(
          platform,
          () async {
            final TargetPlatform targetPlatform = targetFor(platform);
            final bool didInclude = await setupAndBuildPlatformAsset(platform, targetPlatform);

            expect(didInclude, isTrue, reason: 'Expected asset for $platform to be included');
          },
          overrides: <Type, Generator>{
            FileSystem: () => fileSystem,
            ProcessManager: () => FakeProcessManager.any(),
          },
        );
      }
    });

    group('skips assets for non-matching platform', () {
      for (final platform in kValidPluginPlatforms) {
        testUsingContext(
          platform,
          () async {
            final TargetPlatform targetPlatform = platform == 'android'
                ? TargetPlatform.ios
                : TargetPlatform.android;
            final bool didInclude = await setupAndBuildPlatformAsset(platform, targetPlatform);

            expect(
              didInclude,
              isFalse,
              reason: 'Expected asset for $platform to be skipped when target is $targetPlatform',
            );
            expect(logger.traceText, contains('Skipping assets entry "assets/test-$platform.txt"'));
          },
          overrides: <Type, Generator>{
            FileSystem: () => fileSystem,
            ProcessManager: () => FakeProcessManager.any(),
          },
        );
      }
    });

    group('includes assets for all platforms when no restriction is set', () {
      for (final platform in kValidPluginPlatforms) {
        testUsingContext(
          platform,
          () async {
            final TargetPlatform targetPlatform = targetFor(platform);
            final bool didInclude = await setupAndBuildPlatformAsset('', targetPlatform);

            expect(
              didInclude,
              isTrue,
              reason:
                  'Expected asset to be included for all platforms when no platforms are specified (platform: $platform)',
            );
          },
          overrides: <Type, Generator>{
            FileSystem: () => fileSystem,
            ProcessManager: () => FakeProcessManager.any(),
          },
        );
      }
    });

    group('includes assets only for declared multiple platforms', () {
      for (final platform in kValidPluginPlatforms) {
        testUsingContext(
          platform,
          () async {
            const filePath = 'assets/test-multi.txt';
            final targetPlatforms = <String>['android', 'ios'];

            fileSystem.file('pubspec.yaml')
              ..createSync()
              ..writeAsStringSync('''
name: example
flutter:
  assets:
    - path: $filePath
      platforms: [${targetPlatforms.join(',')}]
''');

            writePackageConfigFiles(directory: globals.fs.currentDirectory, mainLibName: 'example');
            fileSystem.file(filePath).createSync(recursive: true);

            final TargetPlatform targetPlatform = targetFor(platform);

            await const CopyAssets().build(environment, targetPlatform: targetPlatform);

            final File bundledFile = fileSystem.file(
              '${environment.buildDir.path}/flutter_assets/$filePath',
            );

            final bool exists = bundledFile.existsSync();

            if (targetPlatforms.contains(platform)) {
              expect(exists, isTrue, reason: 'Expected asset to be included for $platform');
            } else {
              expect(exists, isFalse, reason: 'Expected asset to be skipped for $platform');
            }
          },
          overrides: <Type, Generator>{
            FileSystem: () => fileSystem,
            ProcessManager: () => FakeProcessManager.any(),
          },
        );
      }
    });
  });

  testUsingContext(
    'Uses processors~/2 to transform assets',
    () async {
      const assetsToTransform = 5;

      final inputFilePaths = <String>[];
      final outputFilePaths = <String>[];
      final markTransformDone = Completer<void>();
      var totalTransformsRunning = 0;

      final transformerCommand = FakeCommand(
        command: <Pattern>[
          Artifacts.test().getArtifactPath(Artifact.engineDartBinary),
          'run',
          'my_capitalizer_transformer',
          RegExp('--input=.*'),
          RegExp('--output=.*'),
        ],
        onRun: (List<String> args) {
          totalTransformsRunning++;
          final ArgResults parsedArgs =
              (ArgParser()
                    ..addOption('input')
                    ..addOption('output'))
                  .parse(args);

          final input = parsedArgs['input'] as String;
          final output = parsedArgs['output'] as String;

          inputFilePaths.add(input);
          outputFilePaths.add(output);

          fileSystem.file(output)
            ..createSync()
            ..writeAsStringSync('foo');
        },
        completer: markTransformDone,
      );

      Cache.flutterRoot = Cache.defaultFlutterRoot(
        platform: globals.platform,
        fileSystem: fileSystem,
        userMessages: UserMessages(),
      );

      final processManager = FakeProcessManager.list(
        List<FakeCommand>.filled(assetsToTransform, transformerCommand, growable: true),
      );
      final environment = Environment.test(
        fileSystem.currentDirectory,
        processManager: processManager,
        artifacts: Artifacts.test(),
        fileSystem: fileSystem,
        logger: logger,
        platform: globals.platform,
        defines: <String, String>{kBuildMode: BuildMode.debug.cliName},
      );

      fileSystem.file('pubspec.yaml')
        ..createSync()
        ..writeAsStringSync('''
  name: example
  flutter:
    assets:
      - path: input.txt
        transformers:
          - package: my_capitalizer_transformer
  ''');

      writePackageConfigFiles(directory: globals.fs.currentDirectory, mainLibName: 'example');

      fileSystem.file('input.txt')
        ..createSync(recursive: true)
        ..writeAsStringSync('abc');

      for (var i = 0; i < assetsToTransform - 1; i++) {
        fileSystem.directory('${i + 2}x').childFile('input.txt')
          ..createSync(recursive: true)
          ..writeAsStringSync('def');
      }

      final Future<void> waitFor = const CopyAssets().build(environment);
      await pumpEventQueue();
      expect(
        totalTransformsRunning,
        2,
        reason: 'Only 2 transforms should be running at a time (4 ~/ 2)',
      );
      markTransformDone.complete();
      await waitFor;

      expect(inputFilePaths, hasLength(5));
      expect(outputFilePaths, hasLength(5));
      expect(processManager, hasNoRemainingExpectations);
    },
    overrides: <Type, Generator>{
      Platform: () => FakePlatform(numberOfProcessors: 4),
      FileSystem: () => fileSystem,
      ProcessManager: () => FakeProcessManager.any(),
    },
  );

  testUsingContext(
    'Throws exception if pubspec contains missing files',
    () async {
      fileSystem.file('pubspec.yaml')
        ..createSync()
        ..writeAsStringSync('''
name: example

flutter:
  assets:
    - assets/foo/bar2.png

''');

      expect(() async => const CopyAssets().build(environment), throwsException);
    },
    overrides: <Type, Generator>{
      FileSystem: () => fileSystem,
      ProcessManager: () => FakeProcessManager.any(),
    },
  );
}
