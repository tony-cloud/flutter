// Copyright 2014 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';

import 'package:pool/pool.dart';
import 'package:yaml/yaml.dart';

import '../../artifacts.dart';
import '../../asset.dart';
import '../../base/common.dart';
import '../../base/file_system.dart';
import '../../build_info.dart';
import '../../dart/package_map.dart';
import '../../devfs.dart';
import '../../flutter_manifest.dart';
import '../../isolated/native_assets/dart_hook_result.dart';
import '../../project.dart';
import '../../shorebird/shorebird_aot_link.dart';
import '../../shorebird/shorebird_aot_link_selection.dart';
import '../../shorebird/shorebird_build_key.dart';
import '../../shorebird/shorebird_interpreter.dart';
import '../../shorebird/shorebird_native_assets.dart';
import '../../shorebird/shorebird_native_selection.dart';
import '../../shorebird/shorebird_replacement.dart';
import '../../shorebird/shorebird_replacement_host.dart';
import '../../shorebird/shorebird_selection.dart';
import '../../shorebird/shorebird_yaml.dart';
import '../build_system.dart';
import '../depfile.dart';
import '../exceptions.dart';
import '../tools/asset_transformer.dart';
import '../tools/shader_compiler.dart';
import 'common.dart';
import 'icon_tree_shaker.dart';
import 'native_assets.dart';

/// A helper function to copy an asset bundle into an [environment]'s output
/// directory.
///
/// Throws [Exception] if [AssetBundle.build] returns a non-zero exit code.
///
/// [additionalContent] may contain additional DevFS entries that will be
/// included in the final bundle, but not the AssetManifest.bin file.
///
/// Returns a [Depfile] containing all assets used in the build.
Future<Depfile> copyAssets(
  Environment environment,
  Directory outputDirectory, {
  required DartHooksResult dartHookResult,
  Map<String, DevFSContent> additionalContent = const <String, DevFSContent>{},
  required TargetPlatform targetPlatform,
  required BuildMode buildMode,
  List<File> additionalInputs = const <File>[],
  String? flavor,
}) async {
  final bool fullReplacement = shorebirdUsesFullReplacement(
    environment.fileSystem,
    targetPlatform.getName(),
    projectDirectory: environment.projectDir,
  );
  if (fullReplacement && buildMode != BuildMode.release) {
    throw const FormatException('Full replacement assets require a PRODUCT release build');
  }
  final ShorebirdReplacementInputs? replacement = fullReplacement
      ? ShorebirdReplacementInputs.read(environment.fileSystem, environment.platform.environment)
      : null;
  final File pubspecFile = environment.projectDir.childFile('pubspec.yaml');
  // Only the default asset bundle style is supported in assemble.
  final AssetBundle assetBundle = AssetBundleFactory.defaultInstance(
    logger: environment.logger,
    fileSystem: environment.fileSystem,
    platform: environment.platform,
    splitDeferredAssets: buildMode != BuildMode.debug && buildMode != BuildMode.jitRelease,
  ).createBundle();
  final int resultCode = await assetBundle.build(
    flutterHookResult: dartHookResult.asFlutterResult,
    manifestPath: pubspecFile.path,
    packageConfigPath: findPackageConfigFileOrDefault(environment.projectDir).path,
    deferredComponentsEnabled: environment.defines[kDeferredComponents] == 'true',
    targetPlatform: targetPlatform,
    flavor: flavor,
  );
  if (resultCode != 0) {
    throw Exception('Failed to bundle asset files.');
  }
  final copyFilesPool = Pool(kMaxOpenFiles);
  final transformPool = Pool(
    (environment.platform.numberOfProcessors ~/ 2).clamp(1, kMaxOpenFiles),
  );
  final inputs = <File>[
    // An asset manifest with no assets would have zero inputs if not
    // for this pubspec file.
    pubspecFile,
    ...additionalInputs,
  ];
  final outputs = <File>[];

  final iconTreeShaker = IconTreeShaker(
    environment,
    assetBundle.entries[kFontManifestJson]?.content as DevFSStringContent?,
    processManager: environment.processManager,
    logger: environment.logger,
    fileSystem: environment.fileSystem,
    artifacts: environment.artifacts,
    targetPlatform: targetPlatform,
  );
  final shaderCompiler = ShaderCompiler(
    processManager: environment.processManager,
    logger: environment.logger,
    fileSystem: environment.fileSystem,
    artifacts: environment.artifacts,
    platform: environment.platform,
  );
  final assetTransformer = AssetTransformer(
    processManager: environment.processManager,
    fileSystem: environment.fileSystem,
    dartBinaryPath: environment.artifacts.getArtifactPath(Artifact.engineDartBinary),
    buildMode: buildMode,
  );

  final assetEntries = <String, AssetBundleEntry>{
    ...assetBundle.entries,
    ...additionalContent.map((String key, DevFSContent value) {
      return MapEntry<String, AssetBundleEntry>(
        key,
        AssetBundleEntry(
          value,
          kind: AssetKind.regular,
          transformers: const <AssetTransformerEntry>[],
        ),
      );
    }),
  };

  // Scope and baseline bypass user transformers: the measured original bytes
  // must be the bytes the updater later opens, on every release and patch build.
  final AssetBundleEntry? shorebirdConfiguration = assetEntries['shorebird.yaml'];
  ShorebirdSelectionInputs? selection;
  final selectionAssets = <String>{};
  // This namespace belongs to generated release bindings, never user assets.
  assetEntries.removeWhere(
    (String name, AssetBundleEntry _) =>
        name.startsWith('shorebird_release_scope_') && name.endsWith('.json'),
  );
  if (shorebirdConfiguration?.content case final DevFSFileContent content) {
    final Object? config = loadYaml(await (content.file as File).readAsString());
    if (config is YamlMap &&
        (const <int>{2, 3}.contains(config['selection_protocol']) ||
            environment.platform.environment[kShorebirdSelectionProtocolEnvVar] == '3')) {
      if (buildMode != BuildMode.release || shorebirdConfiguration!.transformers.isNotEmpty) {
        throw const FormatException(
          'The selection protocol requires a release build and untransformed shorebird.yaml',
        );
      }
      final Map<String, dynamic> compiled = compileShorebirdYaml(
        config,
        flavor: flavor,
        environment: environment.platform.environment,
        fileSystem: environment.fileSystem,
      );
      if (compiled['aot_patch_runtime_mode'] == kShorebirdAotLinkRuntimeMode) {
        final Map<String, String> env = environment.platform.environment;
        final ShorebirdAotLinkTool tool = await ShorebirdAotLinkTool.resolve(
          environment.fileSystem,
          env,
          store: shorebirdAotLinkStore(environment.artifacts),
          compiler: environment.artifacts,
        );
        final File application = environment.buildDir
            .childDirectory('App.framework')
            .childFile('App');
        final File sidecar = environment.buildDir.childFile(kShorebirdAotLinkReleaseSidecar);
        final Map<String, Object?> scope = shorebirdAotLinkScope(
          compiled: compiled,
          environment: env,
          target: targetPlatform,
          defines: environment.defines,
          measureRelease: () {
            inputs.addAll(<File>[application, sidecar]);
            return tool.baselineHash(
              environment.processManager,
              application.readAsBytesSync(),
              sidecar,
            );
          },
        );
        selectionAssets.add(kShorebirdAotLinkScopeAsset);
        assetEntries[kShorebirdAotLinkScopeAsset] = AssetBundleEntry(
          DevFSStringContent(jsonEncode(scope)),
          kind: AssetKind.regular,
          transformers: const <AssetTransformerEntry>[],
        );
      } else if (compiled['aot_patch_runtime_mode'] != 'dart-bytecode-interpreter') {
        final native = ShorebirdNativeSelectionInputs.read(
          environment.fileSystem,
          environment.platform.environment,
        )..validateTarget(targetPlatform, environment.defines);
        inputs.addAll(native.inputs);
        for (final MapEntry<String, Map<String, dynamic>> entry in native.assets.entries) {
          selectionAssets.add(entry.key);
          assetEntries[entry.key] = AssetBundleEntry(
            DevFSStringContent(jsonEncode(entry.value)),
            kind: AssetKind.regular,
            transformers: const <AssetTransformerEntry>[],
          );
        }
      } else {
        selection = ShorebirdSelectionInputs.read(
          environment.fileSystem,
          environment.platform.environment,
        );
        if (shorebirdTargetOS(targetPlatform.getName()) != selection.scope['platform'] ||
            (targetPlatform == TargetPlatform.darwin &&
                selection.scope['arch'] !=
                    (shorebirdValidateMacOSReplacementArchitectures(
                              getCpuArchsFromEnv(environment.defines),
                            ) ==
                            'x64'
                        ? 'x86_64'
                        : 'aarch64'))) {
          throw const FormatException('Release scope platform differs from build target');
        }
        selectionAssets.add(selection.assetName);
        assetEntries[selection.assetName] = AssetBundleEntry(
          DevFSStringContent(jsonEncode(selection.scope)),
          kind: AssetKind.regular,
          transformers: const <AssetTransformerEntry>[],
        );
        assetEntries[selection.baselineAsset] = AssetBundleEntry(
          DevFSFileContent(selection.baseline),
          kind: AssetKind.regular,
          transformers: const <AssetTransformerEntry>[],
        );
      }
    }
  }
  // Removed scopes must not survive a protocol or target change in cached output.
  for (final File stale
      in outputDirectory.existsSync() ? outputDirectory.listSync().whereType<File>() : <File>[]) {
    final String name = stale.basename;
    if ((name.startsWith('shorebird_release_scope_') &&
            name.endsWith('.json') &&
            !selectionAssets.contains(name)) ||
        (name == kShorebirdInterpreterBaseAsset && selection?.baselineAsset != name)) {
      stale.deleteSync();
    }
  }

  if (replacement != null) {
    final AssetBundleEntry? configuration = assetEntries['shorebird.yaml'];
    if (configuration == null ||
        configuration.content is! DevFSFileContent ||
        configuration.transformers.isNotEmpty) {
      throw const FormatException(
        'Full replacement requires an untransformed shorebird.yaml file in the asset bundle',
      );
    }
    assetEntries[kShorebirdReplacementBaseAsset] = AssetBundleEntry(
      DevFSFileContent(replacement.base),
      kind: AssetKind.regular,
      transformers: const <AssetTransformerEntry>[],
    );
    assetEntries[kShorebirdNativeAssetsDescriptor] = AssetBundleEntry(
      DevFSFileContent(
        shorebirdReadNativeAssetsDescriptor(
          environment.buildDir,
          targetOS: targetPlatform.getName(),
          targetArch: targetPlatform == TargetPlatform.darwin
              ? shorebirdValidateMacOSReplacementArchitectures(
                  getCpuArchsFromEnv(environment.defines),
                )
              : 'arm64',
        ),
      ),
      kind: AssetKind.regular,
      transformers: const <AssetTransformerEntry>[],
    );
  } else {
    final File staleBase = outputDirectory.childFile(kShorebirdReplacementBaseAsset);
    if (staleBase.existsSync()) {
      staleBase.deleteSync();
    }
    final File staleDescriptor = outputDirectory.childFile(kShorebirdNativeAssetsDescriptor);
    if (staleDescriptor.existsSync()) {
      staleDescriptor.deleteSync();
    }
  }

  // Suppress IconTreeShaker summary messages
  final quiet = environment.defines[kBuildSwiftPackage] == 'true';

  await Future.wait<void>(
    assetEntries.entries.map<Future<void>>((MapEntry<String, AssetBundleEntry> entry) async {
      final PoolResource copyResource = await copyFilesPool.request();
      PoolResource? transformResource;

      try {
        // This will result in strange looking files, for example files with `/`
        // on Windows or files that end up getting URI encoded such as `#.ext`
        // to `%23.ext`. However, we have to keep it this way since the
        // platform channels in the framework will URI encode these values,
        // and the native APIs will look for files this way.
        final File file = environment.fileSystem.file(
          environment.fileSystem.path.join(outputDirectory.path, entry.key),
        );
        outputs.add(file);
        file.parent.createSync(recursive: true);
        final DevFSContent content = entry.value.content;
        if (content is DevFSFileContent && content.file is File) {
          inputs.add(content.file as File);
          var doCopy = true;
          switch (entry.value.kind) {
            case AssetKind.regular:
              if (entry.value.transformers.isNotEmpty) {
                transformResource = await transformPool.request();
                final AssetTransformationResult result = await assetTransformer.transformAsset(
                  asset: content.file as File,
                  outputPath: file.path,
                  workingDirectory: environment.projectDir.path,
                  transformerEntries: entry.value.transformers,
                  logger: environment.logger,
                );
                doCopy = false;
                if (result.failure != null) {
                  throwToolExit(
                    'User-defined transformation of asset "${entry.key}" failed.\n'
                    '${result.failure!.message}',
                  );
                }
                inputs.addAll(result.dependencies);
              }
            case AssetKind.font:
              doCopy = !await iconTreeShaker.subsetFont(
                input: content.file as File,
                outputPath: file.path,
                relativePath: entry.key,
                quiet: quiet,
              );
            case AssetKind.shader:
              var inputToCompiler = content.file as File;
              if (entry.value.transformers.isNotEmpty) {
                transformResource = await transformPool.request();
                final transformedShaderSourcePath = '${file.path}.transformed';
                final AssetTransformationResult result = await assetTransformer.transformAsset(
                  asset: inputToCompiler,
                  outputPath: transformedShaderSourcePath,
                  workingDirectory: environment.projectDir.path,
                  transformerEntries: entry.value.transformers,
                  logger: environment.logger,
                );
                if (result.failure != null) {
                  throwToolExit(
                    'User-defined transformation of shader "${entry.key}" failed.\n'
                    '${result.failure!.message}',
                  );
                }
                inputs.addAll(result.dependencies);
                inputToCompiler = environment.fileSystem.file(transformedShaderSourcePath);
              }

              doCopy = !await shaderCompiler.compileShader(
                input: inputToCompiler,
                outputPath: file.path,
                targetPlatform: targetPlatform,
              );
          }
          if (doCopy) {
            await (content.file as File).copy(file.path);
            if (file.basename == 'shorebird.yaml') {
              try {
                updateShorebirdYaml(
                  environment.defines[kFlavor],
                  file.path,
                  environment: environment.platform.environment,
                  fileSystem: environment.fileSystem,
                  targetPlatform: targetPlatform,
                  buildMode: buildMode,
                  artifacts: environment.artifacts,
                );
              } on Exception catch (error) {
                throw Exception('Failed to generate shorebird configuration. Error: $error');
              }
            }
          }
        } else {
          await file.writeAsBytes(await entry.value.content.contentsAsBytes());
        }
      } finally {
        copyResource.release();
        transformResource?.release();
      }
    }),
  );

  // Copy deferred components assets only for release or profile builds.
  // The assets are included in assetBundle.entries as a normal asset when
  // building as debug.
  if (environment.defines[kDeferredComponents] == 'true') {
    await Future.wait<void>(
      assetBundle.deferredComponentsEntries.entries.map<Future<void>>((
        MapEntry<String, Map<String, AssetBundleEntry>> componentEntries,
      ) async {
        final Directory componentOutputDir = FlutterProject.fromDirectory(environment.projectDir)
            .buildDirectory
            .childDirectory(componentEntries.key)
            .childDirectory('intermediates')
            .childDirectory('flutter');
        await Future.wait<void>(
          componentEntries.value.entries.map<Future<void>>((
            MapEntry<String, AssetBundleEntry> entry,
          ) async {
            final PoolResource resource = await copyFilesPool.request();
            try {
              // This will result in strange looking files, for example files with `/`
              // on Windows or files that end up getting URI encoded such as `#.ext`
              // to `%23.ext`. However, we have to keep it this way since the
              // platform channels in the framework will URI encode these values,
              // and the native APIs will look for files this way.

              // If deferred components are disabled, then copy assets to regular location.
              final File file = environment.defines[kDeferredComponents] == 'true'
                  ? environment.fileSystem.file(
                      environment.fileSystem.path.join(
                        componentOutputDir.path,
                        buildMode.cliName,
                        'deferred_assets',
                        'flutter_assets',
                        entry.key,
                      ),
                    )
                  : environment.fileSystem.file(
                      environment.fileSystem.path.join(outputDirectory.path, entry.key),
                    );
              outputs.add(file);
              file.parent.createSync(recursive: true);
              final DevFSContent content = entry.value.content;
              if (content is DevFSFileContent && content.file is File) {
                inputs.add(content.file as File);
                if (!await iconTreeShaker.subsetFont(
                  input: content.file as File,
                  outputPath: file.path,
                  relativePath: entry.key,
                  quiet: quiet,
                )) {
                  await (content.file as File).copy(file.path);
                }
              } else {
                await file.writeAsBytes(await entry.value.contentsAsBytes());
              }
            } finally {
              resource.release();
            }
          }),
        );
      }),
    );
  }
  final depfile = Depfile(inputs + assetBundle.additionalDependencies, outputs);
  return depfile;
}

/// Copy the assets defined in the flutter manifest into a build directory.
class CopyAssets extends Target with ShorebirdPublicKeyBuildKey {
  const CopyAssets();

  @override
  String get name => 'copy_assets';

  @override
  List<Target> get dependencies => const <Target>[LinkHooks(), KernelSnapshot()];

  @override
  List<Source> get inputs => const <Source>[
    Source.pattern(
      '{FLUTTER_ROOT}/packages/flutter_tools/lib/src/build_system/targets/assets.dart',
    ),
    Source.pattern('{BUILD_DIR}/${LinkHooks.resultFilename}'),
    ...IconTreeShaker.inputs,
    ...ShaderCompiler.inputs,
  ];

  @override
  List<Source> get outputs => const <Source>[];

  @override
  List<String> get depfiles => const <String>['flutter_assets.d'];

  @override
  Future<void> build(
    Environment environment, {
    TargetPlatform targetPlatform = TargetPlatform.android,
  }) async {
    final String? buildModeEnvironment = environment.defines[kBuildMode];
    if (buildModeEnvironment == null) {
      throw MissingDefineException(kBuildMode, name);
    }
    final buildMode = BuildMode.fromCliName(buildModeEnvironment);
    final Directory output = environment.buildDir.childDirectory('flutter_assets');
    output.createSync(recursive: true);
    final DartHooksResult dartHookResult = await LinkHooks.loadHookResult(environment);
    final Depfile depfile = await copyAssets(
      environment,
      output,
      dartHookResult: dartHookResult,
      targetPlatform: targetPlatform,
      buildMode: buildMode,
      flavor: environment.defines[kFlavor],
    );
    environment.depFileService.writeToFile(
      depfile,
      environment.buildDir.childFile('flutter_assets.d'),
    );
  }
}
