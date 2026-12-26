// Copyright 2024 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';

import 'package:yaml/yaml.dart';
import 'package:yaml_edit/yaml_edit.dart';

import '../artifacts.dart';
import '../base/file_system.dart';
import '../base/io.dart';
import '../build_info.dart';
import '../globals.dart' as globals;
import 'shorebird_aot_link.dart';
import 'shorebird_aot_link_selection.dart';
import 'shorebird_build_manifest.dart';
import 'shorebird_deployment_trust.dart';
import 'shorebird_interpreter.dart';
import 'shorebird_native_selection.dart';
import 'shorebird_release_trust.dart';
import 'shorebird_replacement.dart';
import 'shorebird_selection.dart';
import 'shorebird_update_service_trust.dart';

/// The environment variable whose value is written to the generated
/// shorebird.yaml as `patch_public_key`.
const kShorebirdPublicKeyEnvVar = 'SHOREBIRD_PUBLIC_KEY';

/// The authenticated publisher's required selection protocol for this build.
const kShorebirdSelectionProtocolEnvVar = 'SHOREBIRD_SELECTION_PROTOCOL';

/// SHA-256 derived from the release bytecode before sealing bundled assets.
const kShorebirdAotBaseSnapshotHashEnvVar = 'SHOREBIRD_AOT_BASE_SNAPSHOT_HASH';

/// Release-owned limit for reconstructing encrypted native patch images.
const kShorebirdNativePatchMaxBytesKey = 'native_patch_max_bytes';

void updateShorebirdYaml(
  String? flavor,
  String shorebirdYamlPath, {
  required Map<String, String> environment,
  FileSystem? fileSystem,
  TargetPlatform? targetPlatform,
  BuildMode? buildMode,
  Artifacts? artifacts,
  String Function(List<String> argv)? runSigner,
  DateTime Function()? clock,
}) {
  final File shorebirdYaml = (fileSystem ?? globals.fs).file(shorebirdYamlPath);
  if (!shorebirdYaml.existsSync()) {
    throw Exception('shorebird.yaml not found at $shorebirdYamlPath');
  }
  final YamlDocument input = loadYamlDocument(shorebirdYaml.readAsStringSync());
  final yamlMap = input.contents as YamlMap;
  final Map<String, dynamic> compiled = compileShorebirdYaml(
    yamlMap,
    flavor: flavor,
    environment: environment,
    fileSystem: fileSystem,
    certificationTime: clock?.call(),
  );
  // Currently we write out over the same yaml file, we should fix this to
  // write to a new .json file instead and avoid naming confusion between the
  // input and compiled files.
  final String compiledYaml = _compiledYaml(compiled);
  final Object? profile = compiled[kShorebirdSecurityProfileKey];
  if (profile != 'hardened' && profile != 'hardened-diversified') {
    shorebirdYaml.writeAsStringSync(compiledYaml, flush: true);
    return;
  }
  shorebirdYaml.writeAsStringSync(
    signHardenedShorebirdYaml(
      compiledYaml,
      compiled: compiled,
      environment: environment,
      fileSystem: fileSystem ?? globals.fs,
      targetPlatform: targetPlatform,
      buildMode: buildMode,
      artifacts: artifacts,
      runSigner: runSigner,
      clock: clock,
    ),
    flush: true,
  );
}

String _compiledYaml(Map<String, dynamic> compiled) {
  final yamlEditor = YamlEditor('');
  final serialized = Map<String, dynamic>.of(compiled);
  final Object? certificate = serialized.remove(kShorebirdUpdateServiceCaDer);
  final Object? spkiPins = serialized.remove(kShorebirdUpdateServiceSpkiPins);
  yamlEditor.update(<Object?>[], serialized);
  var text = yamlEditor.toString();
  if (certificate != null) {
    final prefix = text.endsWith('\n') ? text : '$text\n';
    text = '$prefix$kShorebirdUpdateServiceCaDer: $certificate\n';
  }
  if (spkiPins != null) {
    final prefix = text.endsWith('\n') ? text : '$text\n';
    text = '$prefix$kShorebirdUpdateServiceSpkiPins: $spkiPins\n';
  }
  return text;
}

/// Appends the signed build manifest (hardening P3, release root P4, v3 for
/// hardened-diversified P5) to the hardened YAML [text]. The manifest binds
/// every byte of [text], so nothing may change the file afterwards.
///
/// The release-trust bundle must verify under the compiled root pin the
/// engine was built with, be current at the build clock, and delegate the
/// signer's key for the `build-manifest` role inside its validity window.
String signHardenedShorebirdYaml(
  String text, {
  required Map<String, dynamic> compiled,
  required Map<String, String> environment,
  required FileSystem fileSystem,
  required TargetPlatform? targetPlatform,
  required BuildMode? buildMode,
  required Artifacts? artifacts,
  String Function(List<String> argv)? runSigner,
  DateTime Function()? clock,
}) {
  if (targetPlatform == null || buildMode == null || artifacts == null) {
    throw const FormatException(
      'A hardened shorebird.yaml needs the build target to measure its engine module',
    );
  }
  if (compiled['aot_patch_runtime_mode'] == kShorebirdAotLinkRuntimeMode &&
      (targetPlatform != TargetPlatform.ios || buildMode != BuildMode.release)) {
    throw const FormatException('ios-aot-link requires an iOS release build.');
  }
  final developmentExceptions = compiled[kShorebirdSecurityDevelopmentExceptionsKey] == true;
  final DateTime now = (clock ?? DateTime.now)().toUtc();
  if (compiled.containsKey(kShorebirdUpdateServiceCaDer) ||
      compiled.containsKey(kShorebirdUpdateServiceSpkiPins)) {
    verifyShorebirdSignedUpdateServiceTrust(loadYaml(text) as YamlMap, text, now);
  }
  final (
    ShorebirdReleaseTrust trust,
    ShorebirdBuildManifestSigner signer,
  ) = _loadManifestSigningInputs(
    environment,
    fileSystem,
    developmentExceptions: developmentExceptions,
    runSigner: runSigner,
    now: now,
  );
  final String output = appendShorebirdBuildManifest(
    text.endsWith('\n') ? text : '$text\n',
    signer: signer,
    trust: trust,
    toolchainId: compiled[kShorebirdToolchainIdKey] as String,
    selectionProtocol: compiled['selection_protocol'] as int?,
    developmentExceptions: developmentExceptions,
    modules: shorebirdEngineModuleMeasurements(
      artifacts: artifacts,
      fileSystem: fileSystem,
      targetPlatform: targetPlatform,
      buildMode: buildMode,
      environment: environment,
    ),
    targetPlatform: targetPlatform,
    androidSigningCerts: shorebirdAndroidSigningCerts(
      environment[kShorebirdAndroidSigningCertEnvVar],
    ),
    appleTeamIds: shorebirdAppleTeamIds(environment[kShorebirdAppleTeamIdsEnvVar]),
    windowsSigningCerts: shorebirdWindowsSigningCerts(
      environment[kShorebirdWindowsSigningCertEnvVar],
    ),
    diversificationProfileId: compiled[kShorebirdDiversificationProfileIdKey] as String?,
  );
  final String recordDir = environment[kShorebirdBuildManifestRecordDirEnvVar] ?? '';
  if (recordDir.isNotEmpty) {
    final Map<String, Object?> record = shorebirdReleaseRecord(output, trust);
    final manifests = record['build_manifests']! as List<Object>;
    final digest = (manifests.single as Map<String, Object?>)['manifest_sha256']! as String;
    fileSystem.directory(recordDir).createSync(recursive: true);
    fileSystem
        .file(fileSystem.path.join(recordDir, 'build-manifest-$digest.json'))
        .writeAsStringSync(shorebirdCanonicalJson(record), flush: true);
  }
  return output;
}

/// Checks production release trust and signer authorization before a build.
/// An external signer's configured key ID is checked without invoking it.
void validateShorebirdReleaseTrustForBuild({
  required Map<String, String> environment,
  required FileSystem fileSystem,
  required DateTime now,
}) {
  final String? development = environment[kShorebirdSecurityDevelopmentExceptionsEnvVar];
  if (development != null && development != 'false') {
    throw const FormatException(
      'Production releases require $kShorebirdSecurityDevelopmentExceptionsEnvVar '
      'to be unset or false',
    );
  }
  _loadManifestSigningInputs(
    environment,
    fileSystem,
    developmentExceptions: false,
    runSigner: null,
    now: now,
  );
}

(ShorebirdReleaseTrust, ShorebirdBuildManifestSigner) _loadManifestSigningInputs(
  Map<String, String> environment,
  FileSystem fileSystem, {
  required bool developmentExceptions,
  required String Function(List<String> argv)? runSigner,
  required DateTime now,
}) {
  final ShorebirdReleaseTrust trust = loadShorebirdReleaseTrust(environment, fileSystem);
  if (trust.development && !developmentExceptions) {
    throw const FormatException(
      'The release root is the DEVELOPMENT-ONLY root, whose private key is public; only a '
      'development build ($kShorebirdSecurityDevelopmentExceptionsEnvVar=true) may use it',
    );
  }
  final ShorebirdBuildManifestSigner signer = _manifestSigner(environment, fileSystem, runSigner);
  try {
    trust.roleKey(ShorebirdSigningRole.buildManifest, signer.keyId, at: now);
  } on ShorebirdReleaseTrustException catch (error) {
    throw FormatException('The build-manifest signer is not authorized: $error');
  }
  return (trust, signer);
}

ShorebirdBuildManifestSigner _manifestSigner(
  Map<String, String> environment,
  FileSystem fileSystem,
  String Function(List<String> argv)? runSigner,
) {
  final String keyPath = environment[kShorebirdBuildManifestSigningKeyEnvVar] ?? '';
  final String command = environment[kShorebirdBuildManifestSignerEnvVar] ?? '';
  if (keyPath.isNotEmpty == command.isNotEmpty) {
    throw const FormatException(
      'The hardened security profile requires exactly one build-manifest signer: '
      '$kShorebirdBuildManifestSigningKeyEnvVar (a PKCS#8 PEM file) or '
      '$kShorebirdBuildManifestSignerEnvVar (an external KMS/HSM signer)',
    );
  }
  if (command.isNotEmpty) {
    final String keyId = environment[kShorebirdBuildManifestSignerKeyIdEnvVar] ?? '';
    if (!RegExp(r'^sha256:[0-9a-f]{64}$').hasMatch(keyId)) {
      throw const FormatException(
        '$kShorebirdBuildManifestSignerEnvVar requires $kShorebirdBuildManifestSignerKeyIdEnvVar '
        '(sha256:<64 lowercase hex>)',
      );
    }
    final bool legacy = !command.trimLeft().startsWith('[');
    final List<String> argv;
    if (legacy) {
      argv = <String>[command, 'sign'];
    } else {
      final Object? decoded;
      try {
        decoded = jsonDecode(command);
      } on FormatException {
        throw const FormatException('Malformed build-manifest signer argv');
      }
      if (decoded is! List<Object?> ||
          decoded.isEmpty ||
          !decoded.every((Object? arg) => arg is String && !arg.contains('\u0000')) ||
          !fileSystem.path.isAbsolute(decoded.first! as String)) {
        throw const FormatException(
          'The build-manifest signer needs an absolute executable in argv',
        );
      }
      argv = <String>[...decoded.cast<String>(), '--role', 'build-manifest'];
    }
    final envNames = <String>{
      'PATH',
      'Path',
      'SystemRoot',
      'SYSTEMROOT',
      'COMSPEC',
      'TEMP',
      'TMP',
      'TMPDIR',
    };
    final String? configured = environment[kShorebirdBuildManifestSignerEnvironmentEnvVar];
    if (configured != null && configured.isNotEmpty) {
      for (final String name in configured.split(',').map((String name) => name.trim())) {
        if (!RegExp(r'^[A-Za-z_][A-Za-z_0-9]*$').hasMatch(name) ||
            name.toUpperCase().startsWith('SHOREBIRD_')) {
          throw const FormatException('Invalid build-manifest signer environment name');
        }
        envNames.add(name);
      }
    }
    return ShorebirdCommandManifestSigner(
      argv,
      keyId,
      runSigner ??
          (List<String> args) => _runSigner(args, <String, String>{
            for (final name in envNames)
              if (environment[name] case final String value) name: value,
          }, legacy: legacy),
    );
  }
  final File keyFile = fileSystem.file(keyPath);
  if (!keyFile.existsSync()) {
    throw FormatException('$kShorebirdBuildManifestSigningKeyEnvVar does not exist: $keyPath');
  }
  return ShorebirdSeedManifestSigner(
    parseShorebirdEd25519PrivateKeyPem(keyFile.readAsStringSync()),
  );
}

String _runSigner(List<String> argv, Map<String, String> environment, {required bool legacy}) {
  final String executable = argv.first.toLowerCase();
  try {
    final ProcessResult result = globals.processManager.runSync(
      argv,
      environment: environment,
      includeParentEnvironment: false,
      // Legacy Windows adapters may be batch files. Argv commands can
      // explicitly select their interpreter.
      runInShell: legacy && (executable.endsWith('.bat') || executable.endsWith('.cmd')),
    );
    if (result.exitCode != 0) {
      throw FormatException(
        'The build-manifest signer refused the request (exit ${result.exitCode})',
      );
    }
    return result.stdout as String;
  } on ProcessException {
    throw const FormatException('Could not start the build-manifest signer');
  }
}

String appIdForFlavor(YamlMap yamlMap, {required String? flavor}) {
  if (flavor == null || flavor.isEmpty) {
    final defaultAppId = yamlMap['app_id'] as String?;
    if (defaultAppId == null || defaultAppId.isEmpty) {
      throw Exception('Cannot find "app_id" in shorebird.yaml');
    }
    return defaultAppId;
  }

  final yamlFlavors = yamlMap['flavors'] as YamlMap?;
  if (yamlFlavors == null) {
    throw Exception('Cannot find "flavors" in shorebird.yaml.');
  }
  final flavorAppId = yamlFlavors[flavor] as String?;
  if (flavorAppId == null || flavorAppId.isEmpty) {
    throw Exception('Cannot find "app_id" for $flavor in shorebird.yaml');
  }
  return flavorAppId;
}

/// The environment variable selecting the security profile: `legacy` (default
/// when unset or empty), `hardened`, or `hardened-diversified` (contract v3,
/// P5).
const kShorebirdSecurityProfileEnvVar = 'SHOREBIRD_SECURITY_PROFILE';

/// The environment variable carrying the diversification profile ID,
/// `sha256:<64 lowercase hex>`. Required exactly for `hardened-diversified`
/// (the CLI sets it from the toolchain's `toolchain_security.json`).
const kShorebirdDiversificationProfileIdEnvVar = 'SHOREBIRD_DIVERSIFICATION_PROFILE_ID';

/// IDs of the committed DEVELOPMENT-ONLY diversification profile
/// (`scripts/testdata/diversification/` in the workspace), whose seed is
/// public; only a development build may use it.
const kShorebirdDevelopmentDiversificationProfileIds = <String>{
  'sha256:832856d0bed27833434e3f26b65d03cedc313f9850c2577ca7565c4dc644f46d',
};

/// The environment variable carrying the toolchain identity,
/// `sha256:<64 lowercase hex>`. Required by the hardened profile.
const kShorebirdToolchainIdEnvVar = 'SHOREBIRD_TOOLCHAIN_ID';

/// `true` allows a visibly development-only hardened build (http to loopback).
const kShorebirdSecurityDevelopmentExceptionsEnvVar = 'SHOREBIRD_SECURITY_DEVELOPMENT_EXCEPTIONS';

/// Bundled shorebird.yaml declaration keys, written only by this compiler for
/// hardened builds; a source shorebird.yaml must never contain them.
const kShorebirdSecurityProfileKey = 'security_profile';
const kShorebirdSecurityContractVersionKey = 'security_contract_version';
const kShorebirdToolchainIdKey = 'toolchain_id';
const kShorebirdSecurityDevelopmentExceptionsKey = 'security_development_exceptions';
const kShorebirdDiversificationProfileIdKey = 'diversification_profile_id';

const _kShorebirdSecurityContractVersion = 2;
const _kShorebirdDiversifiedContractVersion = 3;
const _kShorebirdReservedSecurityKeys = <String>[
  kShorebirdSecurityProfileKey,
  kShorebirdSecurityContractVersionKey,
  kShorebirdToolchainIdKey,
  kShorebirdSecurityDevelopmentExceptionsKey,
  kShorebirdDiversificationProfileIdKey,
  kShorebirdBuildManifestKey,
  kShorebirdDeploymentTrustKey,
];

Map<String, dynamic> compileShorebirdYaml(
  YamlMap yamlMap, {
  required String? flavor,
  required Map<String, String> environment,
  FileSystem? fileSystem,
  DateTime? certificationTime,
}) {
  for (final String key in _kShorebirdReservedSecurityKeys) {
    if (yamlMap.containsKey(key)) {
      throw FormatException(
        'shorebird.yaml must not contain "$key"; security declarations are written by '
        '`shorebird release --security-profile`, not shorebird.yaml',
      );
    }
  }
  final String profile = environment[kShorebirdSecurityProfileEnvVar] ?? '';
  final String? developmentExceptionsValue =
      environment[kShorebirdSecurityDevelopmentExceptionsEnvVar];
  final String diversificationProfileId =
      environment[kShorebirdDiversificationProfileIdEnvVar] ?? '';
  if (diversificationProfileId.isNotEmpty && profile != 'hardened-diversified') {
    throw const FormatException(
      '$kShorebirdDiversificationProfileIdEnvVar requires '
      '$kShorebirdSecurityProfileEnvVar=hardened-diversified',
    );
  }
  final bool hardened = profile == 'hardened' || profile == 'hardened-diversified';
  final bool firstPartyTlsAllowed =
      hardened &&
      (developmentExceptionsValue == null || developmentExceptionsValue == 'false') &&
      (yamlMap['selection_protocol'] == 3 ||
          (!yamlMap.containsKey('selection_protocol') &&
              environment[kShorebirdSelectionProtocolEnvVar] == '3'));
  final String? certificate = shorebirdUpdateServiceCaValue(
    yamlMap,
    text: yamlMap.span.text,
    compiled: false,
    allowed: firstPartyTlsAllowed,
  );
  if (certificate != null) {
    validateShorebirdPrivateUpdateBase(yamlMap['base_url']);
    verifyShorebirdUpdateServiceCertificate(certificate, certificationTime ?? DateTime.now());
  }
  final String? spkiPins = shorebirdUpdateServiceSpkiPinsValue(
    yamlMap,
    text: yamlMap.span.text,
    compiled: false,
    allowed: firstPartyTlsAllowed,
  );
  if (spkiPins != null) {
    validateShorebirdPrivateUpdateBase(yamlMap['base_url']);
    verifyShorebirdUpdateServiceSpkiPins(spkiPins);
  }
  if (profile.isEmpty || profile == 'legacy') {
    if (developmentExceptionsValue == 'true') {
      throw const FormatException(
        '$kShorebirdSecurityDevelopmentExceptionsEnvVar=true is not valid for the legacy '
        'security profile',
      );
    }
    return _compileLegacyShorebirdYaml(
      yamlMap,
      flavor: flavor,
      environment: environment,
      fileSystem: fileSystem,
      hardened: false,
    );
  }
  if (profile != 'hardened' && profile != 'hardened-diversified') {
    throw FormatException(
      'Unsupported $kShorebirdSecurityProfileEnvVar "$profile"; expected "legacy", "hardened" '
      'or "hardened-diversified"',
    );
  }
  // The hardened step wraps the legacy compiler so that its keys and checks
  // apply on every return path (including the native selection_protocol 2
  // early return).
  final Map<String, dynamic> compiled = _compileLegacyShorebirdYaml(
    yamlMap,
    flavor: flavor,
    environment: environment,
    fileSystem: fileSystem,
    hardened: true,
  );
  final Map<String, dynamic> secured = _applyHardenedProfile(
    yamlMap,
    compiled,
    environment: environment,
    developmentExceptionsValue: developmentExceptionsValue,
    diversificationProfileId: profile == 'hardened-diversified' ? diversificationProfileId : null,
  );
  if (certificate != null) {
    secured[kShorebirdUpdateServiceCaDer] = certificate;
    secured[kShorebirdSecurityDevelopmentExceptionsKey] = false;
  }
  if (spkiPins != null) {
    secured[kShorebirdUpdateServiceSpkiPins] = spkiPins;
    secured[kShorebirdSecurityDevelopmentExceptionsKey] = false;
  }
  return secured;
}

Map<String, dynamic> _applyHardenedProfile(
  YamlMap source,
  Map<String, dynamic> compiled, {
  required Map<String, String> environment,
  required String? developmentExceptionsValue,
  required String? diversificationProfileId,
}) {
  final bool developmentExceptions;
  switch (developmentExceptionsValue) {
    case null:
    case 'false':
      developmentExceptions = false;
    case 'true':
      developmentExceptions = true;
    default:
      throw const FormatException(
        '$kShorebirdSecurityDevelopmentExceptionsEnvVar must be unset, "true" or "false"',
      );
  }
  final String? toolchainId = environment[kShorebirdToolchainIdEnvVar];
  if (toolchainId == null || !RegExp(r'^sha256:[0-9a-f]{64}$').hasMatch(toolchainId)) {
    throw const FormatException(
      'The hardened security profile requires $kShorebirdToolchainIdEnvVar of the form '
      'sha256:<64 lowercase hex>',
    );
  }
  // P5 (contract v3): hardened-diversified is hardened plus the profile ID
  // the engine compiled (dart_bytecode_profile).
  if (diversificationProfileId != null) {
    if (!RegExp(r'^sha256:[0-9a-f]{64}$').hasMatch(diversificationProfileId)) {
      throw const FormatException(
        'The hardened-diversified security profile requires '
        '$kShorebirdDiversificationProfileIdEnvVar of the form sha256:<64 lowercase hex>',
      );
    }
    if (!developmentExceptions &&
        kShorebirdDevelopmentDiversificationProfileIds.contains(diversificationProfileId)) {
      throw const FormatException(
        '$kShorebirdDiversificationProfileIdEnvVar names the DEVELOPMENT-ONLY diversification '
        'profile, whose seed is public; only a development build '
        '($kShorebirdSecurityDevelopmentExceptionsEnvVar=true) may use it',
      );
    }
  }
  if (source.containsKey('auto_update') && source['auto_update'] is! bool) {
    throw const FormatException('auto_update must be true or false');
  }
  if (source.containsKey('selection_protocol') && source['selection_protocol'] is! int) {
    throw const FormatException('selection_protocol must be a supported integer');
  }
  final Object? publicKey = compiled['patch_public_key'];
  if (compiled['selection_protocol'] != 3 && (publicKey is! String || publicKey.trim().isEmpty)) {
    throw const FormatException(
      'The hardened security profile requires a pinned patch_public_key or '
      '$kShorebirdPublicKeyEnvVar',
    );
  }
  if (source.containsKey('patch_verification') && source['patch_verification'] != 'strict') {
    throw const FormatException(
      'The hardened security profile requires patch_verification: strict',
    );
  }
  if (source.containsKey('patch_response_verification') &&
      source['patch_response_verification'] != 'required') {
    throw const FormatException(
      'The hardened security profile requires patch_response_verification: required',
    );
  }
  _checkHardenedBaseUrl(source, compiled['base_url'], developmentExceptions);
  compiled['patch_verification'] = 'strict';
  compiled['patch_response_verification'] = 'required';
  if (diversificationProfileId == null) {
    compiled[kShorebirdSecurityProfileKey] = 'hardened';
    compiled[kShorebirdSecurityContractVersionKey] = _kShorebirdSecurityContractVersion;
    compiled[kShorebirdToolchainIdKey] = toolchainId;
  } else {
    compiled[kShorebirdSecurityProfileKey] = 'hardened-diversified';
    compiled[kShorebirdSecurityContractVersionKey] = _kShorebirdDiversifiedContractVersion;
    compiled[kShorebirdToolchainIdKey] = toolchainId;
    compiled[kShorebirdDiversificationProfileIdKey] = diversificationProfileId;
  }
  if (developmentExceptions) {
    compiled[kShorebirdSecurityDevelopmentExceptionsKey] = true;
  }
  return compiled;
}

void _checkHardenedBaseUrl(YamlMap source, Object? baseUrl, bool developmentExceptions) {
  if (!source.containsKey('base_url') || baseUrl is! String || baseUrl.isEmpty) {
    throw const FormatException('The hardened security profile requires an explicit base_url');
  }
  final Uri? uri = Uri.tryParse(baseUrl);
  if (uri == null ||
      uri.host.isEmpty ||
      uri.userInfo.isNotEmpty ||
      RegExp(r'^[^/?#]*//[^/?#]*@').hasMatch(baseUrl)) {
    throw FormatException(
      'The hardened security profile requires base_url to have a host and no user info: $baseUrl',
    );
  }
  if (uri.scheme == 'https') {
    return;
  }
  if (uri.scheme == 'http' && developmentExceptions && _isLoopbackHost(uri.host)) {
    return;
  }
  throw FormatException('The hardened security profile requires an https base_url: $baseUrl');
}

bool _isLoopbackHost(String host) {
  if (host == 'localhost' || host == '::1') {
    return true;
  }
  final RegExpMatch? match = RegExp(
    r'^127\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$',
  ).firstMatch(host);
  return match != null &&
      <int>[1, 2, 3].every((int group) => int.parse(match.group(group)!) <= 255);
}

Map<String, dynamic> _compileLegacyShorebirdYaml(
  YamlMap yamlMap, {
  required String? flavor,
  required Map<String, String> environment,
  required bool hardened,
  FileSystem? fileSystem,
}) {
  final Object? sourceProtocol = yamlMap['selection_protocol'];
  final String? publisherProtocol = environment[kShorebirdSelectionProtocolEnvVar];
  if (yamlMap.containsKey('selection_protocol') &&
      (sourceProtocol is! int || !const <int>{1, 2, 3}.contains(sourceProtocol))) {
    throw const FormatException('selection_protocol must be integer 1, 2 or 3');
  }
  if (publisherProtocol != null &&
      (publisherProtocol != '3' || (sourceProtocol != null && sourceProtocol != 3))) {
    throw const FormatException('The publisher requires selection_protocol: 3');
  }
  final Object? protocol = publisherProtocol == '3' ? 3 : sourceProtocol;
  if (protocol == 3 && !hardened) {
    throw const FormatException('Protocol 3 requires a hardened toolchain');
  }
  final String appId = appIdForFlavor(yamlMap, flavor: flavor);
  final bool structuralUpdates = shorebirdStructuralUpdatesEnabled(yamlMap);
  final bool fullReplacement = shorebirdFullReplacementEnabled(yamlMap);
  final compiled = <String, dynamic>{'app_id': appId};
  if (yamlMap.containsKey(kShorebirdStructuralUpdatesKey)) {
    compiled[kShorebirdStructuralUpdatesKey] = structuralUpdates;
  }
  if (yamlMap.containsKey(kShorebirdFullReplacementKey)) {
    compiled[kShorebirdFullReplacementKey] = fullReplacement;
  }
  void copyIfSet(String key) {
    if (yamlMap[key] != null) {
      compiled[key] = yamlMap[key];
    }
  }

  copyIfSet('base_url');
  copyIfSet('auto_update');
  copyIfSet('patch_verification');
  copyIfSet('patch_response_verification');
  copyIfSet('patch_public_key');
  if (yamlMap.containsKey(kShorebirdNativePatchMaxBytesKey)) {
    final Object? value = yamlMap[kShorebirdNativePatchMaxBytesKey];
    if (value is! int || value <= 0 || value > 0x7fffffffffffffff) {
      throw const FormatException(
        'native_patch_max_bytes must be a positive integer no greater than 9223372036854775807',
      );
    }
    // This is bundled release policy, never a patch or environment override.
    compiled[kShorebirdNativePatchMaxBytesKey] = value;
  }
  // Expectations are public policy, copied from the signed app's build input.
  // The AES key and patch-only paths/hashes must never enter bundled assets.
  const interpreterFields = <String>[
    'aot_patch_runtime_mode',
    'aot_patch_app_build_id',
    'aot_patch_base_flavor_id',
    'aot_patch_base_license_type',
    'aot_patch_flavor_id',
    'aot_patch_license_type',
    'aot_patch_sdk_hash',
    'aot_patch_base_snapshot_hash',
    'aot_patch_obfuscation_map_hash',
    'aot_patch_key_id',
  ];
  for (final key in interpreterFields) {
    final String? override = environment['SHOREBIRD_${key.toUpperCase()}'];
    if (override != null) {
      // A patch build can restore the release's absent optional restriction
      // even when its source YAML names the desired upgrade target.
      if (override.isEmpty &&
          const <String>{
            'aot_patch_app_build_id',
            'aot_patch_flavor_id',
            'aot_patch_license_type',
            'aot_patch_obfuscation_map_hash',
          }.contains(key)) {
        continue;
      }
      compiled[key] = override;
    } else {
      copyIfSet(key);
    }
  }
  final String? baseHash = environment[kShorebirdAotBaseSnapshotHashEnvVar];
  if (baseHash != null) {
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(baseHash)) {
      throw Exception('$kShorebirdAotBaseSnapshotHashEnvVar must be a lowercase SHA-256');
    }
    compiled['aot_patch_base_snapshot_hash'] = baseHash;
  }

  final String? shorebirdPublicKeyEnvVar = environment[kShorebirdPublicKeyEnvVar];
  if (shorebirdPublicKeyEnvVar != null) {
    compiled['patch_public_key'] = shorebirdPublicKeyEnvVar;
  }
  if (compiled['patch_public_key'] is String &&
      (compiled['patch_public_key'] as String).trim().isNotEmpty) {
    compiled.putIfAbsent('patch_response_verification', () => 'required');
  }
  if (compiled['aot_patch_runtime_mode'] == 'dart-bytecode-interpreter') {
    final Object? publicKey = compiled['patch_public_key'];
    if (protocol != 3 && (publicKey is! String || publicKey.trim().isEmpty)) {
      throw Exception(
        'Interpreter patches require a pinned patch_public_key or SHOREBIRD_PUBLIC_KEY',
      );
    }
    compiled['patch_verification'] = 'strict';
    compiled['patch_response_verification'] = 'required';
  }
  // Runtime policy overrides must not contradict the source compiler profile.
  shorebirdStructuralUpdatesEnabled(compiled);
  shorebirdFullReplacementEnabled(compiled);
  if (fullReplacement) {
    final inputs = ShorebirdReplacementInputs.read(fileSystem ?? globals.fs, environment);
    compiled['aot_patch_replacement_base'] = kShorebirdReplacementBaseAsset;
    compiled['aot_patch_host_abi'] = inputs.hostAbi;
    compiled['aot_patch_base_snapshot_hash'] = inputs.snapshotHash;
  }
  final linked = compiled['aot_patch_runtime_mode'] == kShorebirdAotLinkRuntimeMode;
  if (linked || yamlMap['aot_patch_runtime_mode'] == kShorebirdAotLinkRuntimeMode) {
    if (!linked ||
        yamlMap['aot_patch_runtime_mode'] != kShorebirdAotLinkRuntimeMode ||
        ((protocol != null || hardened) &&
            (protocol != 3 ||
                environment[kShorebirdSecurityProfileEnvVar] != 'hardened' ||
                environment[kShorebirdSecurityDevelopmentExceptionsEnvVar] == 'true'))) {
      throw const FormatException('Production ios-aot-link requires hardened protocol 3.');
    }
  }
  if (protocol != null) {
    compiled['selection_protocol'] = protocol;
    if (protocol == 3) {
      if (compiled.containsKey('patch_public_key')) {
        final Object? key = compiled['patch_public_key'];
        if (key is! String || key.isEmpty || base64.encode(base64.decode(key)) != key) {
          throw const FormatException('Invalid patch_public_key encoding');
        }
      }
      compiled.putIfAbsent('patch_verification', () => 'strict');
      compiled.putIfAbsent('patch_response_verification', () => 'required');
    }
    if (linked) {
      // Licensing is publisher metadata. The original snapshot hash belongs
      // to the per-architecture scope, outside the signed YAML.
      compiled.remove('aot_patch_license_type');
      if (!shorebirdValidAotLinkPolicy(compiled) ||
          (yamlMap.containsKey('aot_patch_app_build_id') &&
              yamlMap['aot_patch_app_build_id'] != compiled['aot_patch_app_build_id']) ||
          yamlMap.containsKey('aot_patch_host_abi') ||
          yamlMap.containsKey('aot_patch_replacement_base') ||
          environment.containsKey(kShorebirdNativeSelectionManifest) ||
          environment.containsKey(kShorebirdInterpreterBaseEnvVar) ||
          environment.containsKey(kShorebirdReplacementBaseEnvVar) ||
          environment.containsKey(kShorebirdHostAbiEnvVar)) {
        throw const FormatException('Invalid ios-aot-link release policy.');
      }
      return compiled;
    }
    if (protocol == 2 || protocol == 3) {
      if (environment.containsKey(kShorebirdNativeSelectionManifest) ||
          compiled['aot_patch_runtime_mode'] != 'dart-bytecode-interpreter') {
        // Native license/expiry are publisher metadata. They do not restrict
        // the bundled free host or establish an interpreter artifact policy.
        compiled.remove('aot_patch_license_type');
        compiled.putIfAbsent('patch_verification', () => 'strict');
        final inputs = ShorebirdNativeSelectionInputs.read(fileSystem ?? globals.fs, environment);
        if (compiled['patch_verification'] != 'strict' ||
            compiled['patch_response_verification'] != 'required' ||
            (protocol == 2 &&
                (compiled['patch_public_key'] is! String ||
                    (compiled['patch_public_key'] as String).trim().isEmpty)) ||
            inputs.appId != appId ||
            (compiled['aot_patch_app_build_id'] != null &&
                compiled['aot_patch_app_build_id'] != inputs.releaseVersion) ||
            (compiled['aot_patch_runtime_mode'] != null &&
                compiled['aot_patch_runtime_mode'] != 'native-aot') ||
            structuralUpdates ||
            fullReplacement ||
            interpreterFields
                .where(
                  (String key) =>
                      key != 'aot_patch_runtime_mode' && key != 'aot_patch_app_build_id',
                )
                .any(compiled.containsKey)) {
          throw const FormatException(
            'Compiled native policy differs from immutable release scope',
          );
        }
        compiled['aot_patch_app_build_id'] = inputs.releaseVersion;
        return compiled;
      }
      final inputs = ShorebirdSelectionInputs.read(fileSystem ?? globals.fs, environment);
      final profile = fullReplacement
          ? 'interpreter-full'
          : structuralUpdates
          ? 'interpreter-structural'
          : 'interpreter-body';
      if (compiled['aot_patch_runtime_mode'] != 'dart-bytecode-interpreter' ||
          compiled['patch_verification'] != 'strict' ||
          compiled['patch_response_verification'] != 'required' ||
          (protocol == 2 &&
              (compiled['patch_public_key'] is! String ||
                  (compiled['patch_public_key'] as String).trim().isEmpty)) ||
          (protocol == 3 &&
              compiled['aot_patch_app_build_id'] != inputs.scope['release_version']) ||
          inputs.scope['app_id'] != appId ||
          inputs.scope['runtime_profile'] != profile ||
          inputs.scope['base_artifact_hash'] != compiled['aot_patch_base_snapshot_hash'] ||
          inputs.scope['host_abi_hash'] != compiled['aot_patch_host_abi']) {
        throw const FormatException('Compiled policy differs from immutable release scope');
      }
    }
  }
  return compiled;
}
