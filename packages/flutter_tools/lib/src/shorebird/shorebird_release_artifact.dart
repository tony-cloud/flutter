// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

/// Verification of signed hardened packaging content and distribution evidence.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:archive/archive.dart' show ArchiveException, ArchiveFile, ZipDecoder, ZipFileHeader;
import 'package:crypto/crypto.dart' show sha256;
import 'package:yaml/yaml.dart';

import '../base/file_system.dart';
import 'shorebird_aot_link.dart';
import 'shorebird_aot_link_selection.dart';
import 'shorebird_build_manifest.dart';
import 'shorebird_deployment_trust.dart';
import 'shorebird_ed25519.dart';
import 'shorebird_json.dart';
import 'shorebird_release_trust.dart';
import 'shorebird_replacement.dart';
import 'shorebird_selection.dart';
import 'shorebird_update_service_trust.dart';

/// The platforms whose distributables can be re-verified.
const kShorebirdVerifiablePlatforms = <String>['android', 'ios', 'macos', 'windows', 'linux'];

/// Thrown when the distributable does not match what the build signed.
class ShorebirdArtifactVerificationException implements Exception {
  const ShorebirdArtifactVerificationException(this.code, this.message);

  /// The updater gate code the device would report, or `artifact_*` for a
  /// packaging problem the device cannot see (no YAML, no engine module).
  final String code;
  final String message;

  @override
  String toString() => '$code: $message';
}

Never _fail(String code, String message) =>
    throw ShorebirdArtifactVerificationException(code, message);

/// What the distributable must declare: the toolchain the CLI built with.
class ShorebirdExpectedPolicy {
  const ShorebirdExpectedPolicy({
    required this.securityProfile,
    required this.toolchainId,
    required this.pinnedRoot,
    this.minDelegationsVersion = 1,
    this.developmentExceptions = false,
    this.diversificationProfileId,
  });

  /// Reads the hardened build environment the CLI passes to `flutter build`.
  factory ShorebirdExpectedPolicy.fromEnvironment(Map<String, String> environment) {
    final String profile = environment['SHOREBIRD_SECURITY_PROFILE'] ?? '';
    if (profile != 'hardened' && profile != 'hardened-diversified') {
      throw const FormatException(
        'Re-verification applies to hardened releases: set SHOREBIRD_SECURITY_PROFILE',
      );
    }
    final String toolchainId = environment['SHOREBIRD_TOOLCHAIN_ID'] ?? '';
    final String pin = environment[kShorebirdReleaseRootEnvVar] ?? '';
    if (toolchainId.isEmpty || pin.isEmpty) {
      throw const FormatException(
        'Re-verification needs SHOREBIRD_TOOLCHAIN_ID and $kShorebirdReleaseRootEnvVar',
      );
    }
    final String minimum = environment[kShorebirdReleaseMinDelegationsVersionEnvVar] ?? '';
    if (minimum.isNotEmpty && !RegExp(r'^[1-9][0-9]{0,8}$').hasMatch(minimum)) {
      throw const FormatException(
        '$kShorebirdReleaseMinDelegationsVersionEnvVar must be a positive integer',
      );
    }
    final String profileId = environment['SHOREBIRD_DIVERSIFICATION_PROFILE_ID'] ?? '';
    if (!shorebirdSha256Id.hasMatch(toolchainId) ||
        (profile == 'hardened-diversified'
            ? !shorebirdSha256Id.hasMatch(profileId)
            : profileId.isNotEmpty)) {
      throw const FormatException('Invalid toolchain or diversification profile ID');
    }
    final List<int> root = base64.decode(pin);
    if (base64.encode(root) != pin) {
      throw const FormatException('The compiled release root must use canonical base64');
    }
    return ShorebirdExpectedPolicy(
      securityProfile: profile,
      toolchainId: toolchainId,
      pinnedRoot: root,
      minDelegationsVersion: minimum.isEmpty ? 1 : int.parse(minimum),
      developmentExceptions: environment['SHOREBIRD_SECURITY_DEVELOPMENT_EXCEPTIONS'] == 'true',
      diversificationProfileId: profileId.isEmpty ? null : profileId,
    );
  }

  final String securityProfile;
  final String toolchainId;
  final List<int> pinnedRoot;
  final int minDelegationsVersion;
  final bool developmentExceptions;
  final String? diversificationProfileId;

  bool get diversified => securityProfile == 'hardened-diversified';
}

/// A manifest that verified under the compiled root.
class ShorebirdVerifiedManifest {
  ShorebirdVerifiedManifest._(
    this.manifestSha256,
    this.modules,
    this.deploymentTrust,
    this.packageIdentity,
    this.appId,
    this.selectionProtocol,
    this.releaseBuildId,
    this.linkedAot,
  );

  /// Lowercase hex SHA-256 of the manifest bytes (the release record key).
  final String manifestSha256;

  /// Platform and architecture mapped to the signed engine measurement.
  final Map<(String, String), String> modules;

  final String deploymentTrust;
  final ShorebirdPackageIdentity packageIdentity;
  final String appId;
  final int? selectionProtocol;
  final String? releaseBuildId;
  final bool linkedAot;
}

List<int> _unb64url(String value, String what) {
  if (!RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(value)) {
    _fail('manifest_malformed', '$what is not unpadded base64url');
  }
  try {
    final List<int> bytes = base64Url.decode(base64Url.normalize(value));
    if (base64Url.encode(bytes).replaceAll('=', '') != value) {
      _fail('manifest_malformed', '$what is not canonical unpadded base64url');
    }
    return bytes;
  } on FormatException {
    _fail('manifest_malformed', '$what is not base64url');
  }
}

const int kShorebirdMaxYamlBytes = 1024 * 1024;

const _kManifestPrefix = 'shorebird_build_manifest: ';

/// Verifies the manifest of one bundled hardened `shorebird.yaml` [text]
/// with the updater gate's order and rules (§9.4, §10.5, §11.6), except the
/// module and package identity checks, which need the packaged binaries.
/// [verificationTime] checks whether trust and the delegated signer are
/// current for publication. Omit it for offline inspection.
ShorebirdVerifiedManifest verifyShorebirdBuildManifest(
  String text,
  ShorebirdExpectedPolicy expected, {
  required String platform,
  DateTime? verificationTime,
}) {
  if (text.contains('\r') ||
      text.contains('\u0000') ||
      text.startsWith('\uFEFF') ||
      utf8.encode(text).length > kShorebirdMaxYamlBytes) {
    _fail('manifest_malformed', 'the YAML has invalid size or encoding');
  }
  final String body = text.endsWith('\n') ? text.substring(0, text.length - 1) : text;
  final int at = body.lastIndexOf('\n') + 1;
  final String line = body.substring(at);
  if (!line.startsWith(_kManifestPrefix)) {
    _fail(
      body.contains('\n$_kManifestPrefix') || body.startsWith(_kManifestPrefix)
          ? 'manifest_malformed'
          : 'manifest_missing',
      'the last line is not the build manifest',
    );
  }
  final String config = text.substring(0, at);
  if (config.contains(kShorebirdBuildManifestKey)) {
    _fail('manifest_malformed', 'the build manifest appears more than once');
  }
  final String token = line.substring(_kManifestPrefix.length);
  final prefix = expected.diversified ? 'v3.' : 'v2.';
  if (!token.startsWith(prefix)) {
    _fail('manifest_malformed', 'expected a $prefix token');
  }
  final List<String> parts = token.substring(prefix.length).split('.');
  if (parts.length != 3) {
    _fail('manifest_malformed', 'the token must have three parts');
  }
  final List<int> manifestBytes = _unb64url(parts[0], 'manifest');
  final List<int> signature = _unb64url(parts[1], 'signature');
  final List<int> bundle = _unb64url(parts[2], 'release trust');
  if (manifestBytes.length > 16 * 1024 || signature.length != 64) {
    _fail('manifest_malformed', 'the manifest or signature has invalid size');
  }
  final ShorebirdReleaseTrust trust;
  try {
    trust = verifyShorebirdReleaseTrust(
      bundle,
      pinnedRoot: expected.pinnedRoot,
      minDelegationsVersion: expected.minDelegationsVersion,
    );
  } on ShorebirdReleaseTrustException catch (error) {
    _fail(error.code, error.message);
  }
  if (trust.development && !expected.developmentExceptions) {
    _fail(
      'trust_development',
      'a production artifact cannot use the DEVELOPMENT-ONLY release root',
    );
  }
  final Object? decoded;
  try {
    final String json = utf8.decode(manifestBytes);
    if (utf8.encode(json).length != manifestBytes.length) {
      throw const FormatException('invalid JSON encoding');
    }
    decoded = decodeShorebirdJson(json, document: 'build manifest');
  } on FormatException {
    _fail('manifest_malformed', 'the manifest is not JSON');
  }
  if (decoded is! Map<String, Object?> || decoded['signer_key_id'] is! String) {
    _fail('manifest_malformed', 'the manifest has no signer');
  }
  final List<int> key;
  try {
    key = trust.roleKey(
      ShorebirdSigningRole.buildManifest,
      decoded['signer_key_id']! as String,
      at: verificationTime,
    );
  } on ShorebirdReleaseTrustException catch (error) {
    _fail(error.code, error.message);
  }
  final manifestSha256 = sha256.convert(manifestBytes).toString();
  if (signature.length != 64 ||
      !ed25519Verify(
        key,
        utf8.encode('$kShorebirdBuildManifestSignatureDomain$manifestSha256'),
        signature,
      )) {
    _fail('manifest_bad_signature', 'the manifest signature does not verify');
  }

  final contract = expected.diversified ? 3 : 2;
  final expectedFields = <String, Object?>{
    'schema': 'open-shorebird.build-manifest',
    'contract_version': contract,
    'security_profile': expected.securityProfile,
    'toolchain_id': expected.toolchainId,
    'development_exceptions': expected.developmentExceptions,
    'delegations_sha256': trust.delegationsSha256,
    if (expected.diversified) 'diversification_profile_id': expected.diversificationProfileId,
  };
  final fields = <String>{
    ...expectedFields.keys,
    'signer_key_id',
    'config_sha256',
    'modules',
    'package_identity',
  };
  bool digest(Object? value) => value is String && shorebirdLowerHexDigest.hasMatch(value);
  if (decoded.length != fields.length ||
      !decoded.keys.toSet().containsAll(fields) ||
      decoded['schema'] is! String ||
      decoded['contract_version'] is! int ||
      decoded['security_profile'] is! String ||
      decoded['toolchain_id'] is! String ||
      decoded['development_exceptions'] is! bool ||
      !digest(decoded['config_sha256']) ||
      !digest(decoded['delegations_sha256']) ||
      (expected.diversified &&
          (decoded['diversification_profile_id'] is! String ||
              !shorebirdSha256Id.hasMatch(decoded['diversification_profile_id']! as String)))) {
    _fail('manifest_malformed', 'invalid manifest fields');
  }
  final Map<(String, String), String> modules = _manifestModules(decoded['modules']);
  final ShorebirdPackageIdentity identity;
  try {
    identity = ShorebirdPackageIdentity.fromJson(decoded['package_identity']);
  } on FormatException catch (error) {
    _fail('manifest_malformed', error.message);
  }
  for (final MapEntry<String, Object?> field in expectedFields.entries) {
    if (decoded[field.key] != field.value) {
      _fail('manifest_policy_mismatch', '${field.key} differs from the toolchain policy');
    }
  }
  if (decoded['config_sha256'] != sha256.convert(utf8.encode(config)).toString()) {
    _fail('config_digest_mismatch', 'the YAML differs from the bytes the manifest signed');
  }

  final Object? yaml;
  try {
    yaml = loadYaml(config);
  } on YamlException {
    _fail('manifest_malformed', 'the YAML does not parse or contains duplicate keys');
  }
  if (yaml is! YamlMap ||
      yaml.containsKey(kShorebirdBuildManifestKey) ||
      yaml['security_profile'] != expected.securityProfile ||
      yaml['security_contract_version'] is! int ||
      yaml['security_contract_version'] != contract ||
      yaml['toolchain_id'] != expected.toolchainId ||
      (yaml.containsKey('security_development_exceptions') &&
          yaml['security_development_exceptions'] is! bool) ||
      (yaml['security_development_exceptions'] ?? false) != expected.developmentExceptions ||
      yaml['diversification_profile_id'] != expected.diversificationProfileId ||
      (!expected.diversified && yaml.containsKey('diversification_profile_id'))) {
    _fail('manifest_policy_mismatch', 'the YAML declaration differs from the toolchain');
  }
  _verifyConfigFloor(yaml, expected);
  try {
    verifyShorebirdSignedUpdateServiceTrust(yaml, config, verificationTime ?? DateTime.now());
  } on FormatException catch (error) {
    _fail('manifest_policy_mismatch', error.message);
  }
  final Object? appId = yaml['app_id'];
  final Object? selectionProtocol = yaml['selection_protocol'];
  final Object? releaseBuildId = yaml['aot_patch_app_build_id'];
  if (appId is! String ||
      appId.isEmpty ||
      (yaml.containsKey('auto_update') &&
          (yaml['auto_update'] is! bool ||
              !RegExp(
                r'^[ \t]*auto_update[ \t]*:[ \t]*(true|false)[ \t]*$',
                multiLine: true,
              ).hasMatch(config))) ||
      (yaml.containsKey('selection_protocol') &&
          (selectionProtocol is! int || !const <int>{1, 2, 3}.contains(selectionProtocol))) ||
      ((selectionProtocol == 3 || (platform == 'linux' && selectionProtocol == 2)) &&
          (releaseBuildId is! String || releaseBuildId.isEmpty)) ||
      (selectionProtocol == 3 &&
          (expected.developmentExceptions ||
              yaml['patch_verification'] != 'strict' ||
              yaml['patch_response_verification'] != 'required'))) {
    _fail(
      'manifest_policy_mismatch',
      'invalid authenticated app ID, update policy or selection protocol',
    );
  }

  final linkedAot = yaml['aot_patch_runtime_mode'] == kShorebirdAotLinkRuntimeMode;
  if (linkedAot &&
      (platform != 'ios' ||
          expected.securityProfile != 'hardened' ||
          !shorebirdValidAotLinkPolicy(yaml) ||
          modules.length != 1 ||
          !modules.containsKey(('ios', 'aarch64')))) {
    _fail('manifest_policy_mismatch', 'invalid signed ios-aot-link release policy');
  }

  final Object? deployment = yaml[kShorebirdDeploymentTrustKey];
  if (deployment is! String ||
      !config.split('\n').contains('$kShorebirdDeploymentTrustKey: $deployment')) {
    _fail('deployment_invalid', 'the signed YAML requires a flat deployment_trust declaration');
  }
  final String? problem = identity.deploymentProblem(
    platform,
    deployment,
    development: expected.developmentExceptions,
  );
  if (problem != null) {
    _fail('deployment_invalid', problem);
  }
  return ShorebirdVerifiedManifest._(
    manifestSha256,
    Map<(String, String), String>.unmodifiable(modules),
    deployment,
    identity,
    appId,
    selectionProtocol as int?,
    releaseBuildId is String ? releaseBuildId : null,
    linkedAot,
  );
}

Map<(String, String), String> _manifestModules(Object? value) {
  if (value is! List<Object?>) {
    _fail('manifest_malformed', 'the manifest has no module list');
  }
  final modules = <(String, String), String>{};
  for (final Object? entry in value) {
    if (entry is! Map<String, Object?> ||
        entry.length != 3 ||
        entry['platform'] is! String ||
        entry['arch'] is! String ||
        entry['measurement'] is! String) {
      _fail('manifest_malformed', 'invalid manifest module entry');
    }
    final platform = entry['platform']! as String;
    final arch = entry['arch']! as String;
    final measurement = entry['measurement']! as String;
    if (!(kShorebirdSupportedArches[platform]?.contains(arch) ?? false) ||
        !shorebirdSha256Id.hasMatch(measurement) ||
        modules.containsKey((platform, arch))) {
      _fail('manifest_malformed', 'invalid or duplicate manifest module entry');
    }
    modules[(platform, arch)] = measurement;
  }
  return modules;
}

void _verifyConfigFloor(YamlMap yaml, ShorebirdExpectedPolicy expected) {
  if (yaml['selection_protocol'] != 3 || yaml.containsKey('patch_public_key')) {
    final Object? key = yaml['patch_public_key'];
    if (key is! String || key.trim().isEmpty) {
      _fail('manifest_policy_mismatch', 'missing authenticated patch public key');
    }
    try {
      final String encoded = yaml['selection_protocol'] == 3 ? key : key.trim();
      if (base64.encode(base64.decode(encoded)) != encoded) {
        throw const FormatException('noncanonical key');
      }
    } on FormatException {
      _fail('manifest_policy_mismatch', 'invalid authenticated patch public key');
    }
  }
  final Object? url = yaml['base_url'];
  final Uri? uri = url is String ? Uri.tryParse(url) : null;
  if (uri == null ||
      !uri.hasAuthority ||
      uri.host.isEmpty ||
      uri.authority.contains('@') ||
      RegExp(r'[\s\x00-\x1f\x7f]').hasMatch(url! as String) ||
      !(uri.isScheme('https') ||
          (expected.developmentExceptions && uri.isScheme('http') && _isLoopback(uri.host))) ||
      (yaml.containsKey('patch_verification') && yaml['patch_verification'] != 'strict') ||
      (yaml.containsKey('patch_response_verification') &&
          yaml['patch_response_verification'] != 'required')) {
    _fail('manifest_policy_mismatch', 'the authenticated YAML is below the hardened floor');
  }
}

bool _isLoopback(String host) {
  if (host == 'localhost' || host == '::1') {
    return true;
  }
  final List<String> octets = host.split('.');
  return octets.length == 4 &&
      octets.first == '127' &&
      octets.every((String octet) {
        final int? value = int.tryParse(octet);
        return value != null && value >= 0 && value <= 255 && octet == '$value';
      });
}

/// The kind of evidence a verifier request requires.
enum ShorebirdArtifactStage {
  build('build'),
  component('component'),
  finalHost('final-host');

  const ShorebirdArtifactStage(this.cliName);
  final String cliName;
}

/// The exact packaged objects submitted to a host-native distribution check.
class ShorebirdDistributionInput {
  const ShorebirdDistributionInput({
    required this.platform,
    required this.artifactPath,
    required this.appPrefix,
    required this.splitApks,
    required this.engineFiles,
    required this.manifests,
    required this.entries,
    required this.arches,
    required this.observedHashes,
  });

  final String platform;
  final String artifactPath;
  final String appPrefix;
  final List<String> splitApks;
  final List<String> engineFiles;
  final Map<String, ShorebirdVerifiedManifest> manifests;
  final Map<String, Uint8List Function()> entries;
  final Set<String> arches;
  final Map<String, String> observedHashes;
}

/// Verifies the deployment boundary with the native host tooling.
typedef ShorebirdDistributionVerifier =
    Map<String, Object?> Function(ShorebirdDistributionInput input);

const _yamlName = 'shorebird.yaml';
const _androidYaml = 'assets/flutter_assets/$_yamlName';
const _desktopYaml = 'data/flutter_assets/$_yamlName';
const _iosYaml = 'Frameworks/App.framework/flutter_assets/$_yamlName';
const _macosYaml =
    'Contents/Frameworks/App.framework/Versions/A/Resources/flutter_assets/$_yamlName';
const _iosEngine = 'Frameworks/Flutter.framework/Flutter';
const _macosEngine = 'Contents/Frameworks/FlutterMacOS.framework/Versions/A/FlutterMacOS';
const _linuxEngine = 'lib/libflutter_linux_gtk.so';
const _windowsEngine = 'flutter_windows.dll';
const _iosComponentYaml = 'App.xcframework/ios-arm64/App.framework/flutter_assets/$_yamlName';

bool _relativePath(String path) {
  return !path.contains(r'\') &&
      !path.contains('\u0000') &&
      !path.contains(':') &&
      !path.split('/').any((String part) => part.isEmpty || part == '.' || part == '..');
}

bool _zipLocalHeaderMatches(Uint8List bytes, ZipFileHeader header) {
  final int? offset = header.localHeaderOffset;
  if (offset == null || offset < 0 || offset + 30 > bytes.length) {
    return false;
  }
  final data = ByteData.sublistView(bytes, offset, offset + 30);
  if (data.getUint32(0, Endian.little) != 0x04034b50) {
    return false;
  }
  final int fnLen = data.getUint16(26, Endian.little);
  if (offset + 30 + fnLen > bytes.length) {
    return false;
  }
  final List<int> expected = utf8.encode(header.filename);
  if (expected.length != fnLen) {
    return false;
  }
  for (var i = 0; i < fnLen; i++) {
    if (bytes[offset + 30 + i] != expected[i]) {
      return false;
    }
  }
  return true;
}

Map<String, Uint8List Function()> _entries(FileSystem fs, String path) {
  switch (fs.typeSync(path, followLinks: false)) {
    case FileSystemEntityType.directory:
      final Directory root = fs.directory(path);
      return <String, Uint8List Function()>{
        for (final FileSystemEntity entity in root.listSync(recursive: true, followLinks: false))
          if (entity is File)
            fs.path.relative(entity.path, from: root.path).replaceAll(fs.path.separator, '/'):
                entity.readAsBytesSync,
      };
    case FileSystemEntityType.file:
      final Uint8List zipBytes = fs.file(path).readAsBytesSync();
      final decoder = ZipDecoder();
      final List<ArchiveFile> files;
      try {
        files = decoder.decodeBytes(zipBytes).files;
      } on ArchiveException {
        _fail('artifact_ambiguous', '$path is not a valid ZIP archive');
      } on FormatException {
        _fail('artifact_ambiguous', '$path is not a valid ZIP archive');
      }
      if (decoder.directory.numberOfThisDisk != 0 ||
          decoder.directory.diskWithTheStartOfTheCentralDirectory != 0 ||
          decoder.directory.totalCentralDirectoryEntries != decoder.directory.fileHeaders.length ||
          decoder.directory.fileHeaders.isEmpty) {
        _fail('artifact_ambiguous', '$path has an invalid ZIP central directory');
      }
      final names = <String>{};
      final kinds = <String, bool>{};
      final appleNames = <String, String>{};
      final bool caseInsensitive = path.endsWith('.ipa');
      for (final ZipFileHeader header in decoder.directory.fileHeaders) {
        final bool isDir = header.filename.endsWith('/');
        final String name = isDir
            ? header.filename.substring(0, header.filename.length - 1)
            : header.filename;
        final int os = header.versionMadeBy >> 8;
        final int type =
            (os == 3 || os == 19) ? (((header.externalFileAttributes ?? 0) >> 16) & 0xf000) : 0;
        if (header.file == null ||
            !_zipLocalHeaderMatches(zipBytes, header) ||
            header.diskNumberStart != 0 ||
            !_relativePath(name) ||
            !names.add(name)) {
          _fail('artifact_ambiguous', '$path contains an invalid or duplicate ZIP member $name');
        }
        if (type == 0xa000 || (type != 0 && type != 0x8000 && type != 0x4000)) {
          _fail('artifact_ambiguous', '$path contains symbolic or unsupported ZIP member $name');
        }
        final bool entryIsDir = isDir || type == 0x4000;
        if (kinds.putIfAbsent(name, () => entryIsDir) != entryIsDir) {
          _fail('artifact_ambiguous', '$path contains conflicting ZIP member $name');
        }
        final List<String> parts = name.split('/');
        for (var i = 1; i < parts.length; i++) {
          final String parent = parts.take(i).join('/');
          if (!kinds.putIfAbsent(parent, () => true)) {
            _fail('artifact_ambiguous', '$path traverses a non-directory ZIP member $parent');
          }
        }
        if (caseInsensitive) {
          var prefix = '';
          for (final part in parts) {
            prefix = '$prefix/$part';
            if (appleNames.putIfAbsent(prefix.toLowerCase(), () => prefix) != prefix) {
              _fail('artifact_ambiguous', '$path contains case aliases');
            }
          }
        }
      }
      if (files.any((ArchiveFile file) => file.isSymbolicLink)) {
        _fail('artifact_ambiguous', '$path contains symbolic ZIP members');
      }
      return <String, Uint8List Function()>{
        for (final ArchiveFile file in files)
          if (file.isFile && !file.isSymbolicLink)
            file.name: () => Uint8List.fromList(file.content as List<int>),
      };
    case FileSystemEntityType.link:
    case FileSystemEntityType.notFound:
    case FileSystemEntityType.pipe:
    case FileSystemEntityType.unixDomainSock:
      break;
  }
  _fail('artifact_missing', '$path does not exist as a regular file or directory');
}

bool _simulatorComponent(String path) => RegExp(
  r'^((App|Flutter|ShorebirdFlutter)\.xcframework/)?'
  r'ios-(arm64|x86_64|arm64_x86_64)-simulator/',
).hasMatch(path);

String _appPrefix(FileSystem fs, String path, String platform, Iterable<String> entries) {
  if (fs.path.extension(path) == '.app' &&
      fs.typeSync(path, followLinks: false) == FileSystemEntityType.directory) {
    return '';
  }
  final RegExp container = switch ((platform, fs.path.extension(path))) {
    ('ios', '.ipa') => RegExp(r'^(Payload/[^/]+\.app)/'),
    ('ios', '.xcarchive') => RegExp(r'^(Products/Applications/[^/]+\.app)/'),
    _ => _fail('artifact_unsupported', 'expected a standard $platform app package'),
  };
  final apps = <String>{
    for (final String entry in entries)
      if (container.firstMatch(entry) case final RegExpMatch match) match.group(1)!,
  };
  if (apps.length != 1) {
    _fail('artifact_ambiguous', 'the package must contain exactly one root app');
  }
  return '${apps.single}/';
}

/// Expected loader paths. An explicit target record can add a standard iOS
/// extension, whose app and engine framework paths are local to the extension.
Map<String, String?> _loaderPaths({
  required String platform,
  required ShorebirdArtifactStage stage,
  required String artifactPath,
  required String prefix,
  required Set<String> targets,
  required Map<String, Uint8List Function()> entries,
}) {
  if (stage == ShorebirdArtifactStage.component) {
    if (platform == 'android' && artifactPath.endsWith('.aar')) {
      return const <String, String?>{_androidYaml: null};
    }
    if (platform == 'ios') {
      if (artifactPath.endsWith('/App.xcframework') || artifactPath == 'App.xcframework') {
        return const <String, String?>{'ios-arm64/App.framework/flutter_assets/$_yamlName': null};
      }
      final engines = <String>[
        for (final String framework in <String>['Flutter', 'ShorebirdFlutter'])
          if (entries.containsKey('$framework.xcframework/ios-arm64/Flutter.framework/Flutter'))
            '$framework.xcframework/ios-arm64/Flutter.framework/Flutter',
      ];
      if (engines.length > 1) {
        _fail('artifact_ambiguous', 'two iOS device engine frameworks are packaged');
      }
      return <String, String?>{_iosComponentYaml: engines.singleOrNull};
    }
    _fail('artifact_unsupported', 'expected an Android AAR or iOS XCFramework output');
  }
  switch (platform) {
    case 'android':
      if (artifactPath.endsWith('.aab')) {
        if (stage == ShorebirdArtifactStage.finalHost) {
          _fail('distribution_pending', 'verify the distributed APK or split APK set for Play');
        }
        return const <String, String?>{'base/$_androidYaml': null};
      }
      if (artifactPath.endsWith('.apk')) {
        return const <String, String?>{_androidYaml: null};
      }
      _fail('artifact_unsupported', 'expected an Android app bundle or APK');
    case 'ios':
      if (stage == ShorebirdArtifactStage.finalHost && artifactPath.endsWith('.xcarchive')) {
        _fail('distribution_pending', 'verify the exported iOS device app or IPA');
      }
      final paths = <String, String?>{'$prefix$_iosYaml': '$prefix$_iosEngine'};
      final extension = RegExp(r'^PlugIns/[^/]+\.appex/$');
      for (final String target in targets.where((String path) => path != '$prefix$_iosYaml')) {
        if (!target.startsWith(prefix) || !target.endsWith(_iosYaml)) {
          _fail('artifact_target_record', '$target is outside a standard iOS loader layout');
        }
        final String root = target.substring(prefix.length, target.length - _iosYaml.length);
        if (!extension.hasMatch(root)) {
          _fail('artifact_target_record', '$target is outside a standard iOS loader layout');
        }
        paths[target] = '$prefix$root$_iosEngine';
      }
      return paths;
    case 'macos':
      return const <String, String?>{_macosYaml: _macosEngine};
    case 'windows':
      return const <String, String?>{_desktopYaml: _windowsEngine};
    case 'linux':
      return const <String, String?>{_desktopYaml: _linuxEngine};
  }
  _fail('artifact_unsupported', 'cannot verify $platform distributables');
}

void _checkRecordTargets(Set<String>? digests, Map<String, String> targets, Set<String> paths) {
  if (targets.isNotEmpty &&
      (targets.length != paths.length || !targets.keys.toSet().containsAll(paths))) {
    _fail('artifact_target_record', 'supply the recorded digest for every loader YAML path');
  }
  if (targets.isNotEmpty && digests != null) {
    _fail('artifact_target_record', 'use loader path records or a single manifest digest');
  }
  if (digests != null && (paths.length != 1 || digests.length != 1)) {
    _fail('artifact_target_record', 'a single loader target requires its one recorded digest');
  }
  if (<String>[
    ...?digests,
    ...targets.values,
  ].any((String digest) => !shorebirdLowerHexDigest.hasMatch(digest))) {
    _fail('artifact_target_record', 'manifest digests must be 64 lowercase hexadecimal digits');
  }
}

bool _looksLikeEngine(String path) =>
    const <String>{
      'libflutter.so',
      _windowsEngine,
      'libflutter_linux_gtk.so',
    }.contains(path.split('/').last) ||
    path.endsWith('/Flutter.framework/Flutter') ||
    path.endsWith('/FlutterMacOS.framework/FlutterMacOS') ||
    path.contains('/FlutterMacOS.framework/Versions/') && path.endsWith('/FlutterMacOS');

void _verifyMacosAliases(FileSystem fs, String root) {
  void check(String alias, String canonical) {
    final File file = fs.file(fs.path.joinAll(<String>[root, ...alias.split('/')]));
    final File expected = fs.file(fs.path.joinAll(<String>[root, ...canonical.split('/')]));
    if (!file.existsSync() ||
        file.resolveSymbolicLinksSync() != expected.resolveSymbolicLinksSync()) {
      _fail(
        'artifact_ambiguous',
        'the macOS framework loader path $alias does not resolve to $canonical',
      );
    }
  }

  check('Contents/Frameworks/FlutterMacOS.framework/FlutterMacOS', _macosEngine);
  check('Contents/Frameworks/App.framework/Resources/flutter_assets/$_yamlName', _macosYaml);
}

/// Collects publication facts from the exact loader and baseline bytes used
/// for final-host verification. Linux also passes these file hashes to its
/// privileged deployment evidence check.
List<Map<String, Object?>> _publicationTargets({
  required String platform,
  required Map<String, Uint8List Function()> entries,
  required Map<String, Uint8List Function()> androidImages,
  required Map<String, String> observedHashes,
  required Map<String, ShorebirdVerifiedManifest> policies,
  required Map<String, Set<String>> loaderArches,
  required String Function(Uint8List application)? measureLinkedAot,
}) {
  final targets = <Map<String, Object?>>[];
  final bool native = const <String>{'android', 'linux', 'windows'}.contains(platform);
  for (final MapEntry<String, ShorebirdVerifiedManifest> entry in policies.entries) {
    final ShorebirdVerifiedManifest policy = entry.value;
    if (policy.selectionProtocol != 3) {
      continue;
    }
    final String prefix = entry.key.substring(0, entry.key.lastIndexOf('/') + 1);
    final List<String> arches = loaderArches[entry.key]!.toList()..sort();
    const scopeFields = <String>{
      'app_id',
      'release_version',
      'platform',
      'arch',
      'base_artifact_hash',
      'host_abi_hash',
      'runtime_profile',
    };
    final assigned = <String>{};
    for (final arch in arches) {
      final name = '${prefix}shorebird_release_scope_${platform}_$arch.json';
      assigned.add(name);
      final Uint8List? bytes = entries[name]?.call();
      if (bytes == null || bytes.isEmpty || bytes.length > 4096) {
        _fail('artifact_scope', 'missing or oversized final-host release scope');
      }
      final Object? decoded;
      try {
        final String text = utf8.decode(bytes);
        if (utf8.encode(text).length != bytes.length) {
          throw const FormatException('invalid UTF-8 encoding');
        }
        decoded = decodeShorebirdJson(text, document: 'release scope');
      } on FormatException {
        _fail('artifact_scope', 'invalid final-host release scope');
      }
      if (decoded is! Map<String, Object?> ||
          decoded.length != scopeFields.length ||
          !decoded.keys.toSet().containsAll(scopeFields) ||
          decoded['app_id'] != policy.appId ||
          decoded['release_version'] != policy.releaseBuildId ||
          decoded['platform'] != platform ||
          decoded['arch'] != arch) {
        _fail('artifact_scope', 'final-host release scope differs from the build manifest');
      }
      final Object? runtime = decoded['runtime_profile'];
      final Object? hostAbi = decoded['host_abi_hash'];
      final bool supported = switch (runtime) {
        kShorebirdAotLinkRuntimeMode => platform == 'ios' && arch == 'aarch64' && hostAbi == null,
        'native-aot' => native && hostAbi == null,
        'interpreter-body' || 'interpreter-structural' => platform == 'ios' && hostAbi == null,
        'interpreter-full' =>
          !native && hostAbi is String && shorebirdLowerHexDigest.hasMatch(hostAbi),
        _ => false,
      };
      if (!supported || policy.linkedAot != (runtime == kShorebirdAotLinkRuntimeMode)) {
        _fail('artifact_scope', 'unsupported final-host runtime profile');
      }
      final String baseline = switch (platform) {
        'android' =>
          'lib/${kShorebirdAndroidAbiArches.entries.singleWhere((MapEntry<String, String> abi) => abi.value == arch).key}/libapp.so',
        'linux' => 'lib/libapp.so',
        'windows' => 'data/app.so',
        'ios' when policy.linkedAot =>
          '${prefix.substring(0, prefix.length - 'flutter_assets/'.length)}App',
        _ =>
          prefix +
              (runtime == 'interpreter-full'
                  ? kShorebirdReplacementBaseAsset
                  : kShorebirdInterpreterBaseAsset),
      };
      final Uint8List? image = (platform == 'android' ? androidImages : entries)[baseline]?.call();
      if (image == null || image.isEmpty) {
        _fail('artifact_scope', 'missing final-host application baseline');
      }
      final String digest;
      if (policy.linkedAot) {
        if (measureLinkedAot == null ||
            entries.containsKey('$prefix$kShorebirdInterpreterBaseAsset') ||
            entries.containsKey('$prefix$kShorebirdReplacementBaseAsset')) {
          _fail('artifact_scope', 'ios-aot-link requires its release supplement and native App');
        }
        try {
          digest = measureLinkedAot(image);
        } on FormatException {
          _fail('artifact_scope', 'the packaged iOS AOT snapshot cannot be measured');
        }
      } else {
        digest = sha256.convert(image).toString();
      }
      if (digest != decoded['base_artifact_hash']) {
        _fail('artifact_scope', 'final-host application baseline differs from its scope');
      }
      if (platform == 'linux') {
        observedHashes[name] = sha256.convert(bytes).toString();
        observedHashes[baseline] = digest;
      }
      targets.add(<String, Object?>{
        'manifest_sha256': policy.manifestSha256,
        'compiled_yaml_sha256': observedHashes[entry.key],
        'scope': decoded,
        'baseline_sha256': digest,
      });
    }
    if (entries.keys.any(
          (String name) =>
              name.startsWith('${prefix}shorebird_release_scope_') &&
              name.endsWith('.json') &&
              !assigned.contains(name),
        ) ||
        platform == 'android' && androidImages.length != arches.length) {
      _fail('artifact_scope', 'final-host targets differ from the requested architecture set');
    }
  }
  return targets;
}

/// The verified content and, for final-host requests, native platform evidence.
class ShorebirdArtifactReport {
  ShorebirdArtifactReport(
    this.stage,
    this.manifests,
    this.modules,
    this.policies,
    this.distribution, {
    this.publicationTargets = const <Map<String, Object?>>[],
  });

  final ShorebirdArtifactStage stage;
  final Map<String, String> manifests;
  final Map<(String, String), String> modules;
  final Map<String, ShorebirdVerifiedManifest> policies;
  final Map<String, Object?> distribution;
  final List<Map<String, Object?>> publicationTargets;

  Map<String, Object?> toJson() => <String, Object?>{
    'verified': true,
    'content_verified': true,
    'distribution_verified': stage == ShorebirdArtifactStage.finalHost,
    'stage': stage.cliName,
    'distribution': distribution,
    if (publicationTargets.isNotEmpty) 'publication_targets': publicationTargets,
    'manifests': <Object>[
      for (final MapEntry<String, String> m in manifests.entries)
        <String, Object?>{
          'path': m.key,
          'manifest_sha256': m.value,
          'deployment_trust': policies[m.key]!.deploymentTrust,
          'package_identity': policies[m.key]!.packageIdentity.toJson(),
        },
    ],
    'modules': <Object>[
      for (final MapEntry<(String, String), String> m in modules.entries)
        <String, String>{'platform': m.key.$1, 'arch': m.key.$2, 'measurement': m.value},
    ],
  };
}

/// Checks each expected loader location against its registered manifest
/// and the expected target coverage. Distribution requires native evidence.
ShorebirdArtifactReport verifyShorebirdReleaseArtifact({
  required FileSystem fileSystem,
  required String artifactPath,
  required String platform,
  required ShorebirdExpectedPolicy expected,
  ShorebirdArtifactStage stage = ShorebirdArtifactStage.build,
  Set<String>? recordManifests,
  Map<String, String> recordTargets = const <String, String>{},
  Set<String>? expectedArches,
  Set<String>? splitArches,
  List<String> splitApks = const <String>[],
  DateTime? verificationTime,
  ShorebirdDistributionVerifier? verifyDistribution,
  String Function(Uint8List application)? measureLinkedAot,
}) {
  if (!kShorebirdVerifiablePlatforms.contains(platform)) {
    _fail('artifact_unsupported', 'cannot verify $platform distributables');
  }
  if (stage != ShorebirdArtifactStage.build && recordManifests == null && recordTargets.isEmpty) {
    _fail('artifact_target_record', 'supply the registered manifest digest for this stage');
  }
  if ((splitArches != null || splitApks.isNotEmpty) &&
      (platform != 'android' ||
          !artifactPath.endsWith('.apk') ||
          stage == ShorebirdArtifactStage.component ||
          splitArches == null ||
          expectedArches != null)) {
    _fail('artifact_target_set', 'an APK split set requires an explicit --split-arch list');
  }
  final Map<String, Uint8List Function()> entries = _entries(fileSystem, artifactPath);
  final bool appleApp =
      (platform == 'ios' || platform == 'macos') && stage != ShorebirdArtifactStage.component;
  final String appPrefix = appleApp
      ? _appPrefix(fileSystem, artifactPath, platform, entries.keys)
      : '';
  final targets = <String, String>{};
  for (final MapEntry<String, String> record in recordTargets.entries) {
    final String path = appleApp && appPrefix.isNotEmpty && !record.key.startsWith(appPrefix)
        ? '$appPrefix${record.key}'
        : record.key;
    if (!_relativePath(path) || targets.containsKey(path)) {
      _fail('artifact_target_record', '$path is invalid or repeated in the target records');
    }
    targets[path] = record.value;
  }
  final Map<String, String?> paths = _loaderPaths(
    platform: platform,
    stage: stage,
    artifactPath: artifactPath,
    prefix: appPrefix,
    targets: targets.keys.toSet(),
    entries: entries,
  );
  _checkRecordTargets(recordManifests, targets, paths.keys.toSet());
  if (platform == 'macos') {
    _verifyMacosAliases(fileSystem, artifactPath);
  }
  final policies = <String, ShorebirdVerifiedManifest>{};
  final observedHashes = <String, String>{};
  final loaderArches = <String, Set<String>>{};
  for (final String path in paths.keys) {
    final Uint8List Function()? read = entries[path];
    if (read == null) {
      _fail('artifact_no_config', '$path is missing at its loader location');
    }
    final Uint8List bytes = read();
    if (stage == ShorebirdArtifactStage.finalHost) {
      observedHashes[path] = sha256.convert(bytes).toString();
    }
    final String text;
    try {
      if (bytes.length > kShorebirdMaxYamlBytes) {
        throw const FormatException('the YAML exceeds the admission limit');
      }
      text = utf8.decode(bytes);
      if (utf8.encode(text).length != bytes.length) {
        throw const FormatException('the YAML starts with a byte order mark');
      }
    } on FormatException catch (error) {
      _fail('manifest_malformed', '$path: ${error.message}');
    }
    final ShorebirdVerifiedManifest manifest;
    try {
      manifest = verifyShorebirdBuildManifest(
        text,
        expected,
        platform: platform,
        verificationTime: verificationTime,
      );
    } on ShorebirdArtifactVerificationException catch (error) {
      _fail(error.code, '$path: ${error.message}');
    }
    final String? digest = targets[path] ?? recordManifests?.single;
    if (digest != null && digest != manifest.manifestSha256) {
      _fail('artifact_not_recorded', '$path differs from its registered manifest digest');
    }
    if (manifest.linkedAot &&
        (stage == ShorebirdArtifactStage.component ||
            (stage == ShorebirdArtifactStage.finalHost && !artifactPath.endsWith('.ipa')))) {
      _fail('artifact_unsupported', 'ios-aot-link distribution requires an exported IPA');
    }
    policies[path] = manifest;
  }
  for (final String path in entries.keys) {
    if ((path == _yamlName || path.endsWith('/$_yamlName')) &&
        !paths.containsKey(path) &&
        !(stage == ShorebirdArtifactStage.component &&
            platform == 'ios' &&
            _simulatorComponent(path))) {
      _fail('artifact_ambiguous', '$path is outside the expected loader locations');
    }
  }

  final android = platform == 'android';
  final String androidLib = switch (fileSystem.path.extension(artifactPath)) {
    '.aab' => 'base/lib',
    '.aar' => 'jni',
    _ => 'lib',
  };
  final androidPath = RegExp(
    '^$androidLib/([^/]+)/libflutter[.]so'
    r'$',
  );
  final modules = <(String, String), String>{};
  final engineFiles = <String>[];
  Set<String> verifyEngines(
    Map<String, Uint8List Function()> files,
    ShorebirdVerifiedManifest? manifest,
    String? engine,
    String container,
  ) {
    final arches = <String>{};
    for (final MapEntry<String, Uint8List Function()> file in files.entries) {
      final RegExpMatch? match = android ? androidPath.firstMatch(file.key) : null;
      if (match == null && file.key != engine) {
        continue;
      }
      final Uint8List image = file.value();
      if (platform == 'linux' && stage == ShorebirdArtifactStage.finalHost) {
        observedHashes[file.key] = sha256.convert(image).toString();
      }
      final Map<String, String> measured;
      if (platform == 'ios' || platform == 'macos') {
        measured = measureShorebirdMachOArchitectures(image);
      } else {
        final String? expectedAbi = kShorebirdAndroidAbiArches[match?.group(1)];
        if (match != null && expectedAbi == null) {
          _fail('artifact_unsupported', '${file.key} is for an unsupported Android ABI');
        }
        final String arch = shorebirdEngineHeaderArch(platform, image);
        if (match != null && expectedAbi != arch) {
          _fail('artifact_abi_mismatch', '${file.key} does not match the Android ELF ABI');
        }
        measured = <String, String>{arch: measureShorebirdModuleImage(image)};
      }
      engineFiles.add(container == artifactPath ? file.key : '$container!${file.key}');
      for (final MapEntry<String, String> slice in measured.entries) {
        final (String, String) key = (platform, slice.key);
        if (!arches.add(slice.key) || (android && modules.containsKey(key))) {
          _fail('artifact_ambiguous', 'multiple packaged $platform/${slice.key} engines');
        }
        final String? bound = manifest?.modules[key];
        if (bound == null) {
          _fail('module_unbound', '${file.key} has no signed $platform/${slice.key} binding');
        }
        if (bound != slice.value || modules[key] != null && modules[key] != slice.value) {
          _fail('module_mismatch', '${file.key} differs from its signed engine measurement');
        }
        modules[key] = slice.value;
      }
    }
    return arches;
  }

  void checkCoverage(Set<String> actual, ShorebirdVerifiedManifest manifest, String path) {
    final signed = <String>{
      for (final (String target, String arch) in manifest.modules.keys)
        if (target == platform) arch,
    };
    final Set<String> intended = splitArches ?? expectedArches ?? signed;
    if (signed.isEmpty ||
        intended.isEmpty ||
        !signed.containsAll(intended) ||
        (splitArches == null && signed.length != intended.length)) {
      _fail('artifact_target_set', '$path does not bind the requested $platform architecture set');
    }
    if (stage == ShorebirdArtifactStage.component && actual.isEmpty) {
      return;
    }
    if (actual.isEmpty) {
      _fail('artifact_no_engine', '$path has no $platform engine at its loader location');
    }
    if (actual.length != intended.length || !actual.containsAll(intended)) {
      _fail('artifact_target_set', '$path has architectures $actual; expected $intended');
    }
  }

  final androidImages = <String, Uint8List Function()>{};
  void collectAndroidBaselines(Map<String, Uint8List Function()> files) {
    for (final MapEntry<String, Uint8List Function()> file in files.entries) {
      if (RegExp(r'^lib/[^/]+/libapp[.]so$').hasMatch(file.key)) {
        if (androidImages.containsKey(file.key)) {
          _fail('artifact_ambiguous', 'multiple Android application baselines');
        }
        androidImages[file.key] = file.value;
      }
    }
  }

  if (android) {
    final String path = paths.keys.single;
    final ShorebirdVerifiedManifest manifest = policies[path]!;
    final Set<String> arches = verifyEngines(entries, manifest, null, artifactPath);
    final bool publication =
        stage == ShorebirdArtifactStage.finalHost && manifest.selectionProtocol == 3;
    if (publication) {
      collectAndroidBaselines(entries);
    }
    final files = <String>{fileSystem.path.absolute(artifactPath)};
    for (final apk in splitApks) {
      if (!apk.endsWith('.apk') || !files.add(fileSystem.path.absolute(apk))) {
        _fail('artifact_ambiguous', 'expected distinct APK split files');
      }
      final Map<String, Uint8List Function()> split = _entries(fileSystem, apk);
      for (final String name in split.keys) {
        if (name == _yamlName ||
            name.endsWith('/$_yamlName') ||
            (_looksLikeEngine(name) && !androidPath.hasMatch(name))) {
          _fail('artifact_ambiguous', '$apk contains an unexpected loader candidate $name');
        }
      }
      arches.addAll(verifyEngines(split, manifest, null, apk));
      if (publication) {
        collectAndroidBaselines(split);
      }
    }
    checkCoverage(arches, manifest, path);
    loaderArches[path] = arches;
  } else {
    for (final MapEntry<String, String?> path in paths.entries) {
      final ShorebirdVerifiedManifest manifest = policies[path.key]!;
      final Set<String> arches = verifyEngines(entries, manifest, path.value, artifactPath);
      checkCoverage(arches, manifest, path.key);
      loaderArches[path.key] = arches;
    }
  }
  for (final String path in entries.keys) {
    if (_looksLikeEngine(path) &&
        !engineFiles.contains(path) &&
        !(stage == ShorebirdArtifactStage.component &&
            platform == 'ios' &&
            _simulatorComponent(path))) {
      _fail('artifact_ambiguous', '$path is outside the expected engine loader locations');
    }
  }

  final Map<String, Object?> distribution;
  var publicationTargets = const <Map<String, Object?>>[];
  if (stage == ShorebirdArtifactStage.finalHost) {
    if (expected.developmentExceptions || verifyDistribution == null) {
      _fail(
        'distribution_unavailable',
        'the final-host stage requires a native production verifier',
      );
    }
    publicationTargets = _publicationTargets(
      platform: platform,
      entries: entries,
      androidImages: androidImages,
      observedHashes: observedHashes,
      policies: policies,
      loaderArches: loaderArches,
      measureLinkedAot: measureLinkedAot,
    );
    distribution = verifyDistribution(
      ShorebirdDistributionInput(
        platform: platform,
        artifactPath: artifactPath,
        appPrefix: appPrefix,
        splitApks: splitApks,
        engineFiles: engineFiles,
        manifests: policies,
        entries: entries,
        arches: modules.keys.map(((String, String) target) => target.$2).toSet(),
        observedHashes: observedHashes,
      ),
    );
    if (distribution['status'] != 'verified') {
      _fail('distribution_invalid', 'the native verifier did not establish distribution evidence');
    }
  } else {
    distribution = <String, Object?>{
      'status': 'pending',
      if (appleApp || stage == ShorebirdArtifactStage.component && platform == 'ios')
        if (policies.values.any(
          (ShorebirdVerifiedManifest policy) => policy.selectionProtocol == 3,
        ))
          'installation_key_requirements': <String>[
            if (platform == 'ios')
              'Set ShorebirdInstallationKeyAccessGroup in the main Info.plist to '
                  r'$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER).'
            else
              'The main macOS executable must claim com.apple.application-identifier.',
            'Verify the authorized distribution signer and matching embedded profile, or the Apple-processed app.',
          ],
      'reason': switch ((stage, platform, fileSystem.path.extension(artifactPath))) {
        (ShorebirdArtifactStage.component, _, _) =>
          modules.isEmpty ? 'host-engine-and-signature-pending' : 'host-signature-pending',
        (_, 'android', '.aab') => 'play-app-signing-pending',
        (_, 'linux', _) => 'installer-enrollment-pending',
        _ => 'final-host-verification-pending',
      },
    };
  }
  return ShorebirdArtifactReport(
    stage,
    policies.map(
      (String path, ShorebirdVerifiedManifest policy) =>
          MapEntry<String, String>(path, policy.manifestSha256),
    ),
    modules,
    policies,
    distribution,
    publicationTargets: publicationTargets,
  );
}
