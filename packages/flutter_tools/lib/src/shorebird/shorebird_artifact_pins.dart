// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';
import 'dart:ffi' show Abi;

import 'package:crypto/crypto.dart' show sha256;

import '../base/file_system.dart';
import '../base/io.dart';
import 'shorebird_apple_boot_mount.dart';
import 'shorebird_artifact_catalog.dart';
import 'shorebird_artifact_routes.dart';
import 'shorebird_release_trust.dart';

final shorebirdDigestPattern = RegExp(r'^[0-9a-f]{64}$');
final _id = RegExp(r'^sha256:[0-9a-f]{64}$');
final _revision = RegExp(r'^[0-9a-f]{40}$');
final _size = RegExp(r'^[1-9][0-9]*$');
const _localHost = 'darwin-arm64';
const _localScope = 'darwin-arm64-android-arm64-native-runtime';
const shorebirdAppleInterpreterScope = 'darwin-arm64-macos-arm64-interpreter-full';
const shorebirdIosAotLinkScope = 'darwin-arm64-ios-arm64-aot-link';
const shorebirdAppleScopes = <String>{shorebirdAppleInterpreterScope, shorebirdIosAotLinkScope};

typedef _SdkPin = ({String sha256, int size, ShorebirdMemberPin members});

/// The installed distribution selects the catalog and bootstrap SDK independently
/// of the content store. Environment configuration can assert its identity.
class ShorebirdArtifactPins {
  ShorebirdArtifactPins._(
    this._internal,
    this.environment,
    this._sdk,
    this.engineRevision,
    this.upstreamEngineRevision,
    this.toolchainId,
    this.catalogSha256,
    this.profile,
    this.lineage,
    this._root,
    this._floor,
    this._localReleaseTrustSha,
    this._localScopeKind,
    this.signedApple,
  );

  factory ShorebirdArtifactPins.load(
    Directory internal,
    Map<String, String> environment,
    String actualEngine,
  ) {
    final File descriptor = internal.childFile('toolchain_security.json');
    final File lock = internal.childFile('shorebird_dart_sdk.pins');
    if (!descriptor.existsSync() || !lock.existsSync()) {
      _fail('The hardened Flutter distribution is missing its toolchain descriptor or SDK pins.');
    }
    final Object? parsed = jsonDecode(descriptor.readAsStringSync());
    if (parsed is! Map<String, Object?>) {
      _fail('The installed toolchain descriptor is invalid.');
    }
    final Object? profile = parsed['security_profile'];
    final diversified = profile == 'hardened-diversified';
    final Object? id = parsed['toolchain_id'];
    final Object? root = parsed['release_root'];
    final Object? floor = parsed['min_delegations_version'];
    final Object? lineage = parsed['diversification_profile_id'];
    final keys = <String>{
      'schema',
      'contract_version',
      'security_profile',
      'toolchain_id',
      'development_exceptions',
      'release_root',
      'min_delegations_version',
      if (diversified) 'diversification_profile_id',
    };
    if (parsed.length != keys.length ||
        !parsed.keys.every(keys.contains) ||
        parsed['schema'] != 'open-shorebird.toolchain-security' ||
        parsed['contract_version'] is! int ||
        parsed['contract_version'] != (diversified ? 3 : 2) ||
        profile is! String ||
        (profile != 'hardened' && !diversified) ||
        parsed['development_exceptions'] != false ||
        id is! String ||
        !_id.hasMatch(id) ||
        root is! String ||
        root.isEmpty ||
        base64.encode(base64.decode(root)) != root ||
        floor is! int ||
        floor < 1 ||
        (diversified && (lineage is! String || !_id.hasMatch(lineage)))) {
      _fail('The installed toolchain descriptor is not a production hardened descriptor.');
    }

    final values = <String, String>{};
    final sdk = <String, _SdkPin>{};
    const fields = <String>{
      'schema',
      'contract_version',
      'engine_revision',
      'dart_sdk_revision',
      'toolchain_id',
      'security_profile',
      'diversification_profile_id',
      'upstream_engine_revision',
      'catalog_sha256',
      'base_url',
      'local_scope',
      'local_scope_sha256',
    };
    for (final String line in lock.readAsLinesSync()) {
      if (line.isEmpty || line.startsWith('#')) {
        continue;
      }
      final List<String> parts = line.split(' ');
      if (parts.length == 2 && fields.contains(parts[0]) && !values.containsKey(parts[0])) {
        values[parts[0]] = parts[1];
        continue;
      }
      if (parts.length == 6 && parts[0] == 'asset') {
        final String asset = parts[1];
        final int? size = _size.hasMatch(parts[3]) ? int.tryParse(parts[3]) : null;
        final int? memberSize = _size.hasMatch(parts[5]) ? int.tryParse(parts[5]) : null;
        if (shorebirdArtifactHosts.any((String host) => asset == 'dart-sdk-$host.zip') &&
            !sdk.containsKey(asset) &&
            shorebirdDigestPattern.hasMatch(parts[2]) &&
            shorebirdDigestPattern.hasMatch(parts[4]) &&
            size != null &&
            memberSize != null) {
          sdk[asset] = (
            sha256: parts[2],
            size: size,
            members: (sha256: parts[4], size: memberSize),
          );
          continue;
        }
      }
      _fail('Invalid or duplicate field in the installed SDK pins.');
    }

    final String? upstream = values['upstream_engine_revision'];
    final String? digest = values['catalog_sha256'];
    final String? baseUrl = values['base_url'];
    final local = values['contract_version'] == '3';
    if (values['schema'] != 'open-shorebird.dart-sdk-lock' ||
        (values['contract_version'] != '2' && !local) ||
        values['engine_revision'] != actualEngine ||
        !_revision.hasMatch(actualEngine) ||
        !_revision.hasMatch(values['dart_sdk_revision'] ?? '') ||
        values['toolchain_id'] != id ||
        values['security_profile'] != profile ||
        values['diversification_profile_id'] != (lineage ?? 'none') ||
        upstream == null ||
        !_revision.hasMatch(upstream) ||
        digest == null ||
        !shorebirdDigestPattern.hasMatch(digest) ||
        (!local &&
            (sdk.length != shorebirdArtifactHosts.length ||
                values.containsKey('local_scope') ||
                values.containsKey('local_scope_sha256'))) ||
        (baseUrl != null && !shorebirdPermittedOrigin(Uri.parse(baseUrl)))) {
      _fail('The installed SDK pins do not match the hardened Flutter toolchain.');
    }
    String? localReleaseTrustSha;
    final String? localScopeKind = values['local_scope'];
    final ShorebirdSignedApple? signedApple =
        shorebirdSignedAppleClaimed(internal.parent.parent.parent)
        ? switch (localScopeKind) {
            shorebirdIosAotLinkScope => ShorebirdSignedApple.ios,
            shorebirdAppleInterpreterScope => ShorebirdSignedApple.macos,
            _ => _fail('A signed Apple installation requires its installed Apple scope.'),
          }
        : null;
    if (local) {
      final _SdkPin? localSdk = sdk['dart-sdk-$_localHost.zip'];
      if (Abi.current() != Abi.macosArm64 ||
          profile != 'hardened' ||
          baseUrl != null ||
          sdk.length != 1 ||
          localSdk == null ||
          !const <String>{_localScope, ...shorebirdAppleScopes}.contains(localScopeKind) ||
          !shorebirdDigestPattern.hasMatch(values['local_scope_sha256'] ?? '')) {
        _fail('SDK lock v3 requires the protected native Darwin arm64 P4 scope.');
      }
      localReleaseTrustSha = _checkLocalScope(
        internal,
        values,
        id,
        root,
        floor,
        localSdk,
        signedApple: signedApple,
      );
    }
    final String? pinnedLineage = lineage is String ? lineage : null;
    for (final MapEntry<String, String?> assertion in <String, String?>{
      'SHOREBIRD_TOOLCHAIN_ID': id,
      'SHOREBIRD_SECURITY_PROFILE': profile,
      'SHOREBIRD_DIVERSIFICATION_PROFILE_ID': pinnedLineage ?? '',
      kShorebirdReleaseRootEnvVar: root,
      kShorebirdReleaseMinDelegationsVersionEnvVar: floor.toString(),
    }.entries) {
      if (environment.containsKey(assertion.key) && environment[assertion.key] != assertion.value) {
        _fail('${assertion.key} conflicts with the installed toolchain descriptor.');
      }
    }
    return ShorebirdArtifactPins._(
      internal,
      environment,
      sdk,
      actualEngine,
      upstream,
      id,
      digest,
      profile,
      pinnedLineage,
      root,
      floor,
      localReleaseTrustSha,
      localScopeKind,
      signedApple,
    );
  }

  final Directory _internal;
  final Map<String, String> environment;
  final Map<String, _SdkPin> _sdk;
  final String engineRevision;
  final String upstreamEngineRevision;
  final String toolchainId;
  final String catalogSha256;
  final String profile;
  final String? lineage;
  final String _root;
  final int _floor;
  final String? _localReleaseTrustSha;
  final String? _localScopeKind;
  final ShorebirdSignedApple? signedApple;
  bool get appleInterpreter => _localScopeKind == shorebirdAppleInterpreterScope;
  bool get iosAotLink => _localScopeKind == shorebirdIosAotLinkScope;
  String get toolchainHex => toolchainId.substring('sha256:'.length);

  static Never _fail(String message) => throw ShorebirdCatalogException(message);

  static String _checkLocalScope(
    Directory internal,
    Map<String, String> pins,
    String id,
    String releaseRoot,
    int floor,
    _SdkPin sdk, {
    required ShorebirdSignedApple? signedApple,
  }) {
    final Directory flutter = internal.parent.parent;
    final Directory root = flutter.parent;
    final Directory protected = root.childDirectory('.shorebird-install');
    final FileSystem fs = root.fileSystem;
    bool protectedType(FileSystemEntity entity, FileSystemEntityType type) =>
        fs.typeSync(entity.path, followLinks: false) == type && entity.statSync().mode & 0x12 == 0;
    final File manifest = protected.childFile('members.tsv');
    final File marker = internal.childFile('shorebird_install.tsv');
    if (flutter.basename != 'flutter' ||
        root.basename != _localHost ||
        root.parent.basename != id.substring('sha256:'.length) ||
        !protectedType(root, FileSystemEntityType.directory) ||
        !protectedType(protected, FileSystemEntityType.directory) ||
        !protectedType(manifest, FileSystemEntityType.file) ||
        manifest.lengthSync() > 16 * 1024 * 1024 ||
        !protectedType(marker, FileSystemEntityType.file) ||
        marker.lengthSync() > 256 ||
        marker.readAsStringSync() != '$id\t$_localHost\n') {
      _fail('Select the protected native Darwin arm64 P4 installation.');
    }
    final bool apple = shorebirdAppleScopes.contains(pins['local_scope']);
    final protectedPaths = <String>{root.path, protected.path, manifest.path, marker.path};
    final List<String> inventory = manifest.readAsLinesSync();
    List<int> pinnedFile(String path, int limit, {String? digest, int? size}) {
      final File file = fs.file(fs.path.join(root.path, path));
      if (!protectedType(file, FileSystemEntityType.file) || file.lengthSync() > limit) {
        _fail('Invalid protected local P4 file $path.');
      }
      protectedPaths.add(file.path);
      final List<int> bytes = file.readAsBytesSync();
      final hash = sha256.convert(bytes).toString();
      if ((digest != null && digest != hash) ||
          (size != null && size != bytes.length) ||
          !inventory.contains('F\t${bytes.length}\t$hash\t$path')) {
        _fail('The protected local P4 pin differs for $path.');
      }
      return bytes;
    }

    for (final name in <String>[
      'toolchain_security.json',
      'shorebird_dart_sdk.pins',
      'shorebird_install.tsv',
    ]) {
      pinnedFile('flutter/bin/internal/$name', 16 * 1024);
    }
    final List<int> scopeBytes = pinnedFile(
      '.shorebird-install/local-scope.json',
      16 * 1024,
      digest: pins['local_scope_sha256'],
    );
    final Object? scope = jsonDecode(utf8.decode(scopeBytes));
    const digestFields = <String>{
      'selection_sha256',
      'producer_record_sha256',
      'signer_policy_sha256',
      'release_trust_sha256',
    };
    final fixed = <String, Object?>{
      'schema': 'open-shorebird.p4-local-producer-scope',
      'contract_version': apple ? 2 : 1,
      'scope': pins['local_scope'],
      'provenance': 'locally-controlled-build',
      'host': _localHost,
      'target': switch (pins['local_scope']) {
        shorebirdAppleInterpreterScope => 'macos-arm64',
        shorebirdIosAotLinkScope => 'ios-arm64',
        _ => 'android-arm64',
      },
      'execution': 'native',
      'security_profile': 'hardened',
      'diversification_profile_id': null,
      'toolchain_id': id,
      'catalog_sha256': pins['catalog_sha256'],
    };
    if (scope is! Map<String, Object?> ||
        scope.length != fixed.length + digestFields.length ||
        scope['contract_version'] is! int ||
        fixed.entries.any(
          (entry) => !scope.containsKey(entry.key) || scope[entry.key] != entry.value,
        ) ||
        digestFields.any(
          (String key) =>
              scope[key] is! String || !shorebirdDigestPattern.hasMatch(scope[key]! as String),
        ) ||
        jsonEncode(<String, Object?>{
              for (final String key in scope.keys.toList()..sort()) key: scope[key],
            }) !=
            utf8.decode(scopeBytes)) {
      _fail('Invalid canonical local P4 producer scope.');
    }
    final List<int> selectionBytes = pinnedFile(
      '.shorebird-install/selection.json',
      64 * 1024,
      digest: scope['selection_sha256']! as String,
    );
    final Object? selection = jsonDecode(utf8.decode(selectionBytes));
    final expected = <String, Object?>{
      for (final String field in <String>[
        'engine_revision',
        'dart_sdk_revision',
        'upstream_engine_revision',
        'catalog_sha256',
      ])
        field: pins[field],
      'toolchain_id': id,
      'release_root': releaseRoot,
      'min_delegations_version': floor,
      'security_profile': 'hardened',
      'diversification_profile_id': null,
    };
    if (selection is! Map<String, Object?> ||
        selection['min_delegations_version'] is! int ||
        expected.entries.any(
          (entry) => !selection.containsKey(entry.key) || selection[entry.key] != entry.value,
        )) {
      _fail(
        'The protected local P4 selection disagrees with the installed SDK pins or release root.',
      );
    }
    pinnedFile(
      '.shorebird-install/p4-local-producer-record.json',
      256 * 1024,
      digest: scope['producer_record_sha256']! as String,
    );
    pinnedFile(
      'flutter/bin/internal/shorebird_artifact_trust.json',
      64 * 1024,
      digest: scope['signer_policy_sha256']! as String,
    );
    pinnedFile(
      'flutter/bin/internal/artifact-catalog.v4.json',
      8 * 1024 * 1024,
      digest: pins['catalog_sha256'],
    );
    if (apple) {
      pinnedFile('flutter/bin/internal/artifact-catalog.v4.json.sig', 16 * 1024);
    }
    pinnedFile(
      'flutter/bin/internal/members/${sdk.members.sha256}.tsv',
      8 * 1024 * 1024,
      digest: sdk.members.sha256,
      size: sdk.members.size,
    );
    final releaseTrustSha = scope['release_trust_sha256']! as String;
    pinnedFile(
      'flutter/bin/internal/shorebird_release_trust.json',
      kShorebirdReleaseTrustMaxBytes,
      digest: releaseTrustSha,
    );
    if (apple) {
      final List<int> authority = pinnedFile('.shorebird-install/cache-authority.json', 1024);
      pinnedFile('flutter/bin/internal/shorebird_sdk_members.pl', 64 * 1024);
      if (signedApple != null) {
        pinnedFile(signedApple.record, 256 * 1024);
        final List<int> layout = pinnedFile('flutter/bin/cache/shorebird/layout', 1024);
        final ProcessResult current = Process.runSync('/usr/bin/id', <String>[
          '-u',
        ], includeParentEnvironment: false);
        final String user = (current.stdout as String).trim();
        if (current.exitCode != 0 ||
            !RegExp(r'^[1-9][0-9]*$').hasMatch(user) ||
            utf8.decode(authority) !=
                '{"build_uid":$user,"layout":"${signedApple.layout}","schema_version":1}' ||
            utf8.decode(layout) != '${signedApple.layout}\n' ||
            !shorebirdSignedAppleValid(root, protectedPaths, signedApple)) {
          _fail('The signed Apple CLI or installed toolchain failed verification.');
        }
        return releaseTrustSha;
      }
      if (!shorebirdAppleMountsValid(root.path, protectedPaths)) {
        _fail('Select a protected Apple installation on the boot Data volume.');
      }
      _checkAppleOwnership(root, protectedPaths, utf8.decode(authority));
      final ProcessResult verified = Process.runSync('/usr/bin/env', <String>[
        '-i',
        'LC_ALL=C',
        '/usr/bin/perl',
        internal.childFile('shorebird_sdk_members.pl').path,
        root.path,
        '--apple',
      ], includeParentEnvironment: false);
      if (verified.exitCode != 0) {
        _fail('Invalid immutable Apple toolchain: ${verified.stderr}');
      }
    }
    return releaseTrustSha;
  }

  static void _checkAppleOwnership(Directory root, Set<String> protectedPaths, String authority) {
    final parents = <String>{};
    for (final path in protectedPaths) {
      Directory directory = root.fileSystem.file(path).parent;
      while (parents.add(directory.path)) {
        final FileStat info = directory.statSync();
        final bool inside = root.fileSystem.path.isWithin(root.path, directory.path);
        if (root.fileSystem.typeSync(directory.path, followLinks: false) !=
                FileSystemEntityType.directory ||
            (info.mode & 0x12 != 0 && (inside || info.mode & 0x200 == 0))) {
          _fail('Unprotected parent of the Apple managed installation: ${directory.path}.');
        }
        directory = directory.parent;
      }
    }
    final List<String> paths = <String>{...protectedPaths, ...parents}.toList();
    final ProcessResult stat = Process.runSync('/usr/bin/stat', <String>['-f', '%u', ...paths]);
    final ProcessResult current = Process.runSync('/usr/bin/id', <String>['-u']);
    final List<String> owners = (stat.stdout as String).trim().split('\n');
    final RegExpMatch? enrolled = RegExp(
      r'^\{"build_uid":([1-9][0-9]*),"layout":"shorebird-apple-immutable-v1","schema_version":1\}$',
    ).firstMatch(authority);
    if (stat.exitCode != 0 ||
        current.exitCode != 0 ||
        owners.length != paths.length ||
        owners.any((String owner) => owner != '0') ||
        enrolled == null ||
        enrolled[1] != (current.stdout as String).trim()) {
      _fail('Select the root-owned Apple installation using its enrolled build account.');
    }
    final ProcessResult acl = Process.runSync('/bin/ls', <String>['-lde', ...paths]);
    if (acl.exitCode != 0 ||
        RegExp(
          r'^\s+\d+: .*\ballow\b.*\b(?:write\w*|append|delete\w*|add_file|add_subdirectory|chown)\b',
          multiLine: true,
        ).hasMatch(acl.stdout as String)) {
      _fail('An ACL grants write or replacement authority over the Apple managed installation.');
    }
  }

  ShorebirdReleaseTrust releaseTrust() {
    final String? override = environment[kShorebirdReleaseTrustEnvVar];
    final File file = override == null
        ? _internal.childFile('shorebird_release_trust.json')
        : _internal.fileSystem.file(override);
    if (!file.existsSync() || file.lengthSync() > kShorebirdReleaseTrustMaxBytes) {
      _fail('Missing or oversized release delegations at ${file.path}.');
    }
    final List<int> bytes = file.readAsBytesSync();
    if (_localReleaseTrustSha != null &&
        sha256.convert(bytes).toString() != _localReleaseTrustSha) {
      _fail('The release delegations differ from the protected local P4 producer scope.');
    }
    return verifyShorebirdReleaseTrust(
      bytes,
      pinnedRoot: base64.decode(_root),
      minDelegationsVersion: _floor,
    );
  }

  void checkSdk(ShorebirdArtifactCatalog catalog) {
    for (final MapEntry<String, _SdkPin> row in _sdk.entries) {
      final ShorebirdCatalogArtifact? artifact =
          catalog.artifacts['$shorebirdEngineRoute${row.key}'];
      if (artifact == null ||
          !artifact.custom ||
          !artifact.required ||
          artifact.sha256 != row.value.sha256 ||
          artifact.size != row.value.size ||
          artifact.members != row.value.members) {
        _fail('The selected catalog conflicts with the installed bootstrap pin for ${row.key}.');
      }
    }
    if (_localReleaseTrustSha != null) {
      _checkLocalCatalog(catalog);
    } else if (catalog.artifacts.containsKey(shorebirdAppleInterpreterRoute)) {
      _fail('The macOS full interpreter archive requires the protected local P4 scope.');
    }
  }

  void _checkLocalCatalog(ShorebirdArtifactCatalog catalog) {
    final routes = <String, (String, String, bool)>{
      '${shorebirdEngineRoute}dart-sdk-$_localHost.zip': (_localHost, _localHost, true),
      '$shorebirdEngineRoute$_localHost/artifacts.zip': (_localHost, _localHost, true),
      '$shorebirdEngineRoute$_localHost/font-subset.zip': (_localHost, _localHost, true),
      'tools/patch-$_localHost.zip': (_localHost, _localHost, true),
      for (final String route in shorebirdBootstrapRoutes) route: ('any', 'any', true),
      for (final String suffix in <String>['', '_product'])
        '${shorebirdEngineRoute}flutter_patched_sdk$suffix.zip': ('any', 'any', true),
      if (appleInterpreter || iosAotLink) ...<String, (String, String, bool)>{
        if (iosAotLink)
          shorebirdIosReleaseRoute: ('any', 'ios-arm64', true)
        else
          shorebirdAppleInterpreterRoute: (_localHost, _localHost, true),
        '${shorebirdEngineRoute}sky_engine.zip': ('any', 'any', false),
        '${shorebirdEngineRoute}flutter_gpu.zip': ('any', 'any', false),
      } else ...<String, (String, String, bool)>{
        for (final String arch in <String>['arm', 'arm64', 'x64'])
          '${shorebirdEngineRoute}android-$arch-release/darwin-x64.zip': (
            'any',
            'android-$arch',
            true,
          ),
        for (final String module in shorebirdMavenReleaseModules)
          for (final String extension in <String>['pom', 'jar'])
            shorebirdReleaseMavenRoute(module, extension): (
              'any',
              switch (module) {
                'armeabi_v7a_release' => 'android-arm',
                'arm64_v8a_release' => 'android-arm64',
                'x86_64_release' => 'android-x64',
                _ => 'any',
              },
              true,
            ),
        for (final String name in <String>['framework', 'gen_snapshot'])
          '${shorebirdEngineRoute}darwin-x64/$name.zip': ('any', 'darwin-x64', false),
      },
    };
    if (catalog.artifacts.length != routes.length ||
        routes.entries.any((entry) {
          final ShorebirdCatalogArtifact? row = catalog.artifacts[entry.key];
          return row == null ||
              !row.required ||
              (row.host, row.platform, row.custom) != entry.value;
        })) {
      _fail('The signed catalog differs from the protected local P4 build closure.');
    }
  }
}
