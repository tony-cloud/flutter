// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';

import '../base/file_system.dart';
import 'shorebird_artifact_catalog.dart';
import 'shorebird_artifact_routes.dart';
import 'shorebird_release_trust.dart';

final shorebirdDigestPattern = RegExp(r'^[0-9a-f]{64}$');
final _id = RegExp(r'^sha256:[0-9a-f]{64}$');
final _revision = RegExp(r'^[0-9a-f]{40}$');
final _size = RegExp(r'^[1-9][0-9]*$');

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
    if (values['schema'] != 'open-shorebird.dart-sdk-lock' ||
        values['contract_version'] != '2' ||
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
        sdk.length != shorebirdArtifactHosts.length ||
        (baseUrl != null && !shorebirdPermittedOrigin(Uri.parse(baseUrl)))) {
      _fail('The installed SDK pins do not match the hardened Flutter toolchain.');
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
  String get toolchainHex => toolchainId.substring('sha256:'.length);

  static Never _fail(String message) => throw ShorebirdCatalogException(message);

  ShorebirdReleaseTrust releaseTrust() {
    final String? override = environment[kShorebirdReleaseTrustEnvVar];
    final File file = override == null
        ? _internal.childFile('shorebird_release_trust.json')
        : _internal.fileSystem.file(override);
    if (!file.existsSync() || file.lengthSync() > kShorebirdReleaseTrustMaxBytes) {
      _fail('Missing or oversized release delegations at ${file.path}.');
    }
    return verifyShorebirdReleaseTrust(
      file.readAsBytesSync(),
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
          artifact.sha256 != row.value.sha256 ||
          artifact.size != row.value.size ||
          artifact.members != row.value.members) {
        _fail('The selected catalog conflicts with the installed bootstrap pin for ${row.key}.');
      }
    }
  }
}
