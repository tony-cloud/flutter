// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';

import 'package:crypto/crypto.dart' show sha256;
import 'package:file/local.dart' as local_fs;
import 'package:file/memory.dart';
import 'package:file_testing/file_testing.dart';
import 'package:flutter_tools/src/base/file_system.dart';
import 'package:flutter_tools/src/base/io.dart';
import 'package:flutter_tools/src/base/logger.dart';
import 'package:flutter_tools/src/base/platform.dart';
import 'package:flutter_tools/src/cache.dart';
import 'package:flutter_tools/src/flutter_cache.dart';
import 'package:flutter_tools/src/shorebird/shorebird_artifact_catalog.dart';
import 'package:flutter_tools/src/shorebird/shorebird_artifact_origins.dart';
import 'package:flutter_tools/src/shorebird/shorebird_artifact_routes.dart';
import 'package:flutter_tools/src/shorebird/shorebird_ed25519.dart';
import 'package:flutter_tools/src/shorebird/shorebird_release_trust.dart';

import '../../src/common.dart';
import '../../src/fake_http_client.dart';
import '../../src/fake_process_manager.dart';
import '../../src/fakes.dart';
import 'shorebird_artifact_catalog_fixtures.dart';
import 'shorebird_release_trust_fixtures.dart' as release_trust;

/// The test-only production catalog key of [kFixtureTrust].
const _kProductionCatalogKey = 'zZztknZglq/ihnRvhFj3arnd3YDtvz52y8fHWQ/gCww=';

/// A release-trust bundle under the operator test root that delegates the
/// test production catalog key for the given roles.
String _catalogBundle({
  bool asCatalog = true,
  bool asManifest = false,
  bool revoke = false,
  int version = 1,
}) => release_trust.bundle(
  const <Map<String, Object?>>[],
  release_trust.envelope(
    kShorebirdReleaseDelegationsSignatureDomain,
    release_trust.delegationsPayload(
      version,
      1,
      manifest: <List<int>>[release_trust.manifestSeed],
      catalogPublicKeys: <String>[if (asCatalog) _kProductionCatalogKey],
      manifestPublicKeys: <String>[if (asManifest) _kProductionCatalogKey],
      revoked: <String>[if (revoke) shorebirdReleaseKeyId(base64.decode(_kProductionCatalogKey))],
    ),
    <List<int>>[release_trust.nextRootSeed],
  ),
);

ShorebirdReleaseTrust _catalogTrust([String? bundle]) => verifyShorebirdReleaseTrust(
  utf8.encode(bundle ?? _catalogBundle()),
  pinnedRoot: utf8.encode(release_trust.operatorRoot),
);

List<int> _hex(String hex) => <int>[
  for (var i = 0; i < hex.length; i += 2) int.parse(hex.substring(i, i + 2), radix: 16),
];

List<int> _bytes(String text) => utf8.encode(text);

/// The DEVELOPMENT-ONLY diversification profile ID (any `sha256:` ID works
/// for the catalog rules).
const _kProfileId = 'sha256:832856d0bed27833434e3f26b65d03cedc313f9850c2577ca7565c4dc644f46d';

/// The seed of the test-only production key of [kFixtureTrust] (public in
/// shorebird-workspace scripts/test_artifact_catalog.py).
final List<int> _productionSeed = sha256
    .convert(utf8.encode('open-shorebird test production key'))
    .bytes;

/// [kHardenedCatalog] turned into a contract v3 catalog, with [edit] applied
/// before it is canonicalized.
String _diversifiedCatalog({
  String? profileId = _kProfileId,
  void Function(Map<String, Object?> catalog)? edit,
}) {
  final catalog = json.decode(kHardenedCatalog) as Map<String, Object?>;
  catalog
    ..['contract_version'] = 3
    ..['security_profile'] = 'hardened-diversified'
    ..['diversification_profile_id'] = profileId;
  edit?.call(catalog);
  return shorebirdCanonicalJson(catalog);
}

/// A detached signature of [catalog] by the test production key.
String _productionSignature(String catalog) {
  final digest = sha256.convert(utf8.encode(catalog)).toString();
  return shorebirdCanonicalJson(<String, Object?>{
    'algorithm': 'ed25519',
    'catalog_sha256': digest,
    'contract_version': 1,
    'key_id': shorebirdReleaseKeyId(ed25519PublicKey(_productionSeed)),
    'schema': 'open-shorebird.artifact-catalog-signature',
    'signature': base64.encode(
      ed25519Sign(_productionSeed, utf8.encode('$kShorebirdSignatureDomain$digest')),
    ),
  });
}

const _flutterRoot = '/flutter';
const _frameworkRoute =
    r'flutter_infra_release/flutter/$engine/darwin-arm64-release/FlutterMacOS.framework.zip';

void main() {
  group('ed25519Verify', () {
    // RFC 8032 section 7.1, TEST 1-3.
    const vectors = <(String, String, String)>[
      (
        'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
        '',
        'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
      ),
      (
        '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
        '72',
        '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00',
      ),
      (
        'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
        'af82',
        '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a',
      ),
    ];

    test('accepts the RFC 8032 vectors', () {
      for (final (String key, String message, String signature) in vectors) {
        expect(ed25519Verify(_hex(key), _hex(message), _hex(signature)), isTrue);
      }
    });

    test('rejects a modified message, signature or key', () {
      final (String key, String message, String signature) = vectors[2];
      expect(ed25519Verify(_hex(key), <int>[..._hex(message), 0], _hex(signature)), isFalse);
      final List<int> flipped = _hex(signature)..[63] ^= 1;
      expect(ed25519Verify(_hex(key), _hex(message), flipped), isFalse);
      expect(ed25519Verify(_hex(vectors[0].$1), _hex(message), _hex(signature)), isFalse);
    });

    test('rejects S >= L and non-canonical points', () {
      final (String key, String message, String signature) = vectors[0];
      final List<int> sig = _hex(signature);
      // Add L to S (little-endian): the same group element, not canonical.
      final BigInt l = (BigInt.one << 252) + BigInt.parse('27742317777372353535851937790883648493');
      BigInt s = BigInt.zero;
      for (var i = 63; i >= 32; i--) {
        s = (s << 8) | BigInt.from(sig[i]);
      }
      s += l;
      for (var i = 32; i < 64; i++) {
        sig[i] = (s & BigInt.from(0xff)).toInt();
        s >>= 8;
      }
      expect(ed25519Verify(_hex(key), _hex(message), sig), isFalse);
      final notAPoint = List<int>.filled(32, 0xff);
      expect(ed25519Verify(notAPoint, _hex(message), _hex(signature)), isFalse);
    });
  });

  group('verifyShorebirdArtifactCatalog', () {
    (ShorebirdArtifactCatalog, ShorebirdCatalogTrust) verify(
      String catalog,
      String? signature, {
      String profile = 'legacy',
      String engine = kFixtureEngine,
      bool allowUnsigned = false,
      String trust = kFixtureTrust,
      ShorebirdReleaseTrust? releaseTrust,
      String? profileId,
    }) => verifyShorebirdArtifactCatalog(
      catalogBytes: _bytes(catalog),
      signatureBytes: signature == null ? null : _bytes(signature),
      trustBytes: _bytes(trust),
      securityProfile: profile,
      engineRevision: engine,
      allowUnsigned: allowUnsigned,
      allowHistoricalFixture: true,
      releaseTrust: releaseTrust ?? (profile != 'legacy' ? _catalogTrust() : null),
      diversificationProfileId:
          profileId ?? (profile == 'hardened-diversified' ? _kProfileId : null),
    );

    Matcher rejects(String reason) => throwsA(
      isA<ShorebirdCatalogException>().having((e) => e.message, 'message', contains(reason)),
    );

    test('a production signature is accepted in both profiles', () {
      final (ShorebirdArtifactCatalog catalog, ShorebirdCatalogTrust trust) = verify(
        kLegacyCatalog,
        kLegacyProdSignature,
      );
      expect(trust, ShorebirdCatalogTrust.production);
      expect(catalog.upstreamEngineRevision, kFixtureUpstream);
      expect(catalog.artifacts[_frameworkRoute]!.custom, isTrue);
      expect(
        verify(kHardenedCatalog, kHardenedProdSignature, profile: 'hardened').$2,
        ShorebirdCatalogTrust.production,
      );
    });

    test('hardened: the signer must be the release root artifact-catalog delegate', () {
      ShorebirdReleaseTrust? none;
      expect(
        () => verifyShorebirdArtifactCatalog(
          catalogBytes: _bytes(kHardenedCatalog),
          signatureBytes: _bytes(kHardenedProdSignature),
          trustBytes: _bytes(kFixtureTrust),
          securityProfile: 'hardened',
          engineRevision: kFixtureEngine,
          releaseTrust: none,
        ),
        rejects('under the release root'),
      );
      for (final (String bundle, String code) in <(String, String)>[
        // Not delegated at all, delegated as a build-manifest key (role
        // confusion), and revoked.
        (_catalogBundle(asCatalog: false), 'manifest_untrusted_signer'),
        (_catalogBundle(asCatalog: false, asManifest: true), 'manifest_signer_role'),
        (_catalogBundle(asCatalog: false, revoke: true, version: 2), 'manifest_signer_revoked'),
      ]) {
        expect(
          () => verify(
            kHardenedCatalog,
            kHardenedProdSignature,
            profile: 'hardened',
            releaseTrust: _catalogTrust(bundle),
          ),
          rejects(code),
          reason: code,
        );
      }
      // Legacy is unchanged: no release trust is consulted.
      expect(verify(kLegacyCatalog, kLegacyProdSignature).$2, ShorebirdCatalogTrust.production);
    });

    test('a development key is legacy-only', () {
      expect(verify(kLegacyCatalog, kLegacyDevSignature).$2, ShorebirdCatalogTrust.development);
      expect(
        () => verify(kHardenedCatalog, kHardenedDevSignature, profile: 'hardened'),
        rejects('rejects a catalog signed by a development key'),
      );
    });

    test('an unsigned catalog needs the explicit override and never passes hardened', () {
      expect(
        () => verify(kLegacyCatalog, null),
        rejects('SHOREBIRD_ALLOW_UNSIGNED_ARTIFACT_CATALOG'),
      );
      expect(verify(kLegacyCatalog, null, allowUnsigned: true).$2, ShorebirdCatalogTrust.unsigned);
      expect(
        () => verify(kHardenedCatalog, null, profile: 'hardened', allowUnsigned: true),
        rejects('a hardened toolchain requires a production signature'),
      );
      expect(
        () => verify(kLegacyCatalog, kLegacyProdSignature, profile: 'hardened'),
        rejects('a hardened toolchain requires a hardened catalog'),
      );
    });

    test('a modified catalog or signature is rejected', () {
      final String tampered = kLegacyCatalog.replaceFirst('"size":16', '"size":17');
      expect(tampered, isNot(kLegacyCatalog));
      expect(() => verify(tampered, kLegacyProdSignature), rejects('different catalog digest'));
      final envelope = json.decode(kLegacyProdSignature) as Map<String, Object?>;
      envelope['catalog_sha256'] = sha256.convert(_bytes(tampered)).toString();
      expect(
        () => verify(tampered, shorebirdCanonicalJson(envelope)),
        rejects('signature does not verify'),
      );
    });

    test('non-canonical bytes and duplicate keys are rejected', () {
      final String pretty = const JsonEncoder.withIndent(' ').convert(json.decode(kLegacyCatalog));
      expect(() => verify(pretty, kLegacyProdSignature), rejects('not in canonical JSON form'));
      final String duplicate = kLegacyCatalog.replaceFirst(
        '{"artifacts":',
        '{"schema":"x","artifacts":',
      );
      expect(() => verify(duplicate, kLegacyProdSignature), rejects('not in canonical JSON form'));
    });

    test('a key outside the trust document is rejected', () {
      final trust = json.decode(kFixtureTrust) as Map<String, Object?>;
      (trust['keys']! as List<Object?>).removeLast();
      expect(
        () => verify(kLegacyCatalog, kLegacyProdSignature, trust: json.encode(trust)),
        rejects('untrusted key'),
      );
    });

    test('a catalog for another engine is rejected', () {
      expect(
        () => verify(kLegacyCatalog, kLegacyProdSignature, engine: 'f' * 40),
        rejects('not this toolchain engine'),
      );
    });

    test('an official artifact never satisfies a custom route', () {
      final catalog = json.decode(kLegacyCatalog) as Map<String, Object?>;
      final artifact = (catalog['artifacts']! as List<Object?>).first! as Map<String, Object?>;
      artifact
        ..['class'] = 'official-unchanged'
        ..['origin'] = 'flutter-official'
        ..['revision'] = kFixtureUpstream;
      expect(
        () => ShorebirdArtifactCatalog.parse(_bytes(shorebirdCanonicalJson(catalog))),
        throwsA(
          isA<ShorebirdCatalogException>().having(
            (e) => e.message,
            'message',
            contains('an official artifact must never satisfy it'),
          ),
        ),
      );
    });

    test('hardened-diversified: a contract v3 catalog naming its own profile', () {
      final String catalog = _diversifiedCatalog();
      final (ShorebirdArtifactCatalog parsed, ShorebirdCatalogTrust trust) = verify(
        catalog,
        _productionSignature(catalog),
        profile: 'hardened-diversified',
      );
      expect(trust, ShorebirdCatalogTrust.production);
      expect(parsed.securityProfile, 'hardened-diversified');
      expect(parsed.diversificationProfileId, _kProfileId);
      // v1 catalogs carry no profile.
      expect(
        verify(
          kHardenedCatalog,
          kHardenedProdSignature,
          profile: 'hardened',
        ).$1.diversificationProfileId,
        isNull,
      );
    });

    test('hardened-diversified: catalog profile, contract and signer rules', () {
      final String catalog = _diversifiedCatalog();
      final String signature = _productionSignature(catalog);
      // Another profile's catalog.
      final String other = _diversifiedCatalog(profileId: 'sha256:${'0' * 64}');
      expect(
        () => verify(other, _productionSignature(other), profile: 'hardened-diversified'),
        rejects('diversification profile'),
      );
      // A v3 catalog for any other toolchain, and a v1 catalog for a
      // diversified toolchain.
      expect(
        () => verify(catalog, signature, profile: 'hardened'),
        rejects('a hardened toolchain requires a hardened catalog'),
      );
      expect(() => verify(catalog, signature), rejects('requires a legacy catalog'));
      expect(
        () => verify(kHardenedCatalog, kHardenedProdSignature, profile: 'hardened-diversified'),
        rejects('requires a hardened-diversified catalog'),
      );
      // The hardened signer rule: a production key that is the release
      // root's artifact-catalog delegate, and a signature.
      expect(
        () => verify(catalog, null, profile: 'hardened-diversified', allowUnsigned: true),
        rejects('requires a production signature'),
      );
      final trust = json.decode(kFixtureTrust) as Map<String, Object?>;
      for (final key in trust['keys']! as List<Object?>) {
        (key! as Map<String, Object?>)['usage'] = 'development';
      }
      expect(
        () =>
            verify(catalog, signature, profile: 'hardened-diversified', trust: json.encode(trust)),
        rejects('development key'),
      );
      for (final (String bundle, String code) in <(String, String)>[
        (_catalogBundle(asCatalog: false), 'manifest_untrusted_signer'),
        (_catalogBundle(asCatalog: false, asManifest: true), 'manifest_signer_role'),
        (_catalogBundle(asCatalog: false, revoke: true, version: 2), 'manifest_signer_revoked'),
      ]) {
        expect(
          () => verify(
            catalog,
            signature,
            profile: 'hardened-diversified',
            releaseTrust: _catalogTrust(bundle),
          ),
          rejects(code),
          reason: code,
        );
      }
      ShorebirdReleaseTrust? none;
      expect(
        () => verifyShorebirdArtifactCatalog(
          catalogBytes: _bytes(catalog),
          signatureBytes: _bytes(signature),
          trustBytes: _bytes(kFixtureTrust),
          securityProfile: 'hardened-diversified',
          engineRevision: kFixtureEngine,
          releaseTrust: none,
          diversificationProfileId: _kProfileId,
        ),
        rejects('under the release root'),
      );
      // The toolchain's own profile ID is required exactly for diversified.
      for (final (String profile, String? id) in <(String, String?)>[
        ('hardened-diversified', ''),
        ('hardened-diversified', _kProfileId.toUpperCase()),
        ('hardened', _kProfileId),
        ('legacy', _kProfileId),
      ]) {
        expect(
          () => verifyShorebirdArtifactCatalog(
            catalogBytes: _bytes(catalog),
            signatureBytes: _bytes(signature),
            trustBytes: _bytes(kFixtureTrust),
            securityProfile: profile,
            engineRevision: kFixtureEngine,
            releaseTrust: _catalogTrust(),
            diversificationProfileId: id,
          ),
          throwsA(isA<ShorebirdCatalogException>()),
          reason: '$profile $id',
        );
      }
      expect(
        () => verifyShorebirdArtifactCatalog(
          catalogBytes: _bytes(catalog),
          signatureBytes: _bytes(signature),
          trustBytes: _bytes(kFixtureTrust),
          securityProfile: 'hardened-diversified',
          engineRevision: kFixtureEngine,
          releaseTrust: _catalogTrust(),
        ),
        rejects('required exactly'),
      );
    });

    test('contract v3 is admissible only for hardened-diversified with a profile', () {
      void parses(String catalog, {required String rejects}) => expect(
        () => ShorebirdArtifactCatalog.parse(_bytes(catalog)),
        throwsA(
          isA<ShorebirdCatalogException>().having((e) => e.message, 'message', contains(rejects)),
        ),
      );
      parses(
        _diversifiedCatalog(edit: (Map<String, Object?> c) => c['security_profile'] = 'hardened'),
        rejects: 'not admissible under contract v3',
      );
      parses(_diversifiedCatalog(profileId: null), rejects: 'required under contract v3');
      parses(_diversifiedCatalog(profileId: 'sha256:${'AB' * 32}'), rejects: 'diversification');
      parses(_diversifiedCatalog(profileId: 'dev-profile'), rejects: 'diversification');
      parses(
        _diversifiedCatalog(edit: (Map<String, Object?> c) => c['contract_version'] = 2),
        rejects: 'contract 1, 3 or 4',
      );
      // Contract v1 keeps the null profile ID, whatever the profile.
      final v1 = json.decode(kHardenedCatalog) as Map<String, Object?>;
      v1['diversification_profile_id'] = _kProfileId;
      parses(shorebirdCanonicalJson(v1), rejects: 'must be null under contract v1');
    });

    test('unknown fields and the reserved profile are rejected', () {
      final catalog = json.decode(kLegacyCatalog) as Map<String, Object?>;
      catalog['extra'] = 1;
      expect(
        () => ShorebirdArtifactCatalog.parse(_bytes(shorebirdCanonicalJson(catalog))),
        throwsA(isA<ShorebirdCatalogException>()),
      );
      catalog
        ..remove('extra')
        ..['security_profile'] = 'hardened-diversified';
      expect(
        () => ShorebirdArtifactCatalog.parse(_bytes(shorebirdCanonicalJson(catalog))),
        throwsA(isA<ShorebirdCatalogException>()),
      );
    });

    test('the shipped trust document pins only the development key', () {
      const FileSystem fs = local_fs.LocalFileSystem();
      final File shipped = fs.file(
        fs.path.join(
          fs.currentDirectory.path,
          '..',
          '..',
          'bin',
          'internal',
          'shorebird_artifact_trust.json',
        ),
      );
      final shippedKeys =
          (json.decode(shipped.readAsStringSync()) as Map<String, Object?>)['keys']!
              as List<Object?>;
      expect(shippedKeys, hasLength(1));
      expect((shippedKeys.single! as Map<String, Object?>)['usage'], 'development');
      final fixture = json.decode(kFixtureTrust) as Map<String, Object?>;
      final fixtureKeys = (fixture['keys']! as List<Object?>)..removeLast();
      expect(json.encode(fixtureKeys), json.encode(shippedKeys));
    });
  });

  group('ShorebirdArtifactOrigins', () {
    ShorebirdArtifactOrigins resolve(Map<String, String> env) =>
        ShorebirdArtifactOrigins.fromEnvironment(env);
    Matcher conflict(String reason) => throwsA(
      isA<ShorebirdOriginException>().having((e) => e.message, 'message', contains(reason)),
    );

    test('defaults: split, official origin direct, operator store for custom', () {
      final ShorebirdArtifactOrigins origins = resolve(<String, String>{});
      expect(origins.mode, ShorebirdOriginMode.split);
      expect(origins.officialBaseUrl, 'https://storage.googleapis.com');
      expect(origins.artifactStoreUrl, 'http://localhost:8080/artifacts');
    });

    test('FLUTTER_STORAGE_BASE_URL scopes official artifacts only; PUB_HOSTED_URL is ignored', () {
      final ShorebirdArtifactOrigins origins = resolve(<String, String>{
        'FLUTTER_STORAGE_BASE_URL': 'https://mirror.example/',
        'SHOREBIRD_ARTIFACT_BASE_URL': 'https://store.example/',
        'PUB_HOSTED_URL': 'https://pub.example',
      });
      expect(origins.mode, ShorebirdOriginMode.split);
      expect(origins.officialBaseUrl, 'https://mirror.example');
      expect(origins.artifactStoreUrl, 'https://store.example');
    });

    test('legacy aliases select one all-in-one mirror', () {
      for (final name in <String>[
        'SHOREBIRD_DOWNLOAD_URL',
        'SHOREBIRD_FLUTTER_STORAGE_BASE_URL',
        'FLUTTER_STORAGE_BASE_URL',
      ]) {
        final ShorebirdArtifactOrigins origins = resolve(<String, String>{
          name: 'http://localhost:8080/download.flutter.io',
        });
        expect(origins.mode, ShorebirdOriginMode.legacyMirror, reason: name);
        expect(origins.officialBaseUrl, 'http://localhost:8080/download.flutter.io');
      }
      expect(
        resolve(<String, String>{'SHOREBIRD_ORIGIN_MODE': 'legacy-mirror'}).mirrorUrl,
        'http://localhost:8080/download.flutter.io',
      );
    });

    test('conflicting overrides are errors', () {
      expect(
        () => resolve(<String, String>{
          'SHOREBIRD_DOWNLOAD_URL': 'https://a.example',
          'SHOREBIRD_FLUTTER_STORAGE_BASE_URL': 'https://b.example',
        }),
        conflict('Conflicting artifact mirror overrides'),
      );
      expect(
        () => resolve(<String, String>{
          'SHOREBIRD_ORIGIN_MODE': 'split',
          'SHOREBIRD_DOWNLOAD_URL': 'https://a.example',
        }),
        conflict('SHOREBIRD_ORIGIN_MODE=split conflicts'),
      );
      expect(
        () => resolve(<String, String>{
          'SHOREBIRD_DOWNLOAD_URL': 'https://a.example',
          'FLUTTER_STORAGE_BASE_URL': 'https://storage.googleapis.com',
        }),
        conflict('Conflicting artifact origins'),
      );
      expect(
        () => resolve(<String, String>{'SHOREBIRD_ORIGIN_MODE': 'everything'}),
        conflict('Unknown SHOREBIRD_ORIGIN_MODE'),
      );
    });
  });

  group('shorebirdGradleEnvironment', () {
    test('split mode keeps Gradle on the compatibility Maven route', () {
      expect(
        shorebirdGradleEnvironment(
          <String, String>{'JAVA_HOME': '/jdk'},
          <String, String>{'FLUTTER_STORAGE_BASE_URL': 'https://storage.googleapis.com'},
        ),
        <String, String>{
          'JAVA_HOME': '/jdk',
          'FLUTTER_STORAGE_BASE_URL': 'http://localhost:8080/download.flutter.io',
        },
      );
      expect(
        shorebirdGradleEnvironment(null, <String, String>{
          'SHOREBIRD_MAVEN_BASE_URL': 'https://maven.example/',
        }),
        <String, String>{'FLUTTER_STORAGE_BASE_URL': 'https://maven.example'},
      );
    });

    test('legacy-mirror mode leaves Gradle unchanged', () {
      final env = <String, String>{'JAVA_HOME': '/jdk'};
      expect(
        shorebirdGradleEnvironment(env, <String, String>{
          'SHOREBIRD_DOWNLOAD_URL': 'https://proxy.example',
        }),
        same(env),
      );
    });
  });

  group('ShorebirdArtifactResolver', () {
    late MemoryFileSystem fileSystem;
    late List<String> warnings;
    late List<Uri> fetched;

    setUp(() {
      fileSystem = MemoryFileSystem.test();
      fileSystem.file('$_flutterRoot/bin/internal/shorebird_artifact_trust.json')
        ..createSync(recursive: true)
        ..writeAsStringSync(kFixtureTrust);
      warnings = <String>[];
      fetched = <Uri>[];
    });

    ShorebirdArtifactResolver resolver(Map<String, String> env) => ShorebirdArtifactResolver(
      environment: env,
      fileSystem: fileSystem,
      flutterRoot: _flutterRoot,
      engineRevision: () => kFixtureEngine,
      warn: warnings.add,
    );

    ShorebirdFetch serving(String? catalog, String? signature, {Object? error}) => (Uri url) async {
      fetched.add(url);
      if (error != null) {
        throw Exception(error);
      }
      final body = url.path.endsWith('.sig') ? signature : catalog;
      return body == null ? null : _bytes(body);
    };

    Uri engineUrl(String base, String path) =>
        Uri.parse('$base/flutter_infra_release/flutter/$kFixtureEngine/$path');

    test('custom routes resolve to the custom store with the catalog digest', () async {
      final ShorebirdResolvedDownload resolved =
          (await resolver(<String, String>{
            'SHOREBIRD_ARTIFACT_BASE_URL': 'https://store.example',
          }).resolve(
            engineUrl(
              'https://storage.googleapis.com',
              'darwin-arm64-release/FlutterMacOS.framework.zip',
            ),
            serving(kLegacyCatalog, kLegacyProdSignature),
          ))!;
      expect(
        resolved.url.toString(),
        'https://store.example/shorebird/flutter_infra_release/flutter/$kFixtureEngine/darwin-arm64-release/FlutterMacOS.framework.zip',
      );
      expect(resolved.custom, isTrue);
      expect(resolved.sha256, sha256.convert(_bytes('custom-framework')).toString());
      expect(
        fetched.first.toString(),
        'https://store.example/shorebird/$kFixtureEngine/artifact-catalog.v1.json',
      );
      expect(warnings, isEmpty);
    });

    test(
      'official routes go directly to FLUTTER_STORAGE_BASE_URL at the upstream revision',
      () async {
        final ShorebirdArtifactResolver r = resolver(<String, String>{
          'FLUTTER_STORAGE_BASE_URL': 'https://mirror.example',
        });
        final ShorebirdFetch fetch = serving(kLegacyCatalog, kLegacyProdSignature);
        final ShorebirdResolvedDownload pinned = (await r.resolve(
          engineUrl('https://mirror.example', 'sky_engine.zip'),
          fetch,
        ))!;
        expect(
          pinned.url.toString(),
          'https://mirror.example/flutter_infra_release/flutter/$kFixtureUpstream/sky_engine.zip',
        );
        expect(pinned.sha256, sha256.convert(_bytes('sky')).toString());
        final ShorebirdResolvedDownload unpinned = (await r.resolve(
          engineUrl('https://mirror.example', 'flutter_gpu.zip'),
          fetch,
        ))!;
        expect(unpinned.url.toString(), contains('/$kFixtureUpstream/flutter_gpu.zip'));
        expect(unpinned.sha256, isNull);
        expect(
          await r.resolve(
            Uri.parse('https://mirror.example/flutter_infra_release/flutter/fonts/1/fonts.zip'),
            fetch,
          ),
          isNull,
        );
      },
    );

    test('a custom route missing from the catalog is a precise error', () async {
      await expectLater(
        resolver(<String, String>{}).resolve(
          engineUrl('https://storage.googleapis.com', 'linux-arm64-release/artifacts.zip'),
          serving(kLegacyCatalog, kLegacyProdSignature),
        ),
        throwsA(
          isA<ShorebirdOriginException>().having(
            (e) => e.message,
            'message',
            allOf(
              contains(r'Missing custom artifact'),
              contains(r'linux-arm64-release/artifacts.zip'),
              contains('a stock Flutter artifact cannot replace'),
            ),
          ),
        ),
      );
    });

    test(
      'no published catalog, or an unreachable store without a cache, is a precise error',
      () async {
        final Uri url = engineUrl('https://storage.googleapis.com', 'sky_engine.zip');
        await expectLater(
          resolver(<String, String>{}).resolve(url, serving(null, null)),
          throwsA(
            isA<ShorebirdOriginException>().having(
              (e) => e.message,
              'message',
              contains('HTTP 404'),
            ),
          ),
        );
        await expectLater(
          resolver(
            <String, String>{},
          ).resolve(url, serving(null, null, error: 'connection refused')),
          throwsA(
            isA<ShorebirdOriginException>().having(
              (e) => e.message,
              'message',
              contains('Could not fetch the signed artifact catalog'),
            ),
          ),
        );
      },
    );

    test('a verified catalog is cached and reused offline', () async {
      final Uri url = engineUrl('https://storage.googleapis.com', 'sky_engine.zip');
      await resolver(
        <String, String>{},
      ).resolve(url, serving(kLegacyCatalog, kLegacyProdSignature));
      expect(
        fileSystem.file(
          '$_flutterRoot/bin/cache/shorebird/artifact-catalog/$kFixtureEngine/artifact-catalog.v1.json',
        ),
        exists,
      );
      final ShorebirdResolvedDownload offline = (await resolver(
        <String, String>{},
      ).resolve(url, serving(null, null, error: 'offline')))!;
      expect(offline.sha256, isNotNull);
      expect(warnings.single, contains('using the cached verified artifact catalog'));
    });

    test('SHOREBIRD_ARTIFACT_OFFLINE=1 reads cached legacy catalog without hitting network', () async {
      final Uri url = engineUrl('https://storage.googleapis.com', 'sky_engine.zip');
      // Populate verified cache first.
      await resolver(
        <String, String>{},
      ).resolve(url, serving(kLegacyCatalog, kLegacyProdSignature));
      fetched.clear();
      warnings.clear();

      // With SHOREBIRD_ARTIFACT_OFFLINE=1, resolve reads cache directly with zero fetch calls.
      final ShorebirdResolvedDownload resolved = (await resolver(
        <String, String>{'SHOREBIRD_ARTIFACT_OFFLINE': '1'},
      ).resolve(url, serving(null, null, error: 'network must not be called')))!;
      expect(resolved.sha256, isNotNull);
      expect(fetched, isEmpty);
      expect(warnings, isEmpty);

      // Tampered cached catalog is still refused offline.
      fileSystem
          .file(
            '$_flutterRoot/bin/cache/shorebird/artifact-catalog/$kFixtureEngine/artifact-catalog.v1.json',
          )
          .writeAsStringSync(kLegacyCatalog.replaceFirst('"size":3', '"size":4'));
      await expectLater(
        resolver(<String, String>{'SHOREBIRD_ARTIFACT_OFFLINE': '1'}).resolve(
          url,
          serving(null, null, error: 'network must not be called'),
        ),
        throwsA(
          isA<ShorebirdOriginException>().having(
            (e) => e.message,
            'message',
            contains('Refusing the artifact catalog'),
          ),
        ),
      );
      expect(fetched, isEmpty);

      // Missing cached catalog fails fast offline without touching network.
      fileSystem
          .directory('$_flutterRoot/bin/cache/shorebird/artifact-catalog/$kFixtureEngine')
          .deleteSync(recursive: true);
      await expectLater(
        resolver(<String, String>{'SHOREBIRD_ARTIFACT_OFFLINE': '1'}).resolve(
          url,
          serving(null, null, error: 'network must not be called'),
        ),
        throwsA(
          isA<ShorebirdOriginException>().having(
            (e) => e.message,
            'message',
            contains('unavailable offline'),
          ),
        ),
      );
      expect(fetched, isEmpty);
    });

    test('a tampered catalog from the store is refused, not replaced by the cache', () async {
      final Uri url = engineUrl('https://storage.googleapis.com', 'sky_engine.zip');
      await resolver(
        <String, String>{},
      ).resolve(url, serving(kLegacyCatalog, kLegacyProdSignature));
      await expectLater(
        resolver(<String, String>{}).resolve(
          url,
          serving(kLegacyCatalog.replaceFirst('"size":3', '"size":4'), kLegacyProdSignature),
        ),
        throwsA(
          isA<ShorebirdOriginException>().having(
            (e) => e.message,
            'message',
            contains('Refusing the artifact catalog'),
          ),
        ),
      );
    });

    const customStore = 'https://store.example';
    const hardenedId = 'sha256:0000000000000000000000000000000000000000000000000000000000000001';
    const diversifiedId = 'sha256:0000000000000000000000000000000000000000000000000000000000000002';
    const memberDigest = '6666666666666666666666666666666666666666666666666666666666666666';
    const artifactDigest = '7777777777777777777777777777777777777777777777777777777777777777';

    Map<String, Object?> artifact(String route, String host, String platform) => <String, Object?>{
      'path': route,
      'class': 'custom-toolchain',
      'origin': 'project-artifacts',
      'revision': kFixtureEngine,
      'sha256': artifactDigest,
      'size': 12,
      'required': true,
      'host': host,
      'platform': platform,
      'members': <String, Object?>{'sha256': memberDigest, 'size': 23},
    };

    String v4Catalog({String? lineage}) => shorebirdCanonicalJson(<String, Object?>{
      'schema': 'open-shorebird.artifact-catalog',
      'contract_version': 4,
      'engine_revision': kFixtureEngine,
      'upstream_engine_revision': kFixtureUpstream,
      'security_profile': lineage == null ? 'hardened' : 'hardened-diversified',
      'toolchain_id': lineage == null ? hardenedId : diversifiedId,
      'diversification_profile_id': lineage,
      'origins': <String, Object?>{
        'flutter-official': <String, Object?>{
          'class': 'official',
          'base_url': kShorebirdOfficialStorageUrl,
        },
        'project-artifacts': <String, Object?>{'class': 'custom-project', 'base_url': customStore},
      },
      'artifacts': <Object?>[
        for (final String host in shorebirdArtifactHosts)
          artifact('${shorebirdEngineRoute}dart-sdk-$host.zip', host, host),
        artifact(
          '${shorebirdEngineRoute}darwin-arm64/artifacts.zip',
          'darwin-arm64',
          'darwin-arm64',
        ),
      ],
    });

    final pinnedEnvironment = <String, String>{'SHOREBIRD_ARTIFACT_BASE_URL': customStore};

    void installPins(String catalog, {String? lineage}) {
      final profile = lineage == null ? 'hardened' : 'hardened-diversified';
      final id = lineage == null ? hardenedId : diversifiedId;
      final Directory internal = fileSystem.directory('$_flutterRoot/bin/internal');
      internal
          .childFile('toolchain_security.json')
          .writeAsStringSync(
            shorebirdCanonicalJson(<String, Object?>{
              'schema': 'open-shorebird.toolchain-security',
              'contract_version': lineage == null ? 2 : 3,
              'security_profile': profile,
              'toolchain_id': id,
              'development_exceptions': false,
              'release_root': base64.encode(utf8.encode(release_trust.operatorRoot)),
              'min_delegations_version': 1,
              if (lineage != null) 'diversification_profile_id': lineage,
            }),
          );
      internal
          .childFile('shorebird_dart_sdk.pins')
          .writeAsStringSync(
            <String>[
              'schema open-shorebird.dart-sdk-lock',
              'contract_version 2',
              'engine_revision $kFixtureEngine',
              'dart_sdk_revision $kFixtureEngine',
              'toolchain_id $id',
              'security_profile $profile',
              'diversification_profile_id ${lineage ?? 'none'}',
              'upstream_engine_revision $kFixtureUpstream',
              'catalog_sha256 ${sha256.convert(_bytes(catalog))}',
              for (final String host in shorebirdArtifactHosts)
                'asset dart-sdk-$host.zip $artifactDigest 12 $memberDigest 23',
              '',
            ].join('\n'),
          );
      internal.childFile('shorebird_release_trust.json').writeAsStringSync(_catalogBundle());
    }

    final Matcher refusal = throwsA(
      anyOf(isA<ShorebirdOriginException>(), isA<ShorebirdCatalogException>()),
    );

    test('Windows release engines require custom routes while debug uses official', () {
      const release = '${shorebirdEngineRoute}windows-arm64-release/windows-arm64-flutter.zip';
      const debug = '${shorebirdEngineRoute}windows-arm64-debug/windows-arm64-flutter.zip';
      expect(shorebirdRequiresV4CustomArtifact(release), isTrue);
      expect(shorebirdKnownOfficialArtifact(release), isFalse);
      expect(shorebirdRequiresV4CustomArtifact(debug), isFalse);
      expect(shorebirdKnownOfficialArtifact(debug), isTrue);
    });

    test('managed source and package archives are required custom host-independent routes', () {
      final doc = jsonDecode(v4Catalog()) as Map<String, Object?>;
      final entries = doc['artifacts']! as List<Object?>;
      for (final String path in shorebirdBootstrapRoutes) {
        final Map<String, Object?> entry = artifact(path, 'any', 'any');
        entries.add(entry);
        expect(
          ShorebirdArtifactCatalog.parse(
            _bytes(shorebirdCanonicalJson(doc)),
          ).artifacts[path]!.custom,
          isTrue,
        );
        entry['required'] = false;
        expect(() => ShorebirdArtifactCatalog.parse(_bytes(shorebirdCanonicalJson(doc))), refusal);
        entry['required'] = true;
        entry['host'] = 'darwin-arm64';
        expect(() => ShorebirdArtifactCatalog.parse(_bytes(shorebirdCanonicalJson(doc))), refusal);
        entry['host'] = 'any';
      }
    });

    test('hardened binds custom and official resolution to installed pins and caches a pair', () async {
      final String catalog = v4Catalog();
      installPins(catalog);
      final String signature = _productionSignature(catalog);
      final Uri url = engineUrl(kShorebirdOfficialStorageUrl, 'darwin-arm64/artifacts.zip');
      final ShorebirdResolvedDownload custom = (await resolver(
        pinnedEnvironment,
      ).resolve(url, serving(catalog, signature), host: 'darwin-arm64', target: 'darwin-arm64'))!;
      final String identity = hardenedId.substring('sha256:'.length);
      expect(
        custom.url.toString(),
        '$customStore/shorebird/toolchains/$identity/flutter_infra_release/flutter/$kFixtureEngine/darwin-arm64/artifacts.zip',
      );
      expect(custom.members, (sha256: memberDigest, size: 23));
      expect(fetched.map((Uri url) => url.path), <String>[
        '/shorebird/toolchains/$identity/$kShorebirdPinnedCatalogFileName',
        '/shorebird/toolchains/$identity/$kShorebirdPinnedCatalogFileName.sig',
      ]);

      fetched.clear();
      final ShorebirdArtifactResolver offline = resolver(pinnedEnvironment);
      final ShorebirdFetch noNetwork = serving(null, null, error: 'offline');
      final ShorebirdResolvedDownload official = (await offline.resolve(
        engineUrl(kShorebirdOfficialStorageUrl, 'sky_engine.zip'),
        noNetwork,
        offline: true,
      ))!;
      expect(
        official.url,
        Uri.parse(
          '$kShorebirdOfficialStorageUrl/flutter_infra_release/flutter/$kFixtureUpstream/sky_engine.zip',
        ),
      );
      await expectLater(
        offline.resolve(url, noNetwork, host: 'darwin-x64', offline: true),
        refusal,
      );
      await expectLater(
        offline.resolve(
          engineUrl(kShorebirdOfficialStorageUrl, 'unclassified.zip'),
          noNetwork,
          offline: true,
        ),
        refusal,
      );
      expect(fetched, isEmpty);

      final Directory pair = fileSystem.directory(
        '$_flutterRoot/bin/cache/shorebird/catalog/$identity/${sha256.convert(_bytes(catalog))}',
      );
      pair.childFile('$kShorebirdPinnedCatalogFileName.sig').writeAsStringSync('tampered');
      await expectLater(
        resolver(pinnedEnvironment).resolve(url, noNetwork, offline: true),
        refusal,
      );
      expect(fetched, isEmpty);
    });

    const fontsRevision = '3012db47f3130e62f7cc0beabff968a33cbec8d8';
    const fontsRoute = 'flutter_infra_release/flutter/fonts/$fontsRevision/fonts.zip';

    test(
      'hardened Material Fonts use the installed source version at the official origin',
      () async {
        final String catalog = v4Catalog();
        installPins(catalog);
        fileSystem
            .file('$_flutterRoot/bin/internal/material_fonts.version')
            .writeAsStringSync('$fontsRoute\n');
        const official = 'https://OFFICIAL.example/artifacts';
        final environment = <String, String>{
          ...pinnedEnvironment,
          'FLUTTER_STORAGE_BASE_URL': official,
        };
        final ShorebirdArtifactResolver artifactResolver = resolver(environment);
        final ShorebirdResolvedDownload download = (await artifactResolver.resolve(
          Uri.parse('$kShorebirdOfficialStorageUrl/$fontsRoute'),
          serving(catalog, _productionSignature(catalog)),
        ))!;
        expect(download.url, Uri.parse('$official/$fontsRoute'));
        expect(download.custom, isFalse);
        expect(download.route, fontsRoute);
        expect(fetched, hasLength(2));
        expect(fetched.every((Uri url) => url.host == 'store.example'), isTrue);

        fetched.clear();
        final ShorebirdFetch noNetwork = serving(null, null, error: 'unexpected catalog fetch');
        final platform = FakePlatform(environment: environment);
        final cache = Cache.test(
          rootOverride: fileSystem.directory(_flutterRoot),
          platform: platform,
          processManager: FakeProcessManager.any(),
        );
        final os = FakeOperatingSystemUtils();
        final updater = ArtifactUpdater(
          operatingSystemUtils: os,
          logger: BufferLogger.test(),
          fileSystem: fileSystem,
          tempStorage: fileSystem.directory('/downloads'),
          httpClient: FakeHttpClient.list(<FakeRequest>[
            FakeRequest(download.url, response: FakeResponse(body: _bytes('material-fonts'))),
          ]),
          platform: platform,
          allowedBaseUrls: <String>[official],
          shorebirdResolver: artifactResolver,
          shorebirdMetadataFetch: noNetwork,
        );
        await MaterialFonts(cache).updateInner(updater, fileSystem, os);
        expect(updater.downloadedFiles.single.readAsStringSync(), 'material-fonts');

        for (final route in <String>[
          fontsRoute.replaceAll(fontsRevision, kFixtureUpstream),
          '$fontsRoute?redirect=elsewhere',
          fontsRoute.replaceFirst('/fonts.zip', '/%2e%2e%2f/fonts.zip'),
          'flutter_infra_release/flutter/$kFixtureUpstream/darwin-arm64/artifacts.zip',
          'flutter_infra_release/flutter/$fontsRevision/sky_engine.zip',
        ]) {
          await expectLater(
            artifactResolver.resolve(Uri.parse('$kShorebirdOfficialStorageUrl/$route'), noNetwork),
            refusal,
          );
        }
        expect(fetched, isEmpty);
      },
    );

    test('hardened Material Fonts reject malformed source version files', () {
      installPins(v4Catalog());
      final File version = fileSystem.file('$_flutterRoot/bin/internal/material_fonts.version');
      final ShorebirdArtifactResolver artifactResolver = resolver(pinnedEnvironment);
      expect(() => artifactResolver.materialFontsRoute, refusal);
      for (final route in <String>[
        '$kShorebirdOfficialStorageUrl/$fontsRoute',
        fontsRoute.replaceFirst('/fonts.zip', '/other/../fonts.zip'),
        'flutter_infra_release/flutter/$kFixtureEngine/darwin-arm64/artifacts.zip',
      ]) {
        version.writeAsStringSync('$route\n');
        expect(() => artifactResolver.materialFontsRoute, refusal);
      }
    });

    test('offline Material Fonts failure leaves the missing cache directory missing', () async {
      installPins(v4Catalog());
      fileSystem
          .file('$_flutterRoot/bin/internal/material_fonts.version')
          .writeAsStringSync('$fontsRoute\n');
      final platform = FakePlatform(
        environment: <String, String>{'SHOREBIRD_ARTIFACT_OFFLINE': '1'},
      );
      final cache = Cache.test(
        rootOverride: fileSystem.directory(_flutterRoot),
        platform: platform,
        processManager: FakeProcessManager.any(),
      );
      final fonts = MaterialFonts(cache);
      cache.getRoot().createSync(recursive: true);
      cache.setStampFor(fonts.stampName, fontsRoute);
      final logger = BufferLogger.test();
      final os = FakeOperatingSystemUtils();

      await expectLater(
        fonts.update(
          ArtifactUpdater(
            operatingSystemUtils: os,
            logger: logger,
            fileSystem: fileSystem,
            tempStorage: fileSystem.directory('/downloads'),
            httpClient: FakeHttpClient.list(<FakeRequest>[]),
            platform: platform,
            allowedBaseUrls: <String>[],
          ),
          logger,
          fileSystem,
          os,
          offline: true,
        ),
        throwsToolExit(message: 'Flutter Material Fonts are unavailable offline.'),
      );
      expect(fonts.location.existsSync(), isFalse);
      expect(await fonts.isUpToDate(fileSystem), isFalse);
    });

    test(
      'same-engine diversified pins refuse a canonical catalog or conflicting assertion',
      () async {
        final String canonical = v4Catalog();
        final String diversified = v4Catalog(lineage: _kProfileId);
        installPins(diversified, lineage: _kProfileId);
        final Uri url = engineUrl(kShorebirdOfficialStorageUrl, 'sky_engine.zip');
        await expectLater(
          resolver(
            pinnedEnvironment,
          ).resolve(url, serving(canonical, _productionSignature(canonical))),
          refusal,
        );
        final ShorebirdResolvedDownload chosen = (await resolver(
          pinnedEnvironment,
        ).resolve(url, serving(diversified, _productionSignature(diversified))))!;
        expect(chosen.custom, isFalse);
        final int requestCount = fetched.length;
        await expectLater(
          resolver(<String, String>{
            ...pinnedEnvironment,
            'SHOREBIRD_DIVERSIFICATION_PROFILE_ID': hardenedId,
          }).resolve(url, serving(diversified, _productionSignature(diversified))),
          refusal,
        );
        expect(fetched, hasLength(requestCount));
      },
    );

    test(
      'hardened does not take authority from legacy catalog or environment-only identity',
      () async {
        final Uri url = engineUrl(kShorebirdOfficialStorageUrl, 'sky_engine.zip');
        await expectLater(
          resolver(<String, String>{
            ...pinnedEnvironment,
            'SHOREBIRD_SECURITY_PROFILE': 'hardened',
          }).resolve(url, serving(kHardenedCatalog, kHardenedDevSignature)),
          refusal,
        );
        expect(fetched, isEmpty);
        await resolver(
          <String, String>{},
        ).resolve(url, serving(kLegacyCatalog, kLegacyDevSignature));
        expect(warnings.single, contains('development-signed'));
      },
    );

    test('an explicit SHOREBIRD_ARTIFACT_CATALOG needs no network', () async {
      fileSystem.file('/catalog.json').writeAsStringSync(kLegacyCatalog);
      fileSystem.file('/catalog.json.sig').writeAsStringSync(kLegacyProdSignature);
      final ShorebirdResolvedDownload resolved =
          (await resolver(<String, String>{'SHOREBIRD_ARTIFACT_CATALOG': '/catalog.json'}).resolve(
            engineUrl('https://storage.googleapis.com', 'sky_engine.zip'),
            serving(null, null, error: 'no network expected'),
          ))!;
      expect(resolved.sha256, isNotNull);
      expect(fetched, isEmpty);
    });

    test('legacy-mirror mode leaves URLs to the artifact proxy', () async {
      expect(
        await resolver(<String, String>{
          'SHOREBIRD_DOWNLOAD_URL': 'http://localhost:8080/download.flutter.io',
        }).resolve(
          engineUrl('http://localhost:8080/download.flutter.io', 'sky_engine.zip'),
          serving(null, null, error: 'no network expected'),
        ),
        isNull,
      );
      expect(fetched, isEmpty);
    });
  });

  group('ArtifactUpdater with the Shorebird resolver', () {
    late MemoryFileSystem fileSystem;
    late BufferLogger logger;

    setUp(() {
      fileSystem = MemoryFileSystem.test();
      logger = BufferLogger.test();
      fileSystem.file('$_flutterRoot/bin/internal/shorebird_artifact_trust.json')
        ..createSync(recursive: true)
        ..writeAsStringSync(kFixtureTrust);
      fileSystem.file('/catalog.json').writeAsStringSync(kLegacyCatalog);
      fileSystem.file('/catalog.json.sig').writeAsStringSync(kLegacyProdSignature);
    });

    ArtifactUpdater updater(FakeHttpClient client) => ArtifactUpdater(
      fileSystem: fileSystem,
      logger: logger,
      operatingSystemUtils: FakeOperatingSystemUtils(),
      platform: FakePlatform(),
      httpClient: client,
      tempStorage: fileSystem.currentDirectory.childDirectory('temp')..createSync(),
      allowedBaseUrls: <String>['https://storage.googleapis.com'],
      shorebirdResolver: ShorebirdArtifactResolver(
        environment: <String, String>{
          'SHOREBIRD_ARTIFACT_CATALOG': '/catalog.json',
          'SHOREBIRD_ARTIFACT_BASE_URL': 'https://store.example',
        },
        fileSystem: fileSystem,
        flutterRoot: _flutterRoot,
        engineRevision: () => kFixtureEngine,
        warn: (String message) {},
      ),
    );

    final Uri requested = Uri.parse(
      'https://storage.googleapis.com/flutter_infra_release/flutter/$kFixtureEngine/darwin-arm64-release/FlutterMacOS.framework.zip',
    );
    final Uri custom = Uri.parse(
      'https://store.example/shorebird/flutter_infra_release/flutter/$kFixtureEngine/darwin-arm64-release/FlutterMacOS.framework.zip',
    );

    testWithoutContext('downloads a custom artifact from the store and verifies it', () async {
      final ArtifactUpdater artifactUpdater = updater(
        FakeHttpClient.list(<FakeRequest>[
          FakeRequest(custom, response: FakeResponse(body: _bytes('custom-framework'))),
        ]),
      );
      await artifactUpdater.downloadZipArchive(
        'framework',
        requested,
        fileSystem.directory('/out'),
      );
      expect(artifactUpdater.downloadedFiles.single.readAsStringSync(), 'custom-framework');
      expect(logger.errorText, isEmpty);
    });

    testWithoutContext('refuses bytes that do not match the catalog before unpacking', () async {
      await expectLater(
        updater(
          FakeHttpClient.list(<FakeRequest>[
            FakeRequest(custom, response: FakeResponse(body: _bytes('stock-framework!'))),
          ]),
        ).downloadZipArchive('framework', requested, fileSystem.directory('/out')),
        throwsToolExit(message: 'does not match the signed artifact catalog'),
      );
      expect(fileSystem.directory('/out/FlutterMacOS.framework'), isNot(exists));
    });

    testWithoutContext(
      'a catalog-listed custom artifact missing from the store is precise',
      () async {
        await expectLater(
          updater(
            FakeHttpClient.list(<FakeRequest>[
              FakeRequest(custom, response: const FakeResponse(statusCode: HttpStatus.notFound)),
            ]),
          ).downloadZipArchive('framework', requested, fileSystem.directory('/out')),
          throwsToolExit(message: 'Missing custom artifact'),
        );
      },
    );
  });
}
