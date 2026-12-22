// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:collection';
import 'dart:convert';
import 'dart:typed_data';

import 'package:archive/archive.dart' show Archive, ArchiveFile, ZipEncoder;
import 'package:crypto/crypto.dart' show sha256;
import 'package:file/file.dart';
import 'package:file/local.dart';
import 'package:file/memory.dart';
import 'package:flutter_tools/src/artifacts.dart';
import 'package:flutter_tools/src/base/io.dart' show ProcessException;
import 'package:flutter_tools/src/build_info.dart';
import 'package:flutter_tools/src/shorebird/shorebird_build_manifest.dart';
import 'package:flutter_tools/src/shorebird/shorebird_deployment_trust.dart';
import 'package:flutter_tools/src/shorebird/shorebird_ed25519.dart';
import 'package:flutter_tools/src/shorebird/shorebird_native_selection.dart';
import 'package:flutter_tools/src/shorebird/shorebird_release_trust.dart';
import 'package:flutter_tools/src/shorebird/shorebird_yaml.dart';
import 'package:test/test.dart';

import '../../src/context.dart';
import '../../src/shorebird_native_selection.dart';
import 'shorebird_engine_fixtures.dart';
import 'shorebird_release_trust_fixtures.dart' as fixtures;

List<int> _hex(String hex) => <int>[
  for (var i = 0; i < hex.length; i += 2) int.parse(hex.substring(i, i + 2), radix: 16),
];

String _toHex(List<int> bytes) => bytes.map((int b) => b.toRadixString(16).padLeft(2, '0')).join();

void _put32(Uint8List b, int at, int v) => b.buffer.asByteData().setUint32(at, v, Endian.little);
void _put64(Uint8List b, int at, int v) => b.buffer.asByteData().setUint64(at, v, Endian.little);
void _put16(Uint8List b, int at, int v) => b.buffer.asByteData().setUint16(at, v, Endian.little);

// The synthetic images below mirror updater/library/src/module_measurement.rs
// `tests::{elf64,macho,pe}_fixture`; both implementations pin the same golden
// values, so the build-time and run-time measurements cannot drift apart.
Uint8List _elf64Fixture({int machine = 0x3e}) {
  final b = Uint8List(0x400);
  b.setRange(0, 4, <int>[0x7f, 0x45, 0x4c, 0x46]);
  b[4] = 2;
  b[5] = 1;
  b[6] = 1;
  _put16(b, 0x10, 3);
  _put16(b, 0x12, machine);
  _put64(b, 0x20, 0x40);
  _put16(b, 0x36, 56);
  _put16(b, 0x38, 3);
  const segments = <List<int>>[
    <int>[1, 5, 0x100, 0x1100, 0x80],
    <int>[1, 6, 0x200, 0x2200, 0x40],
    <int>[1, 4, 0x300, 0x3300, 0x20],
  ];
  for (var i = 0; i < segments.length; i++) {
    final int at = 0x40 + i * 56;
    _put32(b, at, segments[i][0]);
    _put32(b, at + 4, segments[i][1]);
    _put64(b, at + 8, segments[i][2]);
    _put64(b, at + 16, segments[i][3]);
    _put64(b, at + 32, segments[i][4]);
    _put64(b, at + 40, segments[i][4]);
  }
  for (var i = 0; i < 0x300; i++) {
    b[0x100 + i] = i * 7 % 251;
  }
  return b;
}

const _elfGolden = 'sha256:f177169245186be8e0fa2e8e6ffb9df70f8dd0824c8f305c06e17f30f63991cd';
const _machoGolden = 'sha256:33a600d96d0444bd5699f78f29c1643dd9e234fa03cbca06d85fc7d424572f60';
const _peGolden = 'sha256:336fbd0090a289316b3d4d5d1801f4d2f41a699217b3d8c3df50ed99bfec927b';

final List<int> _seed = List<int>.filled(32, 7);
const _toolchainId = 'sha256:70229e407e5311401aa3251418eff106467a750ccfcb7e8fe7b61c4442700040';

/// The DEVELOPMENT-ONLY diversification profile ID
/// (`scripts/testdata/diversification/profile.DEVELOPMENT-ONLY.json`).
const _profileId = 'sha256:832856d0bed27833434e3f26b65d03cedc313f9850c2577ca7565c4dc644f46d';

String _pem(List<int> seed) {
  final der = <int>[
    0x30,
    0x2e,
    0x02,
    0x01,
    0x00,
    0x30,
    0x05,
    0x06,
    0x03,
    0x2b,
    0x65,
    0x70,
    0x04,
    0x22,
    0x04,
    0x20, //
    ...seed,
  ];
  return '-----BEGIN PRIVATE KEY-----\n${base64.encode(der)}\n-----END PRIVATE KEY-----\n';
}

List<int> _unb64url(String value) => base64Url.decode(base64Url.normalize(value));

ShorebirdReleaseTrust _developmentTrust() => verifyShorebirdReleaseTrust(
  utf8.encode(fixtures.kDevelopmentBundle),
  pinnedRoot: base64.decode(fixtures.kDevelopmentRootPin),
);

void main() {
  group('ed25519 signing', () {
    test('matches RFC 8032 test vectors 1 and 2', () {
      final List<int> seed1 = _hex(
        '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
      );
      expect(
        _toHex(ed25519PublicKey(seed1)),
        'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
      );
      expect(
        _toHex(ed25519Sign(seed1, const <int>[])),
        'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'
        '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
      );
      final List<int> seed2 = _hex(
        '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
      );
      expect(
        _toHex(ed25519Sign(seed2, const <int>[0x72])),
        '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da'
        '085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00',
      );
    });

    test('signatures verify, and a changed message does not', () {
      final List<int> signature = ed25519Sign(_seed, utf8.encode('manifest'));
      expect(ed25519Verify(ed25519PublicKey(_seed), utf8.encode('manifest'), signature), isTrue);
      expect(ed25519Verify(ed25519PublicKey(_seed), utf8.encode('manifesT'), signature), isFalse);
    });

    test('reads only PKCS#8 Ed25519 PEM keys', () {
      expect(parseShorebirdEd25519PrivateKeyPem(_pem(_seed)), _seed);
      for (final bad in <String>[
        '',
        'garbage',
        _pem(_seed).replaceAll('PRIVATE KEY', 'RSA PRIVATE KEY'),
        _pem(List<int>.filled(31, 7)),
        // An X25519 key has a different algorithm OID (1.3.101.110).
        _pem(_seed).replaceFirst(base64.encode(<int>[0x2b, 0x65, 0x70]).substring(0, 2), 'AA'),
      ]) {
        expect(() => parseShorebirdEd25519PrivateKeyPem(bad), throwsFormatException, reason: bad);
      }
    });
  });

  test('deployment policy matches the cross-language fixtures', () {
    final Object? decoded = jsonDecode(
      const LocalFileSystem()
          .file('test/general.shard/shorebird/shorebird_deployment_trust_fixtures.json')
          .readAsStringSync(),
    );
    for (final entry in decoded! as List<Object?>) {
      final row = entry! as Map<String, Object?>;
      bool valid() {
        try {
          return ShorebirdPackageIdentity.fromJson(row['package_identity']).deploymentProblem(
                row['platform']! as String,
                row['declaration'],
                development: row['development_exceptions']! as bool,
              ) ==
              null;
        } on FormatException {
          return false;
        }
      }

      expect(valid(), row['valid'], reason: row['name']! as String);
    }
  });

  group('module measurement', () {
    test('matches the updater golden values', () {
      expect(measureShorebirdModuleImage(_elf64Fixture()), _elfGolden);
      expect(measureShorebirdModuleImage(machoEngineFixture()), _machoGolden);
      expect(measureShorebirdModuleImage(peEngineFixture()), _peGolden);
    });

    test('measures each slice of a universal Mach-O', () {
      final Uint8List thin = machoEngineFixture();
      final x64 = Uint8List.fromList(thin);
      _put32(x64, 4, 0x01000007);
      x64[0x210] ^= 0x01; // a different __text
      final fat = Uint8List(0x1000 + 0x800);
      final ByteData header = fat.buffer.asByteData();
      header.setUint32(0, 0xcafebabe);
      header.setUint32(4, 2);
      for (final (int i, int cpu, int offset) in <(int, int, int)>[
        (0, 0x0100000c, 0x1000),
        (1, 0x01000007, 0x1400),
      ]) {
        header.setUint32(8 + i * 20, cpu);
        header.setUint32(8 + i * 20 + 8, offset);
        header.setUint32(8 + i * 20 + 12, 0x400);
      }
      fat.setRange(0x1000, 0x1400, thin);
      fat.setRange(0x1400, 0x1800, x64);
      final Map<String, String> slices = measureShorebirdMachOArchitectures(fat);
      expect(slices['aarch64'], _machoGolden);
      expect(slices['x86_64'], measureShorebirdModuleImage(x64));
      expect(slices['x86_64'], isNot(_machoGolden));
    });

    test('reads the iOS device platform from the ARM64 engine load commands', () {
      final Uint8List image = machoEngineFixture();
      final header = ByteData.sublistView(image);
      final int length = header.getUint32(20, Endian.little);
      final int offset = 32 + length;
      expect(shorebirdIsIosDeviceEngine(image), isFalse);
      header
        ..setUint32(16, 3, Endian.little)
        ..setUint32(20, length + 24, Endian.little)
        ..setUint32(offset, 0x32, Endian.little)
        ..setUint32(offset + 4, 24, Endian.little)
        ..setUint32(offset + 8, 2, Endian.little);
      expect(shorebirdIsIosDeviceEngine(image), isTrue);
      header.setUint32(offset + 8, 7, Endian.little);
      expect(shorebirdIsIosDeviceEngine(image), isFalse);
    });

    test('refuses malformed images', () {
      expect(() => measureShorebirdModuleImage(Uint8List(16)), throwsFormatException);
      final Uint8List elf = _elf64Fixture();
      _put64(elf, 0x40 + 8, 0x3f0);
      expect(() => measureShorebirdModuleImage(elf), throwsFormatException);
      final Uint8List macho = machoEngineFixture();
      _put32(macho, 20, 0xffff);
      expect(() => measureShorebirdModuleImage(macho), throwsFormatException);
    });
  });

  group('build manifest', () {
    const config = 'app_id: app\nbase_url: https://updates.example.com\n';
    const linuxConfig = '${config}deployment_trust: linux-protected-deployment\n';

    String build({
      String text = config,
      TargetPlatform platform = TargetPlatform.linux_x64,
      List<String> android = const <String>[],
      List<String> apple = const <String>[],
      List<String> windows = const <String>[],
      String? profileId,
    }) => appendShorebirdBuildManifest(
      text,
      signer: ShorebirdSeedManifestSigner(_seed),
      trust: _developmentTrust(),
      toolchainId: _toolchainId,
      developmentExceptions: false,
      modules: <ShorebirdModuleMeasurement>[
        ShorebirdModuleMeasurement(
          shorebirdDeploymentPlatform(platform),
          platform == TargetPlatform.linux_x64 || platform == TargetPlatform.windows_x64
              ? 'x86_64'
              : 'aarch64',
          _elfGolden,
        ),
      ],
      targetPlatform: platform,
      androidSigningCerts: android,
      appleTeamIds: apple,
      windowsSigningCerts: windows,
      diversificationProfileId: profileId,
    );

    test('is the signed last line and binds every byte before it', () {
      final String output = build();
      expect(output.startsWith(linuxConfig), isTrue);
      final String line = output.substring(linuxConfig.length);
      expect(
        line,
        matches(
          RegExp(
            r'^shorebird_build_manifest: v2\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\n$',
          ),
        ),
      );
      final List<String> parts = line.trim().split(' ').last.split('.');
      final List<int> manifestBytes = _unb64url(parts[1]);
      final manifest = jsonDecode(utf8.decode(manifestBytes)) as Map<String, Object?>;
      expect(manifest['config_sha256'], sha256.convert(utf8.encode(linuxConfig)).toString());
      expect(manifest['toolchain_id'], _toolchainId);
      expect(manifest['signer_key_id'], shorebirdEd25519KeyId(ed25519PublicKey(_seed)));
      expect(manifest['contract_version'], 2);
      expect(manifest['delegations_sha256'], _developmentTrust().delegationsSha256);
      // The last segment is the release-trust bundle, canonical JSON.
      expect(utf8.decode(_unb64url(parts[3])), fixtures.kDevelopmentBundle);
      expect(manifest['modules'], <Object>[
        <String, String>{'platform': 'linux', 'arch': 'x86_64', 'measurement': _elfGolden},
      ]);
      final List<int> message = utf8.encode(
        'open-shorebird.build-manifest-signature.v2:${sha256.convert(manifestBytes)}',
      );
      expect(ed25519Verify(ed25519PublicKey(_seed), message, _unb64url(parts[2])), isTrue);
      // Deterministic: the same inputs give byte-identical output, so a
      // patch build reproduces the release's shorebird.yaml.
      expect(build(), output);
    });

    test('hardened-diversified writes a v3 token that binds the profile', () {
      final String output = build(profileId: _profileId);
      final String line = output.substring(linuxConfig.length);
      expect(line, startsWith('shorebird_build_manifest: v3.'));
      final List<String> parts = line.trim().split(' ').last.split('.');
      expect(parts, hasLength(4));
      final List<int> manifestBytes = _unb64url(parts[1]);
      final manifest = jsonDecode(utf8.decode(manifestBytes)) as Map<String, Object?>;
      expect(manifest['contract_version'], 3);
      expect(manifest['security_profile'], 'hardened-diversified');
      expect(manifest['diversification_profile_id'], _profileId);
      expect(manifest['toolchain_id'], _toolchainId);
      // The signature domain is unchanged (contract §11.6).
      final List<int> message = utf8.encode(
        'open-shorebird.build-manifest-signature.v2:${sha256.convert(manifestBytes)}',
      );
      expect(ed25519Verify(ed25519PublicKey(_seed), message, _unb64url(parts[2])), isTrue);
      expect(build(profileId: _profileId), output);
      expect(build(), startsWith('${linuxConfig}shorebird_build_manifest: v2.'));
      for (final bad in <String>['', 'sha256:${'AB' * 32}', 'cd' * 32]) {
        expect(() => build(profileId: bad), throwsFormatException, reason: bad);
      }
    });

    test('declares package identities only where the updater verifies them', () {
      final String cert = 'ab' * 32;
      expect(
        () => build(platform: TargetPlatform.android, android: <String>[cert]),
        returnsNormally,
      );
      expect(
        () => build(platform: TargetPlatform.darwin, apple: const <String>['ABCDE12345']),
        returnsNormally,
      );
      expect(() => build(android: <String>[cert]), throwsFormatException);
      expect(
        () => build(platform: TargetPlatform.ios, apple: const <String>['ABCDE12345']),
        throwsFormatException,
      );
      expect(shorebirdAndroidSigningCerts('AB:${'CD:' * 30}EF, ${'0a' * 32}'), <String>[
        'ab${'cd' * 30}ef',
        '0a' * 32,
      ]);
      expect(() => shorebirdAndroidSigningCerts('abc'), throwsFormatException);
      expect(() => shorebirdAppleTeamIds('abcde12345'), throwsFormatException);
    });

    test('a Windows Authenticode identity is written only for Windows, only when declared', () {
      Map<String, Object?> identityOf(String text) {
        final String token = text.trimRight().split('\n').last.split(' ').last;
        final manifest =
            jsonDecode(utf8.decode(_unb64url(token.split('.')[1]))) as Map<String, Object?>;
        return manifest['package_identity']! as Map<String, Object?>;
      }

      final String cert = 'cd' * 32;
      expect(
        identityOf(build(platform: TargetPlatform.windows_x64, windows: <String>[cert])),
        <String, Object?>{
          'android_signing_cert_sha256': <Object?>[],
          'apple_team_ids': <Object?>[],
          'windows_signing_cert_sha256': <Object?>[cert],
        },
      );
      expect(
        () => build(platform: TargetPlatform.windows_arm64, windows: <String>[cert]),
        returnsNormally,
      );
      expect(() => build(platform: TargetPlatform.windows_x64), throwsFormatException);
      expect(identityOf(build()).keys, <String>['android_signing_cert_sha256', 'apple_team_ids']);
      for (final platform in <TargetPlatform>[
        TargetPlatform.linux_x64,
        TargetPlatform.android,
        TargetPlatform.darwin,
        TargetPlatform.ios,
      ]) {
        expect(
          () => build(platform: platform, windows: <String>[cert]),
          throwsFormatException,
          reason: platform.getName(),
        );
      }
      expect(
        shorebirdWindowsSigningCerts('AB:${'CD:' * 30}EF, ${'ab' * 32}, ${'AB' * 32}'),
        <String>['ab${'cd' * 30}ef', 'ab' * 32],
      );
      expect(() => shorebirdWindowsSigningCerts('abc'), throwsFormatException);
    });

    test('refuses text it cannot bind exactly', () {
      for (final bad in <String>[
        'app_id: app',
        'app_id: app\r\n',
        'app_id: a\u0000p\n',
        '${config}deployment_trust: linux-protected-deployment\n',
        '${config}shorebird_build_manifest: v1.a.b\n',
      ]) {
        expect(() => build(text: bad), throwsFormatException, reason: bad);
      }
    });
  });

  group('updateShorebirdYaml under hardened', () {
    late MemoryFileSystem fs;
    late Artifacts artifacts;
    late FakeProcessManager signerProcessManager;
    // Inside every fixture validity window.
    DateTime clock() => DateTime.utc(2027, 3);
    Map<String, String> env([Map<String, String> extra = const <String, String>{}]) =>
        <String, String>{
          'SHOREBIRD_SECURITY_PROFILE': 'hardened',
          'SHOREBIRD_TOOLCHAIN_ID': _toolchainId,
          'SHOREBIRD_PUBLIC_KEY': 'pinned-key',
          kShorebirdBuildManifestSigningKeyEnvVar: '/keys/manifest.pem',
          kShorebirdReleaseTrustEnvVar: '/keys/release-trust.json',
          kShorebirdReleaseRootEnvVar: base64.encode(utf8.encode(fixtures.operatorRoot)),
          ...extra,
        };

    void writeTrust(String bundle) => fs.file('/keys/release-trust.json')
      ..createSync(recursive: true)
      ..writeAsStringSync(bundle);

    setUp(() {
      fs = MemoryFileSystem.test();
      artifacts = Artifacts.test(fileSystem: fs);
      signerProcessManager = FakeProcessManager.empty();
      fs.file('/keys/manifest.pem')
        ..createSync(recursive: true)
        ..writeAsStringSync(_pem(_seed));
      writeTrust(fixtures.operatorBundle());
      fs
          .file('/shorebird.yaml')
          .writeAsStringSync('app_id: app\nbase_url: https://updates.example.com\n');
      final String linuxDir = artifacts.getArtifactPath(
        Artifact.linuxDesktopPath,
        platform: TargetPlatform.linux_x64,
        mode: BuildMode.release,
      );
      fs.file(fs.path.join(linuxDir, 'libflutter_linux_gtk.so'))
        ..createSync(recursive: true)
        ..writeAsBytesSync(_elf64Fixture());
    });

    void update(
      Map<String, String> environment,
      TargetPlatform platform, {
      String Function(List<String> argv)? runSigner,
      DateTime Function()? at,
    }) => updateShorebirdYaml(
      null,
      '/shorebird.yaml',
      environment: environment,
      fileSystem: fs,
      targetPlatform: platform,
      buildMode: BuildMode.release,
      artifacts: artifacts,
      runSigner: runSigner,
      clock: at ?? clock,
    );

    Map<String, Object?> manifestOf(String text) {
      final String token = text.trimRight().split('\n').last.split(' ').last;
      return jsonDecode(utf8.decode(_unb64url(token.split('.')[1]))) as Map<String, Object?>;
    }

    Matcher refusedWith(String text) => throwsA(
      isA<FormatException>().having((FormatException e) => e.message, 'message', contains(text)),
    );

    test('production trust preflight verifies the delegated key without running the signer', () {
      final Map<String, String> external = env(<String, String>{
        kShorebirdBuildManifestSignerEnvVar: '/missing/signer',
        kShorebirdBuildManifestSignerKeyIdEnvVar: fixtures.keyId(_seed),
      })..remove(kShorebirdBuildManifestSigningKeyEnvVar);
      void preflight(Map<String, String> environment, DateTime now) =>
          validateShorebirdReleaseTrustForBuild(environment: environment, fileSystem: fs, now: now);

      preflight(env(), clock());
      preflight(external, clock());
      preflight(<String, String>{
        ...external,
        kShorebirdBuildManifestSignerEnvVar: '["/missing/signer","fixed argument"]',
      }, clock());
      expect(() => preflight(external, DateTime.utc(2037)), refusedWith('trust_expired'));
      expect(
        () => preflight(<String, String>{
          ...external,
          kShorebirdBuildManifestSignerKeyIdEnvVar: fixtures.keyId(fixtures.catalogSeed),
        }, clock()),
        refusedWith('manifest_signer_role'),
      );
      expect(
        () => preflight(<String, String>{
          ...external,
          kShorebirdReleaseMinDelegationsVersionEnvVar: '2',
        }, clock()),
        refusedWith('trust_rollback'),
      );
      expect(
        () => preflight(<String, String>{
          ...external,
          kShorebirdSecurityDevelopmentExceptionsEnvVar: 'true',
        }, clock()),
        refusedWith('Production releases require'),
      );
      writeTrust(fixtures.kDevelopmentBundle);
      expect(
        () => preflight(<String, String>{
          ...external,
          kShorebirdReleaseRootEnvVar: fixtures.kDevelopmentRootPin,
        }, clock()),
        refusedWith('DEVELOPMENT-ONLY'),
      );
    });

    Object? sortedManifestFields(Object? value) {
      if (value is Map<String, Object?>) {
        return SplayTreeMap<String, Object?>.from(
          value.map(
            (String key, Object? field) =>
                MapEntry<String, Object?>(key, sortedManifestFields(field)),
          ),
        );
      }
      if (value is List<Object?>) {
        return value.map(sortedManifestFields).toList();
      }
      return value;
    }

    for (final protocol in <int>[1, 2, 3]) {
      for (final contract in <int>[2, 3]) {
        test('selection protocol $protocol signs exact contract v$contract bytes', () {
          final profileId = 'sha256:${'cd' * 32}';
          final environment = env(<String, String>{
            if (protocol >= 2)
              ...writeNativeSelectionManifest(fs, platform: 'linux', arches: <String>['x86_64']),
            if (contract == 3) ...<String, String>{
              'SHOREBIRD_SECURITY_PROFILE': 'hardened-diversified',
              'SHOREBIRD_DIVERSIFICATION_PROFILE_ID': profileId,
            },
          });
          if (protocol == 3) {
            environment.remove(kShorebirdPublicKeyEnvVar);
          }
          final File yaml = fs.file('/shorebird.yaml');
          yaml.writeAsStringSync(
            'app_id: $nativeSelectionAppId\n'
            'base_url: https://updates.example.com\n'
            'selection_protocol: $protocol\n',
          );
          update(environment, TargetPlatform.linux_x64);
          final String text = yaml.readAsStringSync();
          final List<String> token = text.trimRight().split(' ').last.split('.');
          expect(token.first, 'v$contract');
          final Map<String, Object?> manifest = manifestOf(text);
          final expected = <String, Object?>{
            'schema': 'open-shorebird.build-manifest',
            'contract_version': contract,
            'security_profile': contract == 3 ? 'hardened-diversified' : 'hardened',
            'toolchain_id': _toolchainId,
            'development_exceptions': false,
            if (contract == 3) 'diversification_profile_id': profileId,
            'signer_key_id': fixtures.keyId(_seed),
            'delegations_sha256': manifest['delegations_sha256'],
            'config_sha256': sha256
                .convert(utf8.encode(text.split(kShorebirdBuildManifestKey).first))
                .toString(),
            'modules': <Object>[
              <String, String>{'platform': 'linux', 'arch': 'x86_64', 'measurement': _elfGolden},
            ],
            'package_identity': <String, Object>{
              'android_signing_cert_sha256': <String>[],
              'apple_team_ids': <String>[],
            },
          };
          final List<int> bytes = utf8.encode(
            jsonEncode(protocol == 3 ? sortedManifestFields(expected) : expected),
          );
          expect(_unb64url(token[1]), bytes);
          final List<int> message = utf8.encode(
            '$kShorebirdBuildManifestSignatureDomain${sha256.convert(bytes)}',
          );
          expect(ed25519Verify(ed25519PublicKey(_seed), message, _unb64url(token[2])), isTrue);
        });
      }
    }

    test('binds the engine module the build packages', () {
      update(env(), TargetPlatform.linux_x64);
      final String text = fs.file('/shorebird.yaml').readAsStringSync();
      final List<String> lines = text.trimRight().split('\n');
      expect(lines.last, startsWith('shorebird_build_manifest: v2.'));
      expect(lines.where((String l) => l.startsWith('shorebird_build_manifest')), hasLength(1));
      expect(text, contains('security_contract_version: 2\n'));
      final Map<String, Object?> manifest = manifestOf(text);
      expect(manifest['modules'], <Object>[
        <String, String>{'platform': 'linux', 'arch': 'x86_64', 'measurement': _elfGolden},
      ]);
      final int split = text.indexOf('shorebird_build_manifest');
      expect(
        manifest['config_sha256'],
        sha256.convert(utf8.encode(text.substring(0, split))).toString(),
      );
    });

    /// An engine jar as Gradle resolves it from Maven.
    String writeJar(String name, Map<String, List<int>> files) {
      final archive = Archive();
      for (final MapEntry<String, List<int>> file in files.entries) {
        archive.addFile(ArchiveFile(file.key, file.value.length, file.value));
      }
      final path = '/gradle/caches/$name.jar';
      fs.file(path)
        ..createSync(recursive: true)
        ..writeAsBytesSync(ZipEncoder().encode(archive)!);
      return path;
    }

    test('Android signs the exact stripped ELF32 and ELF64 load segments', () async {
      // Include the ELF header in PT_LOAD, as in the release engine.
      final Uint8List raw64 = _elf64Fixture(machine: 0xb7);
      _put64(raw64, 0x48, 0);
      _put64(raw64, 0x60, 0x180);
      _put64(raw64, 0x68, 0x180);
      _put64(raw64, 0x28, 0x380);
      _put16(raw64, 0x3a, 64);
      _put16(raw64, 0x3c, 2);
      _put16(raw64, 0x3e, 1);
      final Uint8List raw32 = armEngineFixture();
      _put32(raw32, 0x38, 0);
      _put32(raw32, 0x44, 0x180);
      _put32(raw32, 0x48, 0x180);
      _put32(raw32, 0x20, 0x180);
      _put16(raw32, 0x2e, 40);
      _put16(raw32, 0x30, 2);
      _put16(raw32, 0x32, 1);
      final stripped64 = Uint8List.fromList(raw64)
        ..fillRange(40, 48, 0)
        ..fillRange(60, 64, 0);
      final stripped32 = Uint8List.fromList(raw32)
        ..fillRange(32, 36, 0)
        ..fillRange(48, 52, 0);
      expect(measureShorebirdModuleImage(raw64), isNot(measureShorebirdModuleImage(stripped64)));
      expect(measureShorebirdModuleImage(raw32), isNot(measureShorebirdModuleImage(stripped32)));
      final String arm64 = writeJar('arm64_v8a_release', <String, List<int>>{
        'lib/arm64-v8a/libflutter.so': raw64,
        'META-INF/MANIFEST.MF': utf8.encode('Manifest-Version: 1.0\n'),
      });
      final String arm = writeJar('armeabi_v7a_release', <String, List<int>>{
        'lib/armeabi-v7a/libflutter.so': raw32,
      });
      await withEngineStrip(
        fs,
        () => update(
          env(<String, String>{
            kShorebirdAndroidSigningCertEnvVar: 'ab' * 32,
            kShorebirdAndroidEngineStripEnvVar: fixtureStripPath,
            kShorebirdAndroidEngineJarsEnvVar: jsonEncode(<String>[arm64, arm]),
          }),
          TargetPlatform.android,
        ),
        count: 2,
        transform: (File input, File output) {
          final Uint8List image = input.readAsBytesSync();
          final is64 = image[4] == 2;
          expect(image, is64 ? raw64 : raw32);
          output.writeAsBytesSync(is64 ? stripped64 : stripped32);
        },
      );
      final Map<String, Object?> manifest = manifestOf(
        fs.file('/shorebird.yaml').readAsStringSync(),
      );
      expect(manifest['modules'], <Object>[
        <String, String>{
          'platform': 'android',
          'arch': 'aarch64',
          'measurement': measureShorebirdModuleImage(stripped64),
        },
        <String, String>{
          'platform': 'android',
          'arch': 'arm',
          'measurement': measureShorebirdModuleImage(stripped32),
        },
      ]);
      expect(
        (manifest['package_identity']! as Map<String, Object?>)['android_signing_cert_sha256'],
        <String>['ab' * 32],
      );
    });

    test('Android refuses missing, relative, or renamed strip tools', () {
      final String jar = writeJar('arm64', <String, List<int>>{
        'lib/arm64-v8a/libflutter.so': _elf64Fixture(machine: 0xb7),
      });
      fs.file('/llvm-objcopy').createSync();
      fs.file('llvm-strip').createSync();
      for (final path in <String?>[
        null,
        '',
        'llvm-strip',
        '/llvm-objcopy',
        '/missing/llvm-strip',
      ]) {
        expect(
          () =>
              shorebirdAndroidEngineModuleMeasurements(jsonEncode(<String>[jar]), fs, strip: path),
          refusedWith(kShorebirdAndroidEngineStripEnvVar),
        );
      }
    });

    test('Android refuses failed strip and malformed or substituted engine output', () async {
      final Uint8List raw = _elf64Fixture(machine: 0xb7);
      // Put a writable segment after both measured segments.
      _put64(raw, 0x40 + 56 + 8, 0x380);
      final String jar = writeJar('arm64', <String, List<int>>{'lib/arm64-v8a/libflutter.so': raw});
      Future<void> refused(void Function(File, File) transform, {int exitCode = 0}) =>
          withEngineStrip(
            fs,
            () {
              expect(
                () => update(
                  env(<String, String>{
                    kShorebirdAndroidEngineJarsEnvVar: jsonEncode(<String>[jar]),
                    kShorebirdAndroidEngineStripEnvVar: fixtureStripPath,
                  }),
                  TargetPlatform.android,
                ),
                throwsFormatException,
              );
              expect(
                fs.file('/shorebird.yaml').readAsStringSync(),
                isNot(contains(kShorebirdBuildManifestKey)),
              );
            },
            transform: transform,
            exitCode: exitCode,
          );

      await refused((File input, File output) => input.copySync(output.path), exitCode: 1);
      await refused(
        (File input, File output) => throw const ProcessException(fixtureStripPath, <String>[]),
      );
      await refused((File input, File output) {});
      await refused((File input, File output) => fs.link(output.path).createSync(input.path));
      await refused((File input, File output) => output.writeAsBytesSync(<int>[0x7f]));
      await refused((File input, File output) => output.writeAsBytesSync(_elf64Fixture()));
      await refused(
        (File input, File output) =>
            output.writeAsBytesSync(input.readAsBytesSync().sublist(0, 0x301)),
      );
      await refused(
        (File input, File output) =>
            output.writeAsBytesSync(input.readAsBytesSync().sublist(0, 0x380)),
      );
      // ELF identity outside PT_LOAD, fields next to the strip exceptions,
      // program flags, and both non-writable load segments.
      for (final offset in <int>[7, 39, 48, 59, 0x44, 0x100, 0x31f]) {
        await refused((File input, File output) {
          final Uint8List bytes = input.readAsBytesSync();
          bytes[offset] ^= 1;
          output.writeAsBytesSync(bytes);
        });
      }
    });

    test('Android refuses to sign without a measurable engine library for each jar', () async {
      final String good = writeJar('arm64_v8a_release', <String, List<int>>{
        'lib/arm64-v8a/libflutter.so': _elf64Fixture(machine: 0xb7),
      });
      void refused(String? jars, String reason) {
        fs
            .file('/shorebird.yaml')
            .writeAsStringSync('app_id: app\nbase_url: https://updates.example.com\n');
        expect(
          () => update(
            env(<String, String>{
              kShorebirdAndroidEngineJarsEnvVar: ?jars,
              kShorebirdAndroidEngineStripEnvVar: fixtureStripPath,
            }),
            TargetPlatform.android,
          ),
          refusedWith(reason),
        );
      }

      await withEngineStrip(fs, () {
        refused(null, kShorebirdAndroidEngineJarsEnvVar);
        refused('', kShorebirdAndroidEngineJarsEnvVar);
        refused('/a.jar', 'JSON array');
        refused('[]', 'non-empty JSON array');
        refused('[1]', 'non-empty JSON array');
        refused(jsonEncode(<String>['/missing.jar']), 'missing');
        refused(
          jsonEncode(<String>[
            writeJar('empty', <String, List<int>>{
              'classes.jar': <int>[1],
            }),
          ]),
          'exactly one lib/<abi>/libflutter.so',
        );
        refused(
          jsonEncode(<String>[
            writeJar('mips', <String, List<int>>{'lib/mips/libflutter.so': _elf64Fixture()}),
          ]),
          'unsupported ABI mips',
        );
        refused(jsonEncode(<String>[good, good]), 'Two engine jars');
        refused(
          jsonEncode(<String>[
            writeJar('not_elf', <String, List<int>>{
              'lib/arm64-v8a/libflutter.so': utf8.encode('not an ELF'),
            }),
          ]),
          'Unsupported android engine header',
        );
      });
    });

    test('macOS measures the one slice of a single-architecture local engine', () {
      final String xcframework = artifacts.getArtifactPath(
        Artifact.flutterMacOSXcframework,
        platform: TargetPlatform.darwin,
        mode: BuildMode.release,
      );
      fs.file(
          fs.path.join(xcframework, 'macos-arm64/FlutterMacOS.framework/Versions/A/FlutterMacOS'),
        )
        ..createSync(recursive: true)
        ..writeAsBytesSync(machoEngineFixture());
      update(
        env(<String, String>{kShorebirdAppleTeamIdsEnvVar: 'ABCDE12345'}),
        TargetPlatform.darwin,
      );
      expect(manifestOf(fs.file('/shorebird.yaml').readAsStringSync())['modules'], <Object>[
        <String, String>{'platform': 'macos', 'arch': 'aarch64', 'measurement': _machoGolden},
      ]);
    });

    test('fails the build without a key, a target or an engine module', () {
      expect(
        () => update(
          env()..remove(kShorebirdBuildManifestSigningKeyEnvVar),
          TargetPlatform.linux_x64,
        ),
        refusedWith('exactly one build-manifest signer'),
      );
      expect(
        () => update(
          env(<String, String>{kShorebirdBuildManifestSigningKeyEnvVar: '/missing.pem'}),
          TargetPlatform.linux_x64,
        ),
        throwsA(isA<FormatException>()),
      );
      // The Windows engine artifact is absent in this file system.
      expect(() => update(env(), TargetPlatform.windows_x64), throwsA(isA<FormatException>()));
      expect(
        () => updateShorebirdYaml(null, '/shorebird.yaml', environment: env(), fileSystem: fs),
        throwsA(isA<FormatException>()),
      );
    });

    test('requires a release-trust bundle that chains to the compiled root', () {
      for (final name in <String>[kShorebirdReleaseTrustEnvVar, kShorebirdReleaseRootEnvVar]) {
        expect(
          () => update(env()..remove(name), TargetPlatform.linux_x64),
          refusedWith(kShorebirdReleaseTrustEnvVar),
          reason: name,
        );
      }
      // Another root than the engine compiled.
      expect(
        () => update(
          env(<String, String>{
            kShorebirdReleaseRootEnvVar: base64.encode(
              utf8.encode(fixtures.rootPayload(1, <List<int>>[fixtures.strangerSeed])),
            ),
          }),
          TargetPlatform.linux_x64,
        ),
        refusedWith('trust_unverified'),
      );
      // Delegations below the compiled floor.
      expect(
        () => update(
          env(<String, String>{kShorebirdReleaseMinDelegationsVersionEnvVar: '2'}),
          TargetPlatform.linux_x64,
        ),
        refusedWith('trust_rollback'),
      );
      for (final bad in <String>['0', '-1', 'x', '01']) {
        expect(
          () => update(
            env(<String, String>{kShorebirdReleaseMinDelegationsVersionEnvVar: bad}),
            TargetPlatform.linux_x64,
          ),
          refusedWith(kShorebirdReleaseMinDelegationsVersionEnvVar),
          reason: bad,
        );
      }
    });

    test('refuses a signer the delegations do not authorize now', () {
      // Wrong key ID: a key no role names.
      fs.file('/keys/manifest.pem').writeAsStringSync(_pem(fixtures.strangerSeed));
      expect(
        () => update(env(), TargetPlatform.linux_x64),
        refusedWith('manifest_untrusted_signer'),
      );
      // Role confusion: the artifact-catalog key, or the root key itself.
      for (final seed in <List<int>>[fixtures.catalogSeed, fixtures.nextRootSeed]) {
        fs.file('/keys/manifest.pem').writeAsStringSync(_pem(seed));
        expect(() => update(env(), TargetPlatform.linux_x64), refusedWith('manifest_signer_role'));
      }
      // Revoked: delegations v2 rotate to [8]*32 and revoke [7]*32.
      fs.file('/keys/manifest.pem').writeAsStringSync(_pem(_seed));
      writeTrust(
        fixtures.operatorBundle(
          version: 2,
          manifest: <List<int>>[fixtures.nextManifestSeed],
          revoked: <String>[fixtures.keyId(_seed)],
        ),
      );
      expect(() => update(env(), TargetPlatform.linux_x64), refusedWith('manifest_signer_revoked'));
      // Rotated out: the new key signs.
      fs.file('/keys/manifest.pem').writeAsStringSync(_pem(fixtures.nextManifestSeed));
      update(env(), TargetPlatform.linux_x64);
      // Outside the key's validity window, and after the delegations expire.
      writeTrust(fixtures.operatorBundle(notBefore: '2028-01-01T00:00:00Z'));
      fs.file('/keys/manifest.pem').writeAsStringSync(_pem(_seed));
      fs
          .file('/shorebird.yaml')
          .writeAsStringSync('app_id: app\nbase_url: https://updates.example.com\n');
      expect(() => update(env(), TargetPlatform.linux_x64), refusedWith('signer_outside_window'));
      writeTrust(fixtures.operatorBundle());
      expect(
        () => update(env(), TargetPlatform.linux_x64, at: () => DateTime.utc(2037)),
        refusedWith('trust_expired'),
      );
    });

    test('the DEVELOPMENT-ONLY root needs a development build', () {
      writeTrust(fixtures.kDevelopmentBundle);
      final Map<String, String> development = env(<String, String>{
        kShorebirdReleaseRootEnvVar: fixtures.kDevelopmentRootPin,
      });
      expect(() => update(development, TargetPlatform.linux_x64), refusedWith('DEVELOPMENT-ONLY'));
      update(<String, String>{
        ...development,
        'SHOREBIRD_SECURITY_DEVELOPMENT_EXCEPTIONS': 'true',
      }, TargetPlatform.linux_x64);
      expect(
        manifestOf(fs.file('/shorebird.yaml').readAsStringSync())['development_exceptions'],
        isTrue,
      );
    });

    test('an external KMS/HSM signer signs without the key in process', () {
      final argvs = <List<String>>[];
      final Map<String, String> external = env(<String, String>{
        kShorebirdBuildManifestSignerEnvVar: '/opt/kms-signer',
        kShorebirdBuildManifestSignerKeyIdEnvVar: fixtures.keyId(_seed),
      })..remove(kShorebirdBuildManifestSigningKeyEnvVar);
      update(
        external,
        TargetPlatform.linux_x64,
        runSigner: (List<String> argv) {
          argvs.add(argv);
          // The adapter holds the key; it signs exactly the message given.
          return '${base64.encode(ed25519Sign(_seed, utf8.encode(argv.last)))}\n';
        },
      );
      expect(argvs, hasLength(1));
      expect(argvs.single.sublist(0, 4), <String>[
        '/opt/kms-signer',
        'sign',
        '--key-id',
        fixtures.keyId(_seed),
      ]);
      expect(argvs.single[4], '--message');
      expect(argvs.single[5], startsWith('open-shorebird.build-manifest-signature.v2:'));
      // The same output as the in-process signer: signing is deterministic.
      final String viaKms = fs.file('/shorebird.yaml').readAsStringSync();
      fs
          .file('/shorebird.yaml')
          .writeAsStringSync('app_id: app\nbase_url: https://updates.example.com\n');
      update(env(), TargetPlatform.linux_x64);
      expect(fs.file('/shorebird.yaml').readAsStringSync(), viaKms);
    });

    testUsingContext('JSON signer argv forwards only approved environment and hides output', () {
      const sentinel = 'secret-output-sentinel';
      final String keyId = fixtures.keyId(_seed);
      final processManager = signerProcessManager;
      processManager.addCommand(
        FakeCommand(
          command: <Pattern>[
            '/opt/kms-signer',
            'fixed argument',
            '--role',
            'build-manifest',
            '--key-id',
            keyId,
            '--message',
            RegExp(r'^open-shorebird.build-manifest-signature.v2:'),
          ],
          environment: const <String, String>{'PATH': '/safe/bin', 'KMS_PROFILE': 'isolated'},
          exitCode: 19,
          stdout: sentinel,
          stderr: sentinel,
        ),
      );
      final Map<String, String> external = env(<String, String>{
        kShorebirdBuildManifestSignerEnvVar: '["/opt/kms-signer","fixed argument"]',
        kShorebirdBuildManifestSignerKeyIdEnvVar: keyId,
        kShorebirdBuildManifestSignerEnvironmentEnvVar: 'KMS_PROFILE',
        'KMS_PROFILE': 'isolated',
        'OAUTH_CREDENTIAL': sentinel,
        'PATH': '/safe/bin',
      })..remove(kShorebirdBuildManifestSigningKeyEnvVar);
      expect(
        () => update(external, TargetPlatform.linux_x64),
        throwsA(
          isA<FormatException>().having(
            (FormatException exception) => exception.message,
            'redacted message',
            allOf(contains('exit 19'), isNot(contains(sentinel))),
          ),
        ),
      );
      expect(processManager.hasRemainingExpectations, isFalse);
    }, overrides: <Type, Generator>{ProcessManager: () => signerProcessManager});

    test('production protocol 3 signs the exact private CA declaration', () {
      final String certificate = const LocalFileSystem()
          .file('test/general.shard/shorebird/fixtures/first-party-tls/ca-values/valid-root.txt')
          .readAsStringSync();
      const appId = '00000000-0000-4000-8000-000000000001';
      const version = '1.0.0+1';
      const config =
          'app_id: $appId\nbase_url: https://127.0.0.1:8443/team/\n'
          'aot_patch_app_build_id: $version\n';
      const selectionFile = '/native/selection.json';
      const baselinePath = '/native/libapp.so';
      final Uint8List baseline = _elf64Fixture();
      fs.file(baselinePath)
        ..createSync(recursive: true)
        ..writeAsBytesSync(baseline);
      fs
          .file(selectionFile)
          .writeAsStringSync(
            jsonEncode(<String, Object>{
              'version': 1,
              'mode': 'sealed',
              'app_id': appId,
              'release_version': version,
              'platform': 'linux',
              'arches': <String>['x86_64'],
              'entries': <Map<String, Object>>[
                <String, Object>{
                  'scope': <String, Object?>{
                    'app_id': appId,
                    'release_version': version,
                    'platform': 'linux',
                    'arch': 'x86_64',
                    'base_artifact_hash': sha256.convert(baseline).toString(),
                    'host_abi_hash': null,
                    'runtime_profile': 'native-aot',
                  },
                  'original_baseline_path': baselinePath,
                },
              ],
            }),
          );
      fs
          .file('/shorebird.yaml')
          .writeAsStringSync('${config}update_service_ca_der: $certificate\n');
      final Map<String, String> producer = env(<String, String>{
        kShorebirdSelectionProtocolEnvVar: '3',
        kShorebirdNativeSelectionManifest: selectionFile,
      })..remove(kShorebirdPublicKeyEnvVar);
      update(producer, TargetPlatform.linux_x64);
      final String result = fs.file('/shorebird.yaml').readAsStringSync();
      expect(result.split('\n'), contains('update_service_ca_der: $certificate'));
      expect(result.split('\n'), contains('security_development_exceptions: false'));
      expect(manifestOf(result)['config_sha256'], isA<String>());

      fs
          .file('/shorebird.yaml')
          .writeAsStringSync('${config}update_service_ca_der: "${certificate.substring(1)}"\n');
      var signerCalled = false;
      final external = <String, String>{
        ...producer,
        kShorebirdBuildManifestSignerEnvVar: '["/opt/kms-signer"]',
        kShorebirdBuildManifestSignerKeyIdEnvVar: fixtures.keyId(_seed),
      }..remove(kShorebirdBuildManifestSigningKeyEnvVar);
      expect(
        () => update(
          external,
          TargetPlatform.linux_x64,
          runSigner: (List<String> _) {
            signerCalled = true;
            return '';
          },
        ),
        refusedWith('update_service_ca_der'),
      );
      expect(signerCalled, isFalse);

      // Operator-configured SPKI pins (current + backup) are preserved in canonical
      // compiled YAML and invalid/single-pin sets fail closed before signing.
      const pinA = 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
      const pinB = 'sha256/AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=';
      fs
          .file('/shorebird.yaml')
          .writeAsStringSync('${config}update_service_spki_pins: $pinA,$pinB\n');
      update(producer, TargetPlatform.linux_x64);
      final String pinnedResult = fs.file('/shorebird.yaml').readAsStringSync();
      expect(pinnedResult.split('\n'), contains('update_service_spki_pins: $pinA,$pinB'));
      expect(pinnedResult.split('\n'), contains('security_development_exceptions: false'));

      fs
          .file('/shorebird.yaml')
          .writeAsStringSync('${config}update_service_spki_pins: $pinA\n');
      expect(
        () => update(
          external,
          TargetPlatform.linux_x64,
          runSigner: (List<String> _) {
            signerCalled = true;
            return '';
          },
        ),
        refusedWith('update_service_spki_pins'),
      );
      expect(signerCalled, isFalse);
    });

    test('an external signer is checked before its output is used', () {
      Map<String, String> external(String keyId) => env(<String, String>{
        kShorebirdBuildManifestSignerEnvVar: '/opt/kms-signer',
        kShorebirdBuildManifestSignerKeyIdEnvVar: keyId,
      })..remove(kShorebirdBuildManifestSigningKeyEnvVar);
      // Both signers, or no key ID.
      expect(
        () => update(
          env(<String, String>{kShorebirdBuildManifestSignerEnvVar: '/opt/kms-signer'}),
          TargetPlatform.linux_x64,
        ),
        refusedWith('exactly one build-manifest signer'),
      );
      expect(
        () => update(external(''), TargetPlatform.linux_x64),
        refusedWith(kShorebirdBuildManifestSignerKeyIdEnvVar),
      );
      // A signer that answers with another key's signature, or garbage.
      expect(
        () => update(
          external(fixtures.keyId(_seed)),
          TargetPlatform.linux_x64,
          runSigner: (List<String> argv) =>
              base64.encode(ed25519Sign(fixtures.strangerSeed, utf8.encode(argv.last))),
        ),
        refusedWith('does not verify'),
      );
      expect(
        () => update(
          external(fixtures.keyId(_seed)),
          TargetPlatform.linux_x64,
          runSigner: (List<String> argv) => 'not a signature',
        ),
        refusedWith('did not print'),
      );
      // A KMS key that the delegations give another role.
      expect(
        () => update(
          external(fixtures.keyId(fixtures.catalogSeed)),
          TargetPlatform.linux_x64,
          runSigner: (List<String> argv) => fail('must not be asked to sign'),
        ),
        refusedWith('manifest_signer_role'),
      );
    });

    test('writes the release record the CLI stores with the release', () {
      update(
        env(<String, String>{kShorebirdBuildManifestRecordDirEnvVar: '/records'}),
        TargetPlatform.linux_x64,
      );
      final List<File> files = fs.directory('/records').listSync().whereType<File>().toList();
      expect(files, hasLength(1));
      final record = jsonDecode(files.single.readAsStringSync()) as Map<String, Object?>;
      final String text = fs.file('/shorebird.yaml').readAsStringSync();
      final String token = text.trimRight().split('\n').last.split(' ').last;
      final List<int> manifestBytes = _unb64url(token.split('.')[1]);
      expect(record['schema'], 'open-shorebird.release-record');
      expect(record['contract_version'], 2);
      expect(record['toolchain_id'], _toolchainId);
      expect(
        record['release_root_sha256'],
        'sha256:${sha256.convert(utf8.encode(fixtures.operatorRoot))}',
      );
      expect(record['delegations_version'], 1);
      final manifests = record['build_manifests']! as List<Object?>;
      expect(
        (manifests.single! as Map<String, Object?>)['manifest_sha256'],
        sha256.convert(manifestBytes).toString(),
      );
      expect(files.single.basename, 'build-manifest-${sha256.convert(manifestBytes)}.json');
    });

    test('hardened-diversified writes the v3 manifest and a release-record.v3', () {
      final operatorProfileId = 'sha256:${'cd' * 32}';
      update(
        env(<String, String>{
          'SHOREBIRD_SECURITY_PROFILE': 'hardened-diversified',
          'SHOREBIRD_DIVERSIFICATION_PROFILE_ID': operatorProfileId,
          kShorebirdBuildManifestRecordDirEnvVar: '/records',
        }),
        TargetPlatform.linux_x64,
      );
      final String text = fs.file('/shorebird.yaml').readAsStringSync();
      expect(text, contains('security_profile: hardened-diversified\n'));
      expect(text, contains('security_contract_version: 3\n'));
      expect(text, contains('diversification_profile_id: $operatorProfileId\n'));
      expect(text.trimRight().split('\n').last, startsWith('shorebird_build_manifest: v3.'));
      final Map<String, Object?> manifest = manifestOf(text);
      expect(manifest['contract_version'], 3);
      expect(manifest['security_profile'], 'hardened-diversified');
      expect(manifest['diversification_profile_id'], operatorProfileId);
      final File record = fs.directory('/records').listSync().whereType<File>().single;
      final decoded = jsonDecode(record.readAsStringSync()) as Map<String, Object?>;
      expect(decoded['contract_version'], 3);
      expect(decoded['security_profile'], 'hardened-diversified');
      expect(decoded['diversification_profile_id'], operatorProfileId);
      expect(decoded['toolchain_id'], _toolchainId);
      // The release root rules are those of hardened.
      fs
          .file('/shorebird.yaml')
          .writeAsStringSync('app_id: app\nbase_url: https://updates.example.com\n');
      expect(
        () => update(
          env(<String, String>{
            'SHOREBIRD_SECURITY_PROFILE': 'hardened-diversified',
            'SHOREBIRD_DIVERSIFICATION_PROFILE_ID': operatorProfileId,
          })..remove(kShorebirdReleaseTrustEnvVar),
          TargetPlatform.linux_x64,
        ),
        refusedWith(kShorebirdReleaseTrustEnvVar),
      );
      // The DEVELOPMENT-ONLY profile needs a development build.
      expect(
        () => update(
          env(<String, String>{
            'SHOREBIRD_SECURITY_PROFILE': 'hardened-diversified',
            'SHOREBIRD_DIVERSIFICATION_PROFILE_ID': _profileId,
          }),
          TargetPlatform.linux_x64,
        ),
        refusedWith('DEVELOPMENT-ONLY'),
      );
    });

    test('a hardened release record stays release-record.v2', () {
      update(
        env(<String, String>{kShorebirdBuildManifestRecordDirEnvVar: '/records'}),
        TargetPlatform.linux_x64,
      );
      final File record = fs.directory('/records').listSync().whereType<File>().single;
      final decoded = jsonDecode(record.readAsStringSync()) as Map<String, Object?>;
      expect(decoded['contract_version'], 2);
      expect(decoded['security_profile'], 'hardened');
      expect(decoded.containsKey('diversification_profile_id'), isFalse);
    });

    test('legacy output never carries a manifest', () {
      update(<String, String>{
        kShorebirdBuildManifestSigningKeyEnvVar: '/keys/manifest.pem',
      }, TargetPlatform.linux_x64);
      expect(
        fs.file('/shorebird.yaml').readAsStringSync(),
        isNot(contains('shorebird_build_manifest')),
      );
    });

    test('a checked-in manifest key is rejected in every profile', () {
      for (final key in <String>['shorebird_build_manifest', 'diversification_profile_id']) {
        fs.file('/shorebird.yaml').writeAsStringSync('app_id: app\n$key: x\n');
        expect(() => update(const <String, String>{}, TargetPlatform.linux_x64), throwsA(anything));
        expect(() => update(env(), TargetPlatform.linux_x64), throwsA(anything));
        expect(
          () => update(
            env(<String, String>{
              'SHOREBIRD_SECURITY_PROFILE': 'hardened-diversified',
              'SHOREBIRD_DIVERSIFICATION_PROFILE_ID': 'sha256:${'cd' * 32}',
            }),
            TargetPlatform.linux_x64,
          ),
          throwsA(anything),
        );
      }
    });
  });
}
