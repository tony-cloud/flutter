// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';
import 'dart:typed_data';

import 'package:archive/archive.dart' show Archive, ArchiveFile, ZipEncoder;
import 'package:crypto/crypto.dart' show sha256;
import 'package:file/memory.dart';
import 'package:flutter_tools/src/android/android_sdk.dart';
import 'package:flutter_tools/src/android/java.dart';
import 'package:flutter_tools/src/artifacts.dart';
import 'package:flutter_tools/src/base/file_system.dart';
import 'package:flutter_tools/src/base/platform.dart';
import 'package:flutter_tools/src/build_info.dart';
import 'package:flutter_tools/src/ios/plist_parser.dart';
import 'package:flutter_tools/src/shorebird/shorebird_artifact_signature.dart';
import 'package:flutter_tools/src/shorebird/shorebird_build_manifest.dart';
import 'package:flutter_tools/src/shorebird/shorebird_ed25519.dart';
import 'package:flutter_tools/src/shorebird/shorebird_native_selection.dart';
import 'package:flutter_tools/src/shorebird/shorebird_release_artifact.dart';
import 'package:flutter_tools/src/shorebird/shorebird_release_trust.dart';
import 'package:flutter_tools/src/shorebird/shorebird_yaml.dart';
import 'package:test/test.dart';

import '../../src/context.dart';
import '../../src/fakes.dart' show FakeJava, FakePlistParser;
import 'shorebird_engine_fixtures.dart';
import 'shorebird_release_trust_fixtures.dart' as fixtures;

const _toolchainId = 'sha256:70229e407e5311401aa3251418eff106467a750ccfcb7e8fe7b61c4442700040';

void _put16(Uint8List b, int at, int v) => b.buffer.asByteData().setUint16(at, v, Endian.little);
void _put32(Uint8List b, int at, int v) => b.buffer.asByteData().setUint32(at, v, Endian.little);
void _put64(Uint8List b, int at, int v) => b.buffer.asByteData().setUint64(at, v, Endian.little);

/// A small 64-bit ELF with one read-only and one writable PT_LOAD segment
/// for `machine` (0x3e x86-64, 0xb7 AArch64); `salt` changes measured bytes.
Uint8List _elf(int machine, {int salt = 0}) {
  final b = Uint8List(0x400);
  b.setRange(0, 4, <int>[0x7f, 0x45, 0x4c, 0x46]);
  b[4] = 2;
  b[5] = 1;
  b[6] = 1;
  _put16(b, 0x10, 3);
  _put16(b, 0x12, machine);
  _put64(b, 0x20, 0x40);
  _put16(b, 0x36, 56);
  _put16(b, 0x38, 2);
  const segments = <List<int>>[
    <int>[1, 5, 0x100, 0x1100, 0x80],
    <int>[1, 6, 0x200, 0x2200, 0x40],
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
  for (var i = 0; i < 0x200; i++) {
    b[0x100 + i] = (i * 7 + salt) % 251;
  }
  return b;
}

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

void main() {
  late MemoryFileSystem fs;
  late Artifacts artifacts;
  final String rootPin = base64.encode(utf8.encode(fixtures.operatorRoot));

  Map<String, String> env([Map<String, String> extra = const <String, String>{}]) =>
      <String, String>{
        'SHOREBIRD_SECURITY_PROFILE': 'hardened',
        'SHOREBIRD_TOOLCHAIN_ID': _toolchainId,
        'SHOREBIRD_PUBLIC_KEY': 'AQID',
        kShorebirdBuildManifestSigningKeyEnvVar: '/keys/manifest.pem',
        kShorebirdReleaseTrustEnvVar: '/keys/release-trust.json',
        kShorebirdReleaseRootEnvVar: rootPin,
        ...extra,
      };

  ShorebirdExpectedPolicy expected([Map<String, String> extra = const <String, String>{}]) =>
      ShorebirdExpectedPolicy.fromEnvironment(env(extra));

  /// The bundled YAML a hardened build of [platform] writes.
  String signedYaml(
    TargetPlatform platform, {
    Map<String, String> extra = const <String, String>{},
    String appId = 'app',
    String settings = '',
  }) {
    fs.file('/build/shorebird.yaml')
      ..createSync(recursive: true)
      ..writeAsStringSync('app_id: $appId\nbase_url: https://updates.example.com\n$settings');
    updateShorebirdYaml(
      null,
      '/build/shorebird.yaml',
      environment: env(extra),
      fileSystem: fs,
      targetPlatform: platform,
      buildMode: BuildMode.release,
      artifacts: artifacts,
      clock: () => DateTime.utc(2027, 3),
    );
    return fs.file('/build/shorebird.yaml').readAsStringSync();
  }

  void write(String path, List<int> bytes) => fs.file(path)
    ..createSync(recursive: true)
    ..writeAsBytesSync(bytes);

  String zip(String path, Map<String, List<int>> files) {
    final archive = Archive();
    for (final MapEntry<String, List<int>> file in files.entries) {
      archive.addFile(ArchiveFile(file.key, file.value.length, file.value));
    }
    write(path, ZipEncoder().encode(archive)!);
    return path;
  }

  ShorebirdArtifactReport verify(
    String path,
    String platform, {
    ShorebirdExpectedPolicy? policy,
    Set<String>? record,
    DateTime? verificationTime,
    ShorebirdArtifactStage stage = ShorebirdArtifactStage.build,
    Set<String>? splitArches,
    Set<String>? expectedArches,
    Map<String, String> targets = const <String, String>{},
    ShorebirdDistributionVerifier? distribution,
    List<String> splitApks = const <String>[],
  }) => verifyShorebirdReleaseArtifact(
    fileSystem: fs,
    artifactPath: path,
    platform: platform,
    expected: policy ?? expected(),
    recordManifests: record,
    verificationTime: verificationTime,
    stage: stage,
    splitArches: splitArches,
    expectedArches: expectedArches,
    recordTargets: targets,
    splitApks: splitApks,
    verifyDistribution: distribution,
  );

  Matcher refusedWith(String code) => throwsA(
    isA<ShorebirdArtifactVerificationException>().having(
      (ShorebirdArtifactVerificationException e) => e.code,
      'code',
      code,
    ),
  );

  setUp(() {
    fs = MemoryFileSystem.test();
    artifacts = Artifacts.test(fileSystem: fs);
    write('/keys/manifest.pem', utf8.encode(_pem(List<int>.filled(32, 7))));
    write('/keys/release-trust.json', utf8.encode(fixtures.operatorBundle()));
    write(
      fs.path.join(
        artifacts.getArtifactPath(
          Artifact.linuxDesktopPath,
          platform: TargetPlatform.linux_x64,
          mode: BuildMode.release,
        ),
        'libflutter_linux_gtk.so',
      ),
      _elf(0x3e),
    );
  });

  group('Linux bundle', () {
    late String yaml;

    setUp(() {
      yaml = signedYaml(TargetPlatform.linux_x64);
      write('/bundle/data/flutter_assets/shorebird.yaml', utf8.encode(yaml));
      write('/bundle/lib/libflutter_linux_gtk.so', _elf(0x3e));
      write('/bundle/app', utf8.encode('runner'));
    });

    test('the distributed bundle verifies and reports what it bound', () {
      final ShorebirdArtifactReport report = verify('/bundle', 'linux');
      final Map<String, Object?> json = report.toJson();
      expect(json['verified'], isTrue);
      expect(json['modules'], <Object>[
        <String, String>{
          'platform': 'linux',
          'arch': 'x86_64',
          'measurement': measureShorebirdModuleImage(_elf(0x3e)),
        },
      ]);
      final String digest = report.manifests['data/flutter_assets/shorebird.yaml']!;
      expect(verify('/bundle', 'linux', record: <String>{digest}).manifests, hasLength(1));
      expect(
        () => verify('/bundle', 'linux', record: <String>{'00' * 32}),
        refusedWith('artifact_not_recorded'),
      );
    });

    test('publication refuses a bundle whose trust expired after signing', () {
      expect(
        verify('/bundle', 'linux', verificationTime: DateTime.utc(2027, 3)).manifests,
        hasLength(1),
      );
      expect(
        () => verify('/bundle', 'linux', verificationTime: DateTime.utc(2037)),
        refusedWith('trust_expired'),
      );
      expect(verify('/bundle', 'linux').manifests, hasLength(1));
    });

    test('refuses signed YAML with malformed scalar policy', () {
      final int tail = yaml.indexOf(kShorebirdBuildManifestKey);
      final String head = yaml.substring(0, tail);
      final List<String> parts = yaml.trimRight().split(' ').last.split('.');
      final manifest =
          jsonDecode(utf8.decode(base64Url.decode(base64Url.normalize(parts[1]))))
              as Map<String, Object?>;
      String b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');
      for (final invalid in <String>[
        'auto_update: maybe',
        'auto_update: null',
        'auto_update: TRUE',
        'selection_protocol: null',
        'security_development_exceptions: null',
      ]) {
        final prefix = '$head$invalid\n';
        manifest['config_sha256'] = sha256.convert(utf8.encode(prefix)).toString();
        final List<int> bytes = utf8.encode(jsonEncode(manifest));
        final digest = sha256.convert(bytes).toString();
        final List<int> signature = ed25519Sign(
          List<int>.filled(32, 7),
          utf8.encode('$kShorebirdBuildManifestSignatureDomain$digest'),
        );
        write(
          '/bundle/data/flutter_assets/shorebird.yaml',
          utf8.encode(
            '$prefix$kShorebirdBuildManifestKey: v2.${b64(bytes)}.${b64(signature)}.${parts[3]}\n',
          ),
        );
        expect(
          () => verify('/bundle', 'linux'),
          refusedWith('manifest_policy_mismatch'),
          reason: invalid,
        );
      }
    });

    test('refuses signed manifests with duplicate, foreign or profile-only fields', () {
      final int tail = yaml.indexOf(kShorebirdBuildManifestKey);
      final String head = yaml.substring(0, tail);
      final String token = yaml.trimRight().split(' ').last;
      final List<String> parts = token.split('.');
      final String json = utf8.decode(base64Url.decode(base64Url.normalize(parts[1])));
      final String repeatedModule = json.replaceFirstMapped(
        RegExp(r'"modules":\[(\{[^}]+\})\]'),
        (Match match) => '"modules":[${match[1]},${match[1]}]',
      );
      String b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');
      for (final invalid in <String>[
        json.replaceFirst('{', '{"schema":"open-shorebird.build-manifest",'),
        json.replaceFirst('{', '{"diversification_profile_id":null,'),
        json.replaceFirst('{', '{"foreign":false,'),
        repeatedModule,
      ]) {
        expect(invalid, isNot(json));
        final digest = sha256.convert(utf8.encode(invalid)).toString();
        final List<int> signature = ed25519Sign(
          List<int>.filled(32, 7),
          utf8.encode('$kShorebirdBuildManifestSignatureDomain$digest'),
        );
        write(
          '/bundle/data/flutter_assets/shorebird.yaml',
          utf8.encode(
            '$head$kShorebirdBuildManifestKey: v2.${b64(utf8.encode(invalid))}.'
            '${b64(signature)}.${parts[3]}\n',
          ),
        );
        expect(() => verify('/bundle', 'linux'), refusedWith('manifest_malformed'));
      }
    });

    test('a tampered YAML is refused', () {
      final String head = yaml.substring(0, yaml.indexOf('shorebird_build_manifest'));
      final String line = yaml.substring(head.length);
      for (final tampered in <String>[
        head.replaceFirst('updates.example.com', 'evil.example.com') + line,
        '${head}auto_update: false\n$line',
      ]) {
        write('/bundle/data/flutter_assets/shorebird.yaml', utf8.encode(tampered));
        expect(() => verify('/bundle', 'linux'), refusedWith('config_digest_mismatch'));
      }
      write('/bundle/data/flutter_assets/shorebird.yaml', utf8.encode(head));
      expect(() => verify('/bundle', 'linux'), refusedWith('manifest_missing'));
      write('/bundle/data/flutter_assets/shorebird.yaml', utf8.encode('$yaml$line'));
      expect(() => verify('/bundle', 'linux'), refusedWith('manifest_malformed'));
      write(
        '/bundle/data/flutter_assets/shorebird.yaml',
        utf8.encode(yaml.replaceAll('\n', '\r\n')),
      );
      expect(() => verify('/bundle', 'linux'), refusedWith('manifest_malformed'));
      // A flipped signature byte.
      final String token = line.trim().split(' ').last;
      final List<String> parts = token.split('.');
      final flipped = parts[2].startsWith('A')
          ? 'B${parts[2].substring(1)}'
          : 'A${parts[2].substring(1)}';
      write(
        '/bundle/data/flutter_assets/shorebird.yaml',
        utf8.encode(
          '${head}shorebird_build_manifest: ${parts[0]}.${parts[1]}.$flipped.${parts[3]}\n',
        ),
      );
      expect(() => verify('/bundle', 'linux'), refusedWith('manifest_bad_signature'));
    });

    test('a replaced or substituted engine library is refused', () {
      write('/bundle/lib/libflutter_linux_gtk.so', _elf(0x3e, salt: 1));
      expect(() => verify('/bundle', 'linux'), refusedWith('module_mismatch'));
      // Another architecture's engine is not bound by this manifest.
      write('/bundle/lib/libflutter_linux_gtk.so', _elf(0xb7));
      expect(() => verify('/bundle', 'linux'), refusedWith('module_unbound'));
      fs.file('/bundle/lib/libflutter_linux_gtk.so').deleteSync();
      expect(() => verify('/bundle', 'linux'), refusedWith('artifact_no_engine'));
    });

    test('the declaration must be the toolchain the CLI built with', () {
      expect(
        () => verify(
          '/bundle',
          'linux',
          policy: expected(<String, String>{'SHOREBIRD_TOOLCHAIN_ID': 'sha256:${'1' * 64}'}),
        ),
        refusedWith('manifest_policy_mismatch'),
      );
      expect(
        () => verify(
          '/bundle',
          'linux',
          policy: expected(<String, String>{'SHOREBIRD_SECURITY_DEVELOPMENT_EXCEPTIONS': 'true'}),
        ),
        refusedWith('manifest_policy_mismatch'),
      );
      // A diversified toolchain expects a v3 token.
      expect(
        () => verify(
          '/bundle',
          'linux',
          policy: expected(<String, String>{
            'SHOREBIRD_SECURITY_PROFILE': 'hardened-diversified',
            'SHOREBIRD_DIVERSIFICATION_PROFILE_ID':
                'sha256:832856d0bed27833434e3f26b65d03cedc313f9850c2577ca7565c4dc644f46d',
          }),
        ),
        refusedWith('manifest_malformed'),
      );
      // Another compiled root (the DEVELOPMENT-ONLY one) does not chain.
      expect(
        () => verify(
          '/bundle',
          'linux',
          policy: expected(<String, String>{
            kShorebirdReleaseRootEnvVar: fixtures.kDevelopmentRootPin,
          }),
        ),
        throwsA(isA<ShorebirdArtifactVerificationException>()),
      );
      // A delegations floor above the bundle is a rollback.
      expect(
        () => verify(
          '/bundle',
          'linux',
          policy: expected(<String, String>{kShorebirdReleaseMinDelegationsVersionEnvVar: '9'}),
        ),
        refusedWith('trust_rollback'),
      );
    });

    test('a bundle without a bundled configuration is refused', () {
      fs.file('/bundle/data/flutter_assets/shorebird.yaml').deleteSync();
      expect(() => verify('/bundle', 'linux'), refusedWith('artifact_no_config'));
      expect(() => verify('/missing', 'linux'), refusedWith('artifact_missing'));
      expect(() => verify('/bundle', 'web'), refusedWith('artifact_unsupported'));
    });
  });

  group('Android app bundle', () {
    late Map<String, List<int>> aab;

    setUp(() async {
      final String arm64 = zip('/gradle/arm64_v8a_release.jar', <String, List<int>>{
        'lib/arm64-v8a/libflutter.so': _elf(0xb7),
      });
      final String arm = zip('/gradle/armeabi_v7a_release.jar', <String, List<int>>{
        'lib/armeabi-v7a/libflutter.so': armEngineFixture(salt: 5),
      });
      final String yaml = await withEngineStrip(
        fs,
        () => signedYaml(
          TargetPlatform.android,
          extra: <String, String>{
            kShorebirdAndroidSigningCertEnvVar: 'a' * 64,
            kShorebirdAndroidEngineStripEnvVar: fixtureStripPath,
            kShorebirdAndroidEngineJarsEnvVar: jsonEncode(<String>[arm64, arm]),
          },
        ),
        count: 2,
      );
      aab = <String, List<int>>{
        'base/assets/flutter_assets/shorebird.yaml': utf8.encode(yaml),
        'base/lib/arm64-v8a/libflutter.so': _elf(0xb7),
        'base/lib/armeabi-v7a/libflutter.so': armEngineFixture(salt: 5),
        'base/lib/arm64-v8a/libapp.so': _elf(0xb7, salt: 9),
        'base/manifest/AndroidManifest.xml': utf8.encode('<manifest/>'),
      };
    });

    test('every packaged ABI is bound by the manifest Gradle-measured jars produced', () {
      zip('/out/app-release.aab', aab);
      final ShorebirdArtifactReport report = verify('/out/app-release.aab', 'android');
      expect(
        report.modules.keys,
        unorderedEquals(<(String, String)>[('android', 'aarch64'), ('android', 'arm')]),
      );
      // A split APK carries one ABI.
      zip('/out/app-arm64.apk', <String, List<int>>{
        'assets/flutter_assets/shorebird.yaml': aab['base/assets/flutter_assets/shorebird.yaml']!,
        'lib/arm64-v8a/libflutter.so': _elf(0xb7),
      });
      expect(() => verify('/out/app-arm64.apk', 'android'), refusedWith('artifact_target_set'));
      expect(
        verify('/out/app-arm64.apk', 'android', splitArches: <String>{'aarch64'}).modules,
        hasLength(1),
      );
    });

    test('a stripped complete build and a mislabeled ABI refuse', () {
      zip(
        '/out/missing-abi.aab',
        <String, List<int>>{...aab}..remove('base/lib/armeabi-v7a/libflutter.so'),
      );
      expect(
        () => verify('/out/missing-abi.aab', 'android', expectedArches: <String>{'aarch64', 'arm'}),
        refusedWith('artifact_target_set'),
      );
      zip('/out/mislabeled.aab', <String, List<int>>{
        ...aab,
        'base/lib/armeabi-v7a/libflutter.so': _elf(0xb7),
      });
      expect(() => verify('/out/mislabeled.aab', 'android'), refusedWith('artifact_abi_mismatch'));
    });

    test('checks AAR content and its consuming host at distinct stages', () {
      final List<int> yaml = aab['base/assets/flutter_assets/shorebird.yaml']!;
      zip('/out/app.aab', aab);
      final String digest = verify('/out/app.aab', 'android').manifests.values.single;
      final record = <String>{digest};
      final String component = zip('/out/flutter_release.aar', <String, List<int>>{
        'assets/flutter_assets/shorebird.yaml': yaml,
      });
      final ShorebirdArtifactReport report = verify(
        component,
        'android',
        stage: ShorebirdArtifactStage.component,
        record: record,
      );
      expect(report.toJson()['distribution_verified'], isFalse);
      expect(report.distribution['reason'], 'host-engine-and-signature-pending');
      expect(report.policies.values.single.packageIdentity.android, <String>['a' * 64]);
      expect(
        () => verify(component, 'android', stage: ShorebirdArtifactStage.finalHost, record: record),
        refusedWith('artifact_unsupported'),
      );
      expect(
        () => verify(
          '/out/app.aab',
          'android',
          stage: ShorebirdArtifactStage.finalHost,
          record: record,
        ),
        refusedWith('distribution_pending'),
      );
      final String apk = zip('/out/host.apk', <String, List<int>>{
        'assets/flutter_assets/shorebird.yaml': yaml,
        'lib/arm64-v8a/libflutter.so': _elf(0xb7),
      });
      final String split = zip('/out/abi.apk', <String, List<int>>{
        'lib/armeabi-v7a/libflutter.so': armEngineFixture(salt: 5),
      });
      expect(
        () => verify(
          apk,
          'android',
          stage: ShorebirdArtifactStage.finalHost,
          record: record,
          splitApks: <String>[split],
          splitArches: <String>{'aarch64', 'arm'},
        ),
        refusedWith('distribution_unavailable'),
      );
      expect(
        () => verify(
          apk,
          'android',
          stage: ShorebirdArtifactStage.finalHost,
          record: record,
          splitApks: <String>[split],
          splitArches: <String>{'aarch64', 'arm'},
          distribution: (ShorebirdDistributionInput input) {
            expect(input.splitApks, <String>[split]);
            throw const ShorebirdArtifactVerificationException(
              'distribution_invalid',
              'Wrong signer',
            );
          },
        ),
        refusedWith('distribution_invalid'),
      );
      expect(
        verify(
          apk,
          'android',
          stage: ShorebirdArtifactStage.finalHost,
          record: record,
          splitArches: <String>{'aarch64'},
          distribution: (ShorebirdDistributionInput _) => <String, Object?>{'status': 'verified'},
        ).toJson()['distribution_verified'],
        isTrue,
      );
      zip(component, <String, List<int>>{'decoy/assets/flutter_assets/shorebird.yaml': yaml});
      expect(
        () => verify(component, 'android', record: record, stage: ShorebirdArtifactStage.component),
        refusedWith('artifact_no_config'),
      );
      zip(component, <String, List<int>>{
        'assets/flutter_assets/shorebird.yaml': <int>[...yaml, 0],
      });
      expect(
        () => verify(component, 'android', record: record, stage: ShorebirdArtifactStage.component),
        refusedWith('manifest_malformed'),
      );
    });

    test('rejects decoy loader candidates and duplicate ZIP members', () {
      final String path = zip('/out/decoy.aab', <String, List<int>>{
        ...aab,
        'other/lib/aarch64/libflutter.so': _elf(0xb7),
      });
      expect(() => verify(path, 'android'), refusedWith('artifact_ambiguous'));
      zip(path, <String, List<int>>{
        ...aab,
        'other/flutter_assets/shorebird.yaml': aab['base/assets/flutter_assets/shorebird.yaml']!,
      });
      expect(() => verify(path, 'android'), refusedWith('artifact_ambiguous'));
      zip(path, <String, List<int>>{
        ...aab,
        'assets/first.txt': <int>[1],
        'assets/other.txt': <int>[2],
      });
      final Uint8List bytes = fs.file(path).readAsBytesSync();
      final List<int> other = utf8.encode('assets/other.txt');
      final List<int> first = utf8.encode('assets/first.txt');
      for (var i = 0; i <= bytes.length - other.length; i++) {
        if (Iterable<int>.generate(other.length).every((int j) => bytes[i + j] == other[j])) {
          bytes.setRange(i, i + first.length, first);
        }
      }
      write(path, bytes);
      expect(() => verify(path, 'android'), refusedWith('artifact_ambiguous'));
    });

    test('a library Gradle packaged differently, or an extra ABI, is refused', () {
      zip('/out/stripped.aab', <String, List<int>>{
        ...aab,
        'base/lib/armeabi-v7a/libflutter.so': armEngineFixture(salt: 6),
      });
      expect(() => verify('/out/stripped.aab', 'android'), refusedWith('module_mismatch'));
      zip('/out/extra.aab', <String, List<int>>{
        ...aab,
        'base/lib/x86_64/libflutter.so': _elf(0x3e),
      });
      expect(() => verify('/out/extra.aab', 'android'), refusedWith('module_unbound'));
      zip('/out/mips.aab', <String, List<int>>{...aab, 'base/lib/mips/libflutter.so': _elf(8)});
      expect(() => verify('/out/mips.aab', 'android'), refusedWith('artifact_unsupported'));
    });
  });

  test('linked iOS publication binds the signed mode, scope and packaged App', () {
    const appId = '00000000-0000-4000-8000-000000000001';
    const version = '1.0.0+4';
    const prefix = 'Payload/Host.app/Frameworks';
    const assets = '$prefix/App.framework/flutter_assets';
    const name = '$assets/shorebird_release_scope_ios_aarch64.json';
    const ipa = '/out/Host.ipa';
    final Uint8List engine = machoEngineFixture();
    write(
      fs.path.join(
        artifacts.getArtifactPath(
          Artifact.flutterXcframework,
          platform: TargetPlatform.ios,
          mode: BuildMode.release,
        ),
        'ios-arm64/Flutter.framework/Flutter',
      ),
      engine,
    );
    final String yaml = signedYaml(
      TargetPlatform.ios,
      appId: appId,
      settings: 'aot_patch_runtime_mode: ios-aot-link\n',
      extra: const <String, String>{
        kShorebirdSelectionProtocolEnvVar: '3',
        'SHOREBIRD_AOT_PATCH_APP_BUILD_ID': version,
      },
    );
    expect(yaml, contains('aot_patch_runtime_mode: ios-aot-link'));
    expect(yaml, isNot(contains('aot_patch_base_snapshot_hash')));
    final String manifest = verifyShorebirdBuildManifest(
      yaml,
      expected(),
      platform: 'ios',
    ).manifestSha256;
    final app = Uint8List.fromList(<int>[10, 20, 30, 40]);
    final digest = sha256.convert(app.sublist(1)).toString();
    final scope = <String, Object?>{
      'app_id': appId,
      'release_version': version,
      'platform': 'ios',
      'arch': 'aarch64',
      'runtime_profile': 'ios-aot-link',
      'host_abi_hash': null,
      'base_artifact_hash': digest,
    };
    void package(Map<String, Object?> selected) {
      zip(ipa, <String, List<int>>{
        '$prefix/Flutter.framework/Flutter': engine,
        '$prefix/App.framework/App': app,
        '$assets/shorebird.yaml': utf8.encode(yaml),
        name: utf8.encode(jsonEncode(selected)),
      });
    }

    ShorebirdArtifactReport publish({bool supplement = true}) => verifyShorebirdReleaseArtifact(
      fileSystem: fs,
      artifactPath: ipa,
      platform: 'ios',
      expected: expected(),
      stage: ShorebirdArtifactStage.finalHost,
      recordManifests: <String>{manifest},
      verifyDistribution: (_) => const <String, Object?>{'status': 'verified'},
      measureLinkedAot: supplement
          ? (Uint8List image) {
              expect(image, app);
              return sha256.convert(image.sublist(1)).toString();
            }
          : null,
    );

    package(scope);
    expect(publish().publicationTargets.single['baseline_sha256'], digest);
    expect(publish().publicationTargets.single['scope'], scope);
    expect(() => publish(supplement: false), refusedWith('artifact_scope'));
    for (final change in <Map<String, Object?>>[
      <String, Object?>{'runtime_profile': 'interpreter-body'},
      <String, Object?>{'host_abi_hash': digest},
      <String, Object?>{'base_artifact_hash': sha256.convert(app).toString()},
      <String, Object?>{'release_version': 'other'},
    ]) {
      package(<String, Object?>{...scope, ...change});
      expect(() => publish(), refusedWith('artifact_scope'));
    }
  });

  test('requires each iOS host manifest at its recorded loader path', () {
    final String engine = fs.path.join(
      artifacts.getArtifactPath(
        Artifact.flutterXcframework,
        platform: TargetPlatform.ios,
        mode: BuildMode.release,
      ),
      'ios-arm64/Flutter.framework/Flutter',
    );
    final Uint8List image = machoEngineFixture();
    write(engine, image);
    final String app = signedYaml(TargetPlatform.ios);
    final String extension = signedYaml(TargetPlatform.ios, appId: 'extension');
    const path = 'Frameworks/App.framework/flutter_assets/shorebird.yaml';
    const extensionRoot = 'PlugIns/Widget.appex';
    const extensionPath = '$extensionRoot/$path';
    String digest(String policy) =>
        verifyShorebirdBuildManifest(policy, expected(), platform: 'ios').manifestSha256;
    final targets = <String, String>{path: digest(app), extensionPath: digest(extension)};
    write('/host.app/$path', utf8.encode(app));
    write('/host.app/Frameworks/Flutter.framework/Flutter', image);
    write('/host.app/$extensionRoot/Frameworks/Flutter.framework/Flutter', image);
    expect(() => verify('/host.app', 'ios', targets: targets), refusedWith('artifact_no_config'));
    write('/host.app/$extensionPath', utf8.encode(app));
    expect(
      () => verify('/host.app', 'ios', targets: targets),
      refusedWith('artifact_not_recorded'),
    );
    write('/host.app/$extensionPath', utf8.encode(extension));
    expect(verify('/host.app', 'ios', targets: targets).manifests, targets);
    const prefix = 'Payload/Host.app';
    final String ipa = zip('/out/Host.ipa', <String, List<int>>{
      '$prefix/$path': utf8.encode(app),
      '$prefix/$extensionPath': utf8.encode(extension),
      '$prefix/Frameworks/Flutter.framework/Flutter': image,
      '$prefix/$extensionRoot/Frameworks/Flutter.framework/Flutter': image,
    });
    expect(verify(ipa, 'ios', targets: targets).manifests, <String, String>{
      for (final MapEntry<String, String> target in targets.entries)
        '$prefix/${target.key}': target.value,
    });
  });

  testUsingContext('final-host snapshot isolates the original path before inspection', () {
    const original = '/out/app.apk';
    write(original, <int>[1, 2, 3]);
    expect(
      () => verifyShorebirdHostSnapshot(original, const <String>[], 'android', (
        String staged,
        List<String> splits,
      ) {
        expect(staged, isNot(original));
        expect(splits, isEmpty);
        write(original, <int>[4, 5, 6]);
        expect(fs.file(staged).readAsBytesSync(), <int>[1, 2, 3]);
        throw const ShorebirdArtifactVerificationException('verification_reached', 'snapshot');
      }),
      refusedWith('verification_reached'),
    );
  }, overrides: <Type, Generator>{FileSystem: () => fs, ProcessManager: FakeProcessManager.empty});

  testUsingContext(
    'protocol 3 reports only the baseline and policy from the verified snapshot',
    () async {
      const original = '/out/Host.apk';
      const app = '00000000-0000-4000-8000-000000000001';
      const version = '1.0.0+1';
      const yamlPath = 'assets/flutter_assets/shorebird.yaml';
      const scopePath = 'assets/flutter_assets/shorebird_release_scope_android_aarch64.json';
      const imagePath = 'lib/arm64-v8a/libapp.so';
      const enginePath = 'lib/arm64-v8a/libflutter.so';
      final Uint8List engine = _elf(0xb7);
      final Uint8List baseline = _elf(0xb7, salt: 1);
      final Uint8List replacement = _elf(0xb7, salt: 2);
      final String engineJar = zip('/android-engine.jar', <String, List<int>>{enginePath: engine});
      const input = '/private/selection.json';
      const originalImage = '/private/libapp.so';
      Map<String, Object?> scope(List<int> image) => <String, Object?>{
        'app_id': app,
        'release_version': version,
        'platform': 'android',
        'arch': 'aarch64',
        'base_artifact_hash': sha256.convert(image).toString(),
        'host_abi_hash': null,
        'runtime_profile': 'native-aot',
      };
      write(originalImage, baseline);
      write(
        input,
        utf8.encode(
          jsonEncode(<String, Object?>{
            'version': 1,
            'mode': 'sealed',
            'app_id': app,
            'release_version': version,
            'platform': 'android',
            'arches': <String>['aarch64'],
            'entries': <Object>[
              <String, Object?>{'scope': scope(baseline), 'original_baseline_path': originalImage},
            ],
          }),
        ),
      );
      final String yaml = await withEngineStrip(
        fs,
        () => signedYaml(
          TargetPlatform.android,
          appId: app,
          extra: <String, String>{
            kShorebirdSelectionProtocolEnvVar: '3',
            kShorebirdNativeSelectionManifest: input,
            kShorebirdAndroidEngineStripEnvVar: fixtureStripPath,
            kShorebirdAndroidEngineJarsEnvVar: jsonEncode(<String>[engineJar]),
            kShorebirdAndroidSigningCertEnvVar: 'a' * 64,
          },
        ),
      );
      void replaceOriginal(List<int> image) => zip(original, <String, List<int>>{
        yamlPath: utf8.encode(yaml),
        scopePath: utf8.encode(jsonEncode(scope(image))),
        enginePath: engine,
        imagePath: image,
      });

      replaceOriginal(baseline);
      final String manifest = verify(original, 'android').manifests.values.single;
      final ShorebirdArtifactReport verified = verifyShorebirdHostSnapshot(
        original,
        const <String>[],
        'android',
        (String staged, List<String> _) => verify(
          staged,
          'android',
          stage: ShorebirdArtifactStage.finalHost,
          record: <String>{manifest},
          distribution: (ShorebirdDistributionInput input) {
            expect(input.artifactPath, staged);
            replaceOriginal(replacement);
            expect(input.entries[imagePath]!(), baseline);
            return const <String, Object?>{'status': 'verified'};
          },
        ),
      );
      expect(verified.toJson()['publication_targets'], <Object>[
        <String, Object?>{
          'manifest_sha256': manifest,
          'compiled_yaml_sha256': sha256.convert(utf8.encode(yaml)).toString(),
          'scope': scope(baseline),
          'baseline_sha256': sha256.convert(baseline).toString(),
        },
      ]);
      expect(
        verify(
          original,
          'android',
          stage: ShorebirdArtifactStage.finalHost,
          record: <String>{manifest},
          distribution: (_) => const <String, Object?>{'status': 'verified'},
        ).publicationTargets.single['scope'],
        scope(replacement),
      );
    },
    overrides: <Type, Generator>{FileSystem: () => fs, ProcessManager: FakeProcessManager.empty},
  );

  testUsingContext(
    'refuses IPA names that alias on a case-insensitive filesystem',
    () {
      final String engine = fs.path.join(
        artifacts.getArtifactPath(
          Artifact.flutterXcframework,
          platform: TargetPlatform.ios,
          mode: BuildMode.release,
        ),
        'ios-arm64/Flutter.framework/Flutter',
      );
      final Uint8List image = machoEngineFixture();
      write(engine, image);
      final String policy = signedYaml(TargetPlatform.ios);
      final String digest = verifyShorebirdBuildManifest(
        policy,
        expected(),
        platform: 'ios',
      ).manifestSha256;
      final String archive = zip('/out/Host.ipa', <String, List<int>>{
        'Payload/Host.app/Frameworks/App.framework/flutter_assets/shorebird.yaml': utf8.encode(
          policy,
        ),
        'Payload/Host.app/Frameworks/Flutter.framework/Flutter': image,
        'Payload/Host.app/Resources/Theme.txt': <int>[1],
        'Payload/Host.app/Resources/theme.txt': <int>[2],
      });
      expect(
        () => verify(
          archive,
          'ios',
          stage: ShorebirdArtifactStage.finalHost,
          record: <String>{digest},
          distribution: verifyShorebirdDistribution,
        ),
        refusedWith('artifact_ambiguous'),
      );
    },
    overrides: <Type, Generator>{
      FileSystem: () => fs,
      ProcessManager: FakeProcessManager.empty,
      Platform: () => FakePlatform(operatingSystem: 'macos'),
    },
  );

  group('Windows Android signature verification', () {
    late FakeProcessManager processManager;
    const java = '/JDK & tools/bin/java.exe';
    const sdk = '/Android (SDK)';
    const tools = '$sdk/build-tools/35.0.1';
    const jar = '$tools/lib/apksigner.jar';
    const original = '/app directory & team/host %CI% & (qa)^.apk';
    const digest = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    setUp(() {
      processManager = FakeProcessManager.empty();
      write(java, <int>[1]);
      write(jar, <int>[1]);
      fs.directory('$sdk/platforms/android-35').createSync(recursive: true);
    });

    testUsingContext(
      'passes shell-sensitive staged APK names directly to java.exe',
      () async {
        final Uint8List engine = _elf(0xb7);
        final String engineJar = zip('/test-engine.jar', <String, List<int>>{
          'lib/arm64-v8a/libflutter.so': engine,
        });
        final String policy = await withEngineStrip(
          fs,
          () => signedYaml(
            TargetPlatform.android,
            extra: <String, String>{
              kShorebirdAndroidSigningCertEnvVar: digest,
              kShorebirdAndroidEngineStripEnvVar: fixtureStripPath,
              kShorebirdAndroidEngineJarsEnvVar: jsonEncode(<String>[engineJar]),
            },
          ),
        );
        zip(original, <String, List<int>>{
          'assets/flutter_assets/shorebird.yaml': utf8.encode(policy),
          'lib/arm64-v8a/libflutter.so': engine,
        });
        final String manifest = verify(original, 'android').manifests.values.single;
        final ShorebirdArtifactReport report = verifyShorebirdHostSnapshot(
          original,
          const <String>[],
          'android',
          (String snapshot, List<String> _) {
            expect(fs.path.basename(snapshot), fs.path.basename(original));
            processManager.addCommands(<FakeCommand>[
              FakeCommand(
                command: <String>['$tools/aapt.exe', 'dump', 'badging', snapshot],
                stdout:
                    "package: name='com.example.app' versionCode='9'\r\n"
                    "sdkVersion:'33'\r\n",
              ),
              for (final int? api in <int?>[null, 33])
                FakeCommand(
                  command: <String>[
                    java,
                    '-jar',
                    jar,
                    'verify',
                    '--print-certs',
                    if (api != null) ...<String>[
                      '--min-sdk-version',
                      '$api',
                      '--max-sdk-version',
                      '$api',
                    ],
                    snapshot,
                  ],
                  environment: const <String, String>{'SystemRoot': '/system'},
                  stdout: 'Signer #1 certificate SHA-256 digest: $digest\r\n',
                ),
            ]);
            return verify(
              snapshot,
              'android',
              stage: ShorebirdArtifactStage.finalHost,
              record: <String>{manifest},
              distribution: (ShorebirdDistributionInput input) => verifyShorebirdDistribution(
                input,
                windowsSystemDirectory: () => '/system/System32',
              ),
            );
          },
        );
        expect(report.distribution['signer_sha256'], const <String>[digest]);
        expect(processManager.hasRemainingExpectations, isFalse);
      },
      overrides: <Type, Generator>{
        AndroidSdk: () => AndroidSdk(fs.directory(sdk), fileSystem: fs),
        FileSystem: () => fs,
        Java: () => FakeJava(binary: java),
        Platform: () => FakePlatform(operatingSystem: 'windows'),
        ProcessManager: () => processManager,
      },
    );
  });

  group('macOS team verification', () {
    late FakeProcessManager processManager;
    late String digest;
    const bundle = '/dist/Host.app';
    const team = 'ABCDE12345';
    const app = '$bundle/Contents/Frameworks/App.framework';
    const flutter = '$bundle/Contents/Frameworks/FlutterMacOS.framework';
    const requirement =
        '-R=anchor apple generic and (certificate leaf[subject.OU] = "$team" or '
        'certificate leaf[field.1.2.840.113635.100.6.1.9] exists)';
    final plist = FakePlistParser(const <String, Object>{
      'CFBundleExecutable': 'FlutterMacOS',
      'CFBundleIdentifier': 'io.flutter.flutter.app',
    });

    setUp(() {
      processManager = FakeProcessManager.empty();
      final Uint8List image = machoEngineFixture();
      final String engine = fs.path.join(
        artifacts.getArtifactPath(
          Artifact.flutterMacOSXcframework,
          platform: TargetPlatform.darwin,
          mode: BuildMode.release,
        ),
        'macos-arm64/FlutterMacOS.framework/Versions/A/FlutterMacOS',
      );
      write(engine, image);
      final String policy = signedYaml(
        TargetPlatform.darwin,
        extra: const <String, String>{kShorebirdAppleTeamIdsEnvVar: team},
      );
      write('$app/Versions/A/Resources/flutter_assets/shorebird.yaml', utf8.encode(policy));
      write('$flutter/Versions/A/FlutterMacOS', image);
      // The outer app is universal even though this fixture has a single engine slice.
      final fat = Uint8List(0x1800);
      final header = ByteData.sublistView(fat);
      header
        ..setUint32(0, 0xcafebabe)
        ..setUint32(4, 2);
      final x64 = Uint8List.fromList(image);
      _put32(x64, 4, 0x01000007);
      for (final (int entry, int cpu, int offset, Uint8List bytes) in <(int, int, int, Uint8List)>[
        (8, 0x0100000c, 0x1000, image),
        (28, 0x01000007, 0x1400, x64),
      ]) {
        header
          ..setUint32(entry, cpu)
          ..setUint32(entry + 8, offset)
          ..setUint32(entry + 12, bytes.length);
        fat.setRange(offset, offset + bytes.length, bytes);
      }
      write('$bundle/Contents/MacOS/FlutterMacOS', fat);
      fs.link('$app/Resources').createSync('Versions/A/Resources');
      fs.link('$flutter/FlutterMacOS').createSync('Versions/A/FlutterMacOS');
      digest = verify(bundle, 'macos').manifests.values.single;
    });

    for (final (String name, String teamOnX64, int? requirementExit) in <(String, String, int?)>[
      ('verified Apple branch with the sealed team', team, 0),
      ('wrong sealed team on another architecture', 'ABCDE12346', null),
      ('missing sealed team on another architecture', 'not set', null),
      ('ambiguous sealed team output', '$team\nTeamIdentifier=not set', null),
      ('no valid Apple certificate branch', team, 1),
    ]) {
      testUsingContext(
        name,
        () {
          processManager.addCommands(<FakeCommand>[
            const FakeCommand(
              command: <String>[
                '/usr/bin/codesign',
                '--verify',
                '--deep',
                '--strict',
                '--all-architectures',
                bundle,
              ],
            ),
            const FakeCommand(
              command: <String>[
                '/usr/bin/codesign',
                '-d',
                '-vv',
                '--architecture',
                'arm64',
                bundle,
              ],
              stderr: 'TeamIdentifier=$team\n',
            ),
            FakeCommand(
              command: const <String>[
                '/usr/bin/codesign',
                '-d',
                '-vv',
                '--architecture',
                'x86_64',
                bundle,
              ],
              stderr: 'TeamIdentifier=$teamOnX64\n',
            ),
            if (requirementExit != null)
              FakeCommand(
                command: const <String>[
                  '/usr/bin/codesign',
                  '--verify',
                  '--strict',
                  '--all-architectures',
                  requirement,
                  bundle,
                ],
                exitCode: requirementExit,
              ),
          ]);
          ShorebirdArtifactReport verifyApp() => verify(
            bundle,
            'macos',
            stage: ShorebirdArtifactStage.finalHost,
            record: <String>{digest},
            distribution: verifyShorebirdDistribution,
          );
          if (requirementExit == 0) {
            expect(verifyApp().distribution['team_id'], team);
          } else {
            expect(verifyApp, refusedWith('distribution_invalid'));
          }
          expect(processManager.hasRemainingExpectations, isFalse);
        },
        overrides: <Type, Generator>{
          FileSystem: () => fs,
          Platform: () => FakePlatform(operatingSystem: 'macos'),
          PlistParser: () => plist,
          ProcessManager: () => processManager,
        },
      );
    }
  });

  group('Windows native verifier', () {
    late FakeProcessManager processManager;
    setUp(() => processManager = FakeProcessManager.empty());

    Matcher verifyWindows(String observed) {
      const executable = '/system/System32/WindowsPowerShell/v1.0/powershell.exe';
      processManager.addCommand(
        FakeCommand(
          command: <Pattern>[
            executable,
            '-NoLogo',
            '-NoProfile',
            '-NonInteractive',
            '-Command',
            RegExp('Get-AuthenticodeSignature'),
          ],
          environment: const <String, String>{
            'SHOREBIRD_VERIFY_DLL': '/win/flutter_windows.dll',
            'SystemRoot': '/system',
            'PSModulePath': '/system/System32/WindowsPowerShell/v1.0/Modules',
          },
          stdout: observed,
        ),
      );
      final Uint8List image = peEngineFixture();
      write(
        fs.path.join(
          artifacts.getArtifactPath(
            Artifact.windowsDesktopPath,
            platform: TargetPlatform.windows_arm64,
            mode: BuildMode.release,
          ),
          'flutter_windows.dll',
        ),
        image,
      );
      final String yaml = signedYaml(
        TargetPlatform.windows_arm64,
        extra: <String, String>{kShorebirdWindowsSigningCertEnvVar: 'a' * 64},
      );
      write('/win/data/flutter_assets/shorebird.yaml', utf8.encode(yaml));
      write('/win/flutter_windows.dll', image);
      return refusedWith('distribution_invalid');
    }

    testUsingContext(
      'refuses a valid signature made by a different certificate',
      () {
        final Matcher wrongSigner = verifyWindows('b' * 64);
        final String digest = verify('/win', 'windows').manifests.values.single;
        expect(
          () => verify(
            '/win',
            'windows',
            stage: ShorebirdArtifactStage.finalHost,
            record: <String>{digest},
            distribution: (ShorebirdDistributionInput input) => verifyShorebirdDistribution(
              input,
              windowsSystemDirectory: () => '/system/System32',
            ),
          ),
          wrongSigner,
        );
        expect(processManager.hasRemainingExpectations, isFalse);
      },
      overrides: <Type, Generator>{
        FileSystem: () => fs,
        Platform: () => FakePlatform(
          operatingSystem: 'windows',
          environment: const <String, String>{'SystemRoot': '/forged'},
        ),
        ProcessManager: () => processManager,
      },
    );
  });

  test('re-verification accepts valid update_service_spki_pins and refuses tampered pins', () {
    const pinA = 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
    const pinB = 'sha256/AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=';
    final Uint8List image = _elf(0x3e);
    write(
      fs.path.join(
        artifacts.getArtifactPath(
          Artifact.linuxDesktopPath,
          platform: TargetPlatform.linux_x64,
          mode: BuildMode.release,
        ),
        'libflutter_linux_gtk.so',
      ),
      image,
    );
    final String baselinePath = '/spki-baseline.so';
    final Uint8List baseline = _elf(0x3e, salt: 1);
    write(baselinePath, baseline);
    final String selectionFile = '/spki-selection.json';
    const appId = '00000000-0000-4000-8000-000000000001';
    write(
      selectionFile,
      utf8.encode(
        jsonEncode(<String, Object?>{
          'version': 1,
          'mode': 'sealed',
          'app_id': appId,
          'release_version': '1.0.0+1',
          'platform': 'linux',
          'arches': <String>['x86_64'],
          'entries': <Object?>[
            <String, Object?>{
              'scope': <String, Object?>{
                'app_id': appId,
                'release_version': '1.0.0+1',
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
      ),
    );
    fs.file('/build/shorebird.yaml')
      ..createSync(recursive: true)
      ..writeAsStringSync(
        'app_id: $appId\n'
        'base_url: https://updates.example.com\n'
        'selection_protocol: 3\n'
        'aot_patch_app_build_id: 1.0.0+1\n'
        'patch_verification: strict\n'
        'patch_response_verification: required\n'
        'update_service_spki_pins: $pinA,$pinB\n',
      );
    updateShorebirdYaml(
      null,
      '/build/shorebird.yaml',
      environment: env(<String, String>{
        kShorebirdSelectionProtocolEnvVar: '3',
        kShorebirdNativeSelectionManifest: selectionFile,
      })..remove(kShorebirdPublicKeyEnvVar),
      fileSystem: fs,
      targetPlatform: TargetPlatform.linux_x64,
      buildMode: BuildMode.release,
      artifacts: artifacts,
      clock: () => DateTime.utc(2027, 3),
    );
    final String yaml = fs.file('/build/shorebird.yaml').readAsStringSync();
    write('/linux-spki/data/flutter_assets/shorebird.yaml', utf8.encode(yaml));
    write('/linux-spki/lib/libflutter_linux_gtk.so', image);
    final ShorebirdArtifactReport report = verify('/linux-spki', 'linux');
    expect(report.manifests, hasLength(1));

    // Tampering update_service_spki_pins post-signing is refused by config_digest_mismatch.
    write(
      '/linux-spki/data/flutter_assets/shorebird.yaml',
      utf8.encode(yaml.replaceFirst(pinB, 'sha256/AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=')),
    );
    expect(() => verify('/linux-spki', 'linux'), refusedWith('config_digest_mismatch'));
  });

  test('re-verification is only for hardened toolchains', () {
    expect(
      () => ShorebirdExpectedPolicy.fromEnvironment(const <String, String>{}),
      throwsFormatException,
    );
    expect(
      () => ShorebirdExpectedPolicy.fromEnvironment(const <String, String>{
        'SHOREBIRD_SECURITY_PROFILE': 'hardened',
      }),
      throwsFormatException,
    );
  });
}
