// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';
import 'dart:math' show Random;
import 'dart:typed_data';

import 'package:archive/archive.dart' show Archive, ArchiveFile, ZipEncoder;
import 'package:crypto/crypto.dart' show sha256;
import 'package:file/memory.dart';
import 'package:flutter_tools/src/shorebird/shorebird_build_manifest.dart';
import 'package:flutter_tools/src/shorebird/shorebird_ed25519.dart';
import 'package:flutter_tools/src/shorebird/shorebird_release_artifact.dart';
import 'package:flutter_tools/src/shorebird/shorebird_release_trust.dart';
import 'package:flutter_tools/src/shorebird/shorebird_update_service_trust.dart';
import 'package:test/test.dart';
import 'package:yaml/yaml.dart';

import 'shorebird_engine_fixtures.dart';
import 'shorebird_release_trust_fixtures.dart' as release_trust;

void main() {
  group('P3/P4/P5 flutter_tools boundary fuzzing', () {
    test('200 adversarial release-trust bundles fail cleanly with ShorebirdReleaseTrustException', () {
      final rng = Random(0x5b07f001);
      final List<int> pinnedRoot = utf8.encode(release_trust.operatorRoot);
      final List<int> validBundle = utf8.encode(release_trust.operatorBundle());

      // Baseline sanity check.
      final ShorebirdReleaseTrust baseline = verifyShorebirdReleaseTrust(
        validBundle,
        pinnedRoot: pinnedRoot,
      );
      expect(baseline.rootVersion, 1);

      for (var i = 0; i < 200; i++) {
        late List<int> mutated;
        switch (i % 4) {
          case 0:
            // Truncation.
            mutated = validBundle.sublist(0, rng.nextInt(validBundle.length));
          case 1:
            // Random byte flips across the signed bundle (payload/signatures/JSON).
            mutated = List<int>.from(validBundle);
            final int flips = 1 + rng.nextInt(4);
            for (var f = 0; f < flips; f++) {
              mutated[rng.nextInt(mutated.length)] ^= 1 + rng.nextInt(255);
            }
          case 2:
            // Duplicate JSON keys or oversized input.
            if (i % 8 == 2) {
              mutated = List<int>.filled(kShorebirdReleaseTrustMaxBytes + 1 + (i % 32), 0x20);
            } else {
              mutated = utf8.encode(
                '{"schema":"open-shorebird.release-trust","schema":"open-shorebird.release-trust",'
                '"contract_version":2,"root_chain":[],"delegations":{}}',
              );
            }
          default:
            // Pure random bytes (including invalid UTF-8).
            mutated = List<int>.generate(1 + rng.nextInt(192), (_) => rng.nextInt(256));
        }
        expect(
          () => verifyShorebirdReleaseTrust(mutated, pinnedRoot: pinnedRoot),
          throwsA(isA<ShorebirdReleaseTrustException>()),
          reason: 'release trust fuzz case $i',
        );
      }
    });

    test('200 adversarial update_service_spki_pins & YAML trust inputs fail cleanly', () {
      final rng = Random(0x5b07f002);
      const pinA = 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
      const pinB = 'sha256/AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=';
      final now = DateTime.utc(2030);
      const base =
          'app_id: app\n'
          'base_url: https://updates.example.com\n'
          'security_profile: hardened-diversified\n'
          'selection_protocol: 3\n'
          'security_development_exceptions: false\n';

      // Baseline sanity check.
      const validYaml = '${base}update_service_spki_pins: $pinA,$pinB\n';
      verifyShorebirdSignedUpdateServiceTrust(loadYaml(validYaml) as YamlMap, validYaml, now);

      const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=,: "\'\t';
      for (var i = 0; i < 200; i++) {
        late String yaml;
        switch (i % 5) {
          case 0:
            // Random garbage scalar for update_service_spki_pins.
            final int len = 1 + rng.nextInt(120);
            final value = String.fromCharCodes(
              List<int>.generate(len, (_) => alphabet.codeUnitAt(rng.nextInt(alphabet.length))),
            );
            yaml = '${base}update_service_spki_pins: $value\n';
          case 1:
            // Oversized SPKI pin list (> 8 pins or > 512 bytes).
            final pins = List<String>.generate(
              9 + (i % 6),
              (int k) => 'sha256/${base64.encode(List<int>.filled(32, k + 1))}',
            );
            yaml = '${base}update_service_spki_pins: ${pins.join(',')}\n';
          case 2:
            // Non-canonical base64 padding bits in second pin: the 43rd base64
            // char encodes 4 data bits + 2 unused zero bits, so 'B' (0b000001)
            // always has a non-zero unused bit and is never canonical.
            final bytes = List<int>.generate(32, (_) => rng.nextInt(256));
            final String b64 = base64.encode(bytes);
            final badB64 = '${b64.substring(0, 42)}B=';
            yaml = '${base}update_service_spki_pins: $pinA,sha256/$badB64\n';
          case 3:
            // Corrupt base_url with SPKI pins present.
            const badUrls = <String>[
              'http://updates.example.com',
              'https://user@updates.example.com',
              'https://updates.example.com:443',
              'https://updates.example.com/?q=1',
              'https://updates.example.com/#frag',
              'https://updates.example.com/../escape',
              'https://[0:0:0:0:0:0:0:1]/',
              'https://updates.0x/',
            ];
            yaml =
                'app_id: app\n'
                'base_url: ${badUrls[i % badUrls.length]}\n'
                'security_profile: hardened\n'
                'selection_protocol: 3\n'
                'security_development_exceptions: false\n'
                'update_service_spki_pins: $pinA,$pinB\n';
          default:
            // Invalid base64 or truncated DER for update_service_ca_der.
            final String badCa = base64.encode(
              List<int>.generate(1 + rng.nextInt(96), (_) => rng.nextInt(256)),
            );
            yaml = '${base}update_service_ca_der: $badCa\n';
        }
        try {
          final Object? parsed = loadYaml(yaml);
          if (parsed is YamlMap) {
            expect(
              () => verifyShorebirdSignedUpdateServiceTrust(parsed, yaml, now),
              throwsFormatException,
              reason: 'spki/yaml fuzz case $i: $yaml',
            );
          }
        } on YamlException {
          // Malformed YAML syntax rejected cleanly.
        }
      }
    });

    test('200 adversarial ELF, Mach-O, fat Mach-O, and PE headers never crash module measurement', () {
      final rng = Random(0x5b07f003);
      final prefixes = <List<int>>[
        <int>[0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], // ELF64 LE
        <int>[0x7f, 0x45, 0x4c, 0x46, 1, 1, 1], // ELF32 LE
        <int>[0xcf, 0xfa, 0xed, 0xfe], // Mach-O 64 LE
        <int>[0xca, 0xfe, 0xba, 0xbe], // Fat Mach-O 32 BE
        <int>[0xca, 0xfe, 0xba, 0xbf], // Fat Mach-O 64 BE
        <int>[0x4d, 0x5a], // PE MZ
      ];

      for (var i = 0; i < 200; i++) {
        final List<int> prefix = prefixes[i % prefixes.length];
        final int totalLen = rng.nextInt(256);
        final image = Uint8List(totalLen);
        for (var j = 0; j < totalLen; j++) {
          image[j] = j < prefix.length ? prefix[j] : rng.nextInt(256);
        }
        for (final fn in <void Function()>[
          () => measureShorebirdModuleImage(image),
          () => measureShorebirdMachOArchitectures(image),
          () => shorebirdIsIosDeviceEngine(image),
          () => shorebirdEngineHeaderArch('linux', image),
          () => shorebirdEngineHeaderArch('windows', image),
        ]) {
          try {
            fn();
          } on FormatException {
            // Expected structured parser rejection.
          }
        }
      }
    });

    test('ELF64 bit-63 p_filesz and Mach-O truncated sizeofcmds fail closed', () {
      // Build an ELF64 with one valid R-X segment and a second R-X segment whose
      // p_filesz has bit 63 set (negative signed 64-bit int in Dart).
      final elf = Uint8List(0x400);
      elf.setRange(0, 7, <int>[0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
      final bd = ByteData.sublistView(elf);
      bd
        ..setUint16(0x10, 3, Endian.little)
        ..setUint16(0x12, 0x3e, Endian.little)
        ..setUint64(0x20, 0x40, Endian.little)
        ..setUint16(0x36, 56, Endian.little)
        ..setUint16(0x38, 2, Endian.little)
        // Valid PT_LOAD #0
        ..setUint32(0x40, 1, Endian.little)
        ..setUint32(0x44, 5, Endian.little)
        ..setUint64(0x48, 0x100, Endian.little)
        ..setUint64(0x50, 0x1100, Endian.little)
        ..setUint64(0x60, 0x80, Endian.little)
        // Malicious PT_LOAD #1 with p_filesz = 0x8000000000000000
        ..setUint32(0x40 + 56, 1, Endian.little)
        ..setUint32(0x44 + 56, 5, Endian.little)
        ..setUint64(0x48 + 56, 0x200, Endian.little)
        ..setUint64(0x50 + 56, 0x2200, Endian.little)
        ..setUint64(0x60 + 56, 0x8000000000000000, Endian.little);
      expect(() => measureShorebirdModuleImage(elf), throwsFormatException);

      // Mach-O with a valid LC_BUILD_VERSION followed by a truncated sizeofcmds > image.length.
      final Uint8List macho = machoEngineFixture();
      final mhd = ByteData.sublistView(macho);
      final int origSize = mhd.getUint32(20, Endian.little);
      final int offset = 32 + origSize;
      mhd
        ..setUint32(16, 3, Endian.little)
        ..setUint32(20, origSize + 24, Endian.little)
        ..setUint32(offset, 0x32, Endian.little) // LC_BUILD_VERSION
        ..setUint32(offset + 4, 24, Endian.little)
        ..setUint32(offset + 8, 2, Endian.little); // PLATFORM_IOS
      expect(shorebirdIsIosDeviceEngine(macho), isTrue);
      // Inflate sizeofcmds past image length: must return false.
      mhd.setUint32(20, macho.length + 100, Endian.little);
      expect(shorebirdIsIosDeviceEngine(macho), isFalse);
    });

    test('ZIP parser rejects CD/LFH mismatch, macOS symlinks, path collisions, and corrupt ZIPs', () {
      final fs = MemoryFileSystem.test();
      const toolchainId =
          'sha256:70229e407e5311401aa3251418eff106467a750ccfcb7e8fe7b61c4442700040';
      final expected = ShorebirdExpectedPolicy(
        securityProfile: 'hardened',
        toolchainId: toolchainId,
        pinnedRoot: utf8.encode(release_trust.operatorRoot),
      );

      Matcher refused(String code) => throwsA(
        isA<ShorebirdArtifactVerificationException>().having(
          (ShorebirdArtifactVerificationException e) => e.code,
          'code',
          code,
        ),
      );

      // 1. Corrupt non-ZIP bytes fail cleanly with artifact_ambiguous.
      fs.file('/bad.apk')
        ..createSync()
        ..writeAsBytesSync(utf8.encode('not-a-zip'));
      expect(
        () => verifyShorebirdReleaseArtifact(
          fileSystem: fs,
          artifactPath: '/bad.apk',
          platform: 'android',
          expected: expected,
        ),
        refused('artifact_ambiguous'),
      );

      // 2. Central Directory vs Local File Header filename mismatch.
      final archive = Archive()..addFile(ArchiveFile('aaaa.txt', 2, <int>[1, 2]));
      final List<int> zipBytes = ZipEncoder().encode(archive)!;
      final patched = Uint8List.fromList(zipBytes);
      // Local file header filename is at offset 30 ("aaaa.txt"); change first byte to 'b' -> "baaa.txt"
      // while leaving Central Directory filename as "aaaa.txt".
      expect(ascii.decode(patched.sublist(30, 38)), 'aaaa.txt');
      patched[30] = 0x62; // 'b'
      fs.file('/cd_lfh_mismatch.apk')
        ..createSync()
        ..writeAsBytesSync(patched);
      expect(
        () => verifyShorebirdReleaseArtifact(
          fileSystem: fs,
          artifactPath: '/cd_lfh_mismatch.apk',
          platform: 'android',
          expected: expected,
        ),
        refused('artifact_ambiguous'),
      );

      // 3. macOS-created ZIP symlink (versionMadeBy OS = 19, externalFileAttributes mode = 0120777).
      final macSymlinkZip = Uint8List.fromList(zipBytes);
      // Locate Central Directory header signature PK\x01\x02.
      var cd = -1;
      for (var i = 0; i <= macSymlinkZip.length - 4; i++) {
        if (macSymlinkZip[i] == 0x50 &&
            macSymlinkZip[i + 1] == 0x4b &&
            macSymlinkZip[i + 2] == 0x01 &&
            macSymlinkZip[i + 3] == 0x02) {
          cd = i;
          break;
        }
      }
      expect(cd, greaterThan(0));
      final cdView = ByteData.sublistView(macSymlinkZip);
      cdView
        ..setUint16(cd + 4, (19 << 8) | 20, Endian.little) // macOS (19)
        ..setUint32(cd + 38, 0xa1ff << 16, Endian.little); // S_IFLNK | 0777
      fs.file('/mac_symlink.ipa')
        ..createSync()
        ..writeAsBytesSync(macSymlinkZip);
      expect(
        () => verifyShorebirdReleaseArtifact(
          fileSystem: fs,
          artifactPath: '/mac_symlink.ipa',
          platform: 'ios',
          expected: expected,
        ),
        refused('artifact_ambiguous'),
      );

      // 4. File-vs-parent-directory collision ("a/b" as file + "a/b/c" as file).
      final colliding = Archive()
        ..addFile(ArchiveFile('a/b', 1, <int>[1]))
        ..addFile(ArchiveFile('a/b/c', 1, <int>[2]));
      fs.file('/collide.apk')
        ..createSync()
        ..writeAsBytesSync(ZipEncoder().encode(colliding)!);
      expect(
        () => verifyShorebirdReleaseArtifact(
          fileSystem: fs,
          artifactPath: '/collide.apk',
          platform: 'android',
          expected: expected,
        ),
        refused('artifact_ambiguous'),
      );

      // 5. Android engine JAR rejects CD/LFH mismatch and macOS symlink too.
      fs.file('/llvm-strip').createSync();
      expect(
        () => shorebirdAndroidEngineModuleMeasurements(
          jsonEncode(<String>['/cd_lfh_mismatch.apk']),
          fs,
          strip: '/llvm-strip',
        ),
        throwsFormatException,
      );
      expect(
        () => shorebirdAndroidEngineModuleMeasurements(
          jsonEncode(<String>['/mac_symlink.ipa']),
          fs,
          strip: '/llvm-strip',
        ),
        throwsFormatException,
      );
    });

    test('verifyShorebirdBuildManifest enforces update_service_spki_pins and rejects nested manifest key', () {
      const toolchainId =
          'sha256:70229e407e5311401aa3251418eff106467a750ccfcb7e8fe7b61c4442700040';
      const pinA = 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
      const pinB = 'sha256/AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=';
      final ShorebirdReleaseTrust trust = verifyShorebirdReleaseTrust(
        utf8.encode(release_trust.operatorBundle()),
        pinnedRoot: utf8.encode(release_trust.operatorRoot),
      );
      final expected = ShorebirdExpectedPolicy(
        securityProfile: 'hardened',
        toolchainId: toolchainId,
        pinnedRoot: utf8.encode(release_trust.operatorRoot),
      );
      final String moduleDigest = measureShorebirdModuleImage(armEngineFixture());

      String signYaml(String prefix) {
        final String manifestJson = shorebirdCanonicalJson(<String, Object?>{
          'schema': 'open-shorebird.build-manifest',
          'contract_version': 2,
          'security_profile': 'hardened',
          'toolchain_id': toolchainId,
          'development_exceptions': false,
          'signer_key_id': release_trust.keyId(release_trust.manifestSeed),
          'delegations_sha256': trust.delegationsSha256,
          'config_sha256': sha256.convert(utf8.encode(prefix)).toString(),
          'modules': <Object>[
            <String, String>{'platform': 'linux', 'arch': 'x86_64', 'measurement': moduleDigest},
          ],
          'package_identity': <String, Object?>{
            'android_signing_cert_sha256': <Object?>[],
            'apple_team_ids': <Object?>[],
          },
        });
        final List<int> manifestBytes = utf8.encode(manifestJson);
        final List<int> sig = ed25519Sign(
          release_trust.manifestSeed,
          utf8.encode(
            '$kShorebirdBuildManifestSignatureDomain${sha256.convert(manifestBytes)}',
          ),
        );
        String b64u(List<int> b) => base64Url.encode(b).replaceAll('=', '');
        return '$prefix$kShorebirdBuildManifestKey: '
            'v2.${b64u(manifestBytes)}.${b64u(sig)}.${b64u(utf8.encode(trust.compactBundle))}\n';
      }

      const validPrefix =
          'app_id: app\n'
          'base_url: https://updates.example.com\n'
          'security_profile: hardened\n'
          'security_contract_version: 2\n'
          'toolchain_id: $toolchainId\n'
          'security_development_exceptions: false\n'
          'selection_protocol: 3\n'
          'aot_patch_app_build_id: 1.0.0+1\n'
          'patch_verification: strict\n'
          'patch_response_verification: required\n'
          'deployment_trust: linux-protected-deployment\n';

      // Valid v3 production YAML with update_service_spki_pins succeeds.
      expect(
        verifyShorebirdBuildManifest(
          signYaml('${validPrefix}update_service_spki_pins: $pinA,$pinB\n'),
          expected,
          platform: 'linux',
        ).appId,
        'app',
      );

      // Invalid SPKI pins (single pin) or non-canonical base_url with SPKI pins fails.
      final badPortPrefix =
          '${validPrefix.replaceFirst('https://updates.example.com', 'https://updates.example.com:443')}'
          'update_service_spki_pins: $pinA,$pinB\n';
      for (final badPrefix in <String>[
        '${validPrefix}update_service_spki_pins: $pinA\n',
        badPortPrefix,
      ]) {
        expect(
          () => verifyShorebirdBuildManifest(signYaml(badPrefix), expected, platform: 'linux'),
          throwsA(
            isA<ShorebirdArtifactVerificationException>().having(
              (ShorebirdArtifactVerificationException e) => e.code,
              'code',
              'manifest_policy_mismatch',
            ),
          ),
        );
      }

      // Nested shorebird_build_manifest key inside YAML fails with manifest_malformed.
      expect(
        () => verifyShorebirdBuildManifest(
          signYaml('${validPrefix}nested:\n  shorebird_build_manifest: decoy\n'),
          expected,
          platform: 'linux',
        ),
        throwsA(
          isA<ShorebirdArtifactVerificationException>().having(
            (ShorebirdArtifactVerificationException e) => e.code,
            'code',
            'manifest_malformed',
          ),
        ),
      );
    });
  });
}
