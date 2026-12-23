// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';
import 'dart:math' show Random;
import 'dart:typed_data';

import 'package:flutter_tools/src/shorebird/shorebird_build_manifest.dart';
import 'package:flutter_tools/src/shorebird/shorebird_release_trust.dart';
import 'package:flutter_tools/src/shorebird/shorebird_update_service_trust.dart';
import 'package:test/test.dart';
import 'package:yaml/yaml.dart';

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
      final DateTime now = DateTime.utc(2030);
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
            final String value = String.fromCharCodes(
              List<int>.generate(len, (_) => alphabet.codeUnitAt(rng.nextInt(alphabet.length))),
            );
            yaml = '${base}update_service_spki_pins: $value\n';
          case 1:
            // Oversized SPKI pin list (> 8 pins or > 512 bytes).
            final List<String> pins = List<String>.generate(
              9 + (i % 6),
              (int k) => 'sha256/${base64.encode(List<int>.filled(32, k + 1))}',
            );
            yaml = '${base}update_service_spki_pins: ${pins.join(',')}\n';
          case 2:
            // Non-canonical base64 padding bits in second pin: the 43rd base64
            // char encodes 4 data bits + 2 unused zero bits, so 'B' (0b000001)
            // always has a non-zero unused bit and is never canonical.
            final List<int> bytes = List<int>.generate(32, (_) => rng.nextInt(256));
            final String b64 = base64.encode(bytes);
            final String badB64 = '${b64.substring(0, 42)}B=';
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
        for (final void Function() fn in <void Function()>[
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
  });
}
