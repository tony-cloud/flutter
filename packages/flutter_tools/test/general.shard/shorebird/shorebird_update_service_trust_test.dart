// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter_tools/src/shorebird/shorebird_update_service_trust.dart';
import 'package:test/test.dart';
import 'package:yaml/yaml.dart';

const _fixture = 'test/general.shard/shorebird/fixtures/first-party-tls';
const _digest = '2ba26538b3675cca7fa83b71b8cd0b482e96732b94b3865119f894d5648c89d0';

String read(String path) => File('$_fixture/$path').readAsStringSync();

void main() {
  test('refuses an ambiguous host with an empty hexadecimal suffix', () {
    expect(() => validateShorebirdPrivateUpdateBase('https://updates.0x'), throwsFormatException);
  });

  final manifest = jsonDecode(read('manifest.json')) as Map<String, Object?>;
  final files = manifest['files_sha256']! as Map<String, Object?>;
  final List<Map<String, Object?>> cases = (manifest['cases']! as List<Object?>)
      .cast<Map<String, Object?>>();
  test('CA and YAML inputs match the frozen first-party TLS vectors', () {
    expect(sha256.convert(utf8.encode(read('manifest.json'))).toString(), _digest);
    for (final MapEntry(:key, :value) in files.entries) {
      if (key.startsWith('ca-values/') || key.startsWith('yaml/')) {
        expect(sha256.convert(utf8.encode(read(key))).toString(), value, reason: key);
      }
    }
  });

  for (final item in cases) {
    final operation = item['operation']! as String;
    if (!const {'ca', 'yaml', 'origin'}.contains(operation)) {
      continue;
    }
    final inputs = item['inputs']! as Map<String, Object?>;
    final DateTime time = DateTime.parse((inputs['now'] ?? manifest['validation_time'])! as String);
    final accepted = item['expected'] == 'accept';
    test(item['id']! as String, () {
      switch (operation) {
        case 'ca':
          expect(
            () => verifyShorebirdUpdateServiceCertificate(
              read(inputs['value_file']! as String),
              time,
            ),
            accepted ? returnsNormally : throwsFormatException,
          );
        case 'yaml':
          final String yaml = read(inputs['yaml_file']! as String);
          expect(
            () => verifyShorebirdSignedUpdateServiceTrust(loadYaml(yaml) as YamlMap, yaml, time),
            accepted
                ? returnsNormally
                : throwsA(anyOf(isA<FormatException>(), isA<YamlException>())),
          );
        case 'origin':
          Uri validate() => validateShorebirdPrivateUpdateBase(inputs['base_url']);
          if (!accepted) {
            expect(validate, throwsFormatException);
            return;
          }
          final Uri uri = validate();
          expect(uri.origin, inputs['origin']);
          expect(uri.path.replaceFirst(RegExp(r'/$'), ''), inputs['prefix']);
      }
    });
  }

  group('update_service_spki_pins', () {
    const pinA = 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
    const pinB = 'sha256/AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=';
    final DateTime time = DateTime.utc(2030);

    test('accepts 2..8 unique canonical pins on hardened protocol 3 non-dev YAML', () {
      for (final profile in <String>['hardened', 'hardened-diversified']) {
        final yaml =
            'app_id: app\n'
            'base_url: https://updates.example.com\n'
            'security_profile: $profile\n'
            'selection_protocol: 3\n'
            'security_development_exceptions: false\n'
            'update_service_spki_pins: $pinA,$pinB\n';
        expect(
          () => verifyShorebirdSignedUpdateServiceTrust(loadYaml(yaml) as YamlMap, yaml, time),
          returnsNormally,
        );
      }
    });

    test('rejects single, duplicate, non-canonical, quoted, nested, dev, or non-v3 pins', () {
      const base =
          'app_id: app\n'
          'base_url: https://updates.example.com\n'
          'security_profile: hardened\n'
          'selection_protocol: 3\n'
          'security_development_exceptions: false\n';
      final cases = <String>[
        '${base}update_service_spki_pins: $pinA\n',
        '${base}update_service_spki_pins: $pinA,$pinA\n',
        '${base}update_service_spki_pins: $pinA,sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n',
        '${base}update_service_spki_pins: "$pinA,$pinB"\n',
        '${base}nested:\n  update_service_spki_pins: $pinA,$pinB\n',
        'app_id: app\nbase_url: https://updates.example.com\nsecurity_profile: hardened\nselection_protocol: 3\nsecurity_development_exceptions: true\nupdate_service_spki_pins: $pinA,$pinB\n',
        'app_id: app\nbase_url: https://updates.example.com\nsecurity_profile: hardened\nselection_protocol: 2\nsecurity_development_exceptions: false\nupdate_service_spki_pins: $pinA,$pinB\n',
        'app_id: app\nbase_url: http://updates.example.com\nsecurity_profile: hardened\nselection_protocol: 3\nsecurity_development_exceptions: false\nupdate_service_spki_pins: $pinA,$pinB\n',
      ];
      for (final yaml in cases) {
        expect(
          () => verifyShorebirdSignedUpdateServiceTrust(loadYaml(yaml) as YamlMap, yaml, time),
          throwsFormatException,
          reason: yaml,
        );
      }
    });
  });
}
