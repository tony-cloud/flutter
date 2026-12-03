// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter_tools/src/shorebird/shorebird_release_artifact.dart';
import 'package:flutter_tools/src/shorebird/shorebird_release_trust.dart';
import 'package:test/test.dart';

const _directory = 'test/general.shard/shorebird/fixtures/selection-v3';
const _manifestDigest = '4fbc1c781bd5b6ec3fe81d1f56efe14e36b3908fae13c4313ece968a330ca634';

List<int> _read(String path) => File('$_directory/$path').readAsBytesSync();

Map<String, Object?> _json(String path) =>
    jsonDecode(utf8.decode(_read(path))) as Map<String, Object?>;

void main() {
  test('the frozen protocol 3 corpus matches the workspace manifest', () {
    expect(sha256.convert(_read('manifest.json')).toString(), _manifestDigest);
    final files = _json('manifest.json')['files']! as Map<String, Object?>;
    for (final MapEntry(:String key, :Object? value) in files.entries) {
      final fingerprint = value! as Map<String, Object?>;
      final List<int> bytes = _read(key);
      expect('${bytes.length}', fingerprint['size'], reason: key);
      expect(sha256.convert(bytes).toString(), fingerprint['sha256'], reason: key);
    }
    expect(
      Directory(_directory).listSync(recursive: true).whereType<File>().length,
      files.length + 1,
    );
  });

  test('Flutter trust sees development roots throughout authenticated history', () {
    final ShorebirdReleaseTrust verified = verifyShorebirdReleaseTrust(
      _read('trust/intermediate-development.json'),
      pinnedRoot: _read('trust/pin.json'),
    );
    expect(verified.rootVersion, 3);
    expect(verified.development, isTrue);
  });

  test('production packages reject the public protocol 3 corpus root', () {
    final Map<String, Object?> release = _json('package/release.json');
    final expected = ShorebirdExpectedPolicy(
      securityProfile: release['security_profile']! as String,
      toolchainId: release['toolchain_id']! as String,
      pinnedRoot: _read('trust/pin.json'),
    );
    expect(
      () => verifyShorebirdBuildManifest(
        utf8.decode(_read('package/linux/shorebird.yaml')),
        expected,
        platform: 'linux',
      ),
      throwsA(
        isA<ShorebirdArtifactVerificationException>().having(
          (ShorebirdArtifactVerificationException error) => error.code,
          'code',
          'trust_development',
        ),
      ),
    );
  });
}
