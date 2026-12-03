// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';
import 'dart:ffi' show Abi;

import 'package:crypto/crypto.dart' show sha256;
import 'package:file/local.dart' as local_fs;
import 'package:flutter_tools/src/base/file_system.dart';
import 'package:flutter_tools/src/shorebird/shorebird_artifact_catalog.dart';
import 'package:flutter_tools/src/shorebird/shorebird_artifact_pins.dart';

import '../../src/common.dart';

final String _hex = 'a' * 64;
final _id = 'sha256:$_hex';
final String _engine = 'b' * 40;
final String _dart = 'c' * 40;
final String _upstream = 'd' * 40;
const _scope = 'darwin-arm64-android-arm64-native-runtime';

String _digest(String content) => sha256.convert(utf8.encode(content)).toString();

void main() {
  testWithoutContext('SDK lock v3 binds the selected protected installation', () {
    final Directory temp = const local_fs.LocalFileSystem().systemTempDirectory.createTempSync(
      'p4-pins-',
    );
    addTearDown(() => temp.deleteSync(recursive: true));
    final Directory install = temp.childDirectory(_hex).childDirectory('darwin-arm64');
    final Directory internal = install
        .childDirectory('flutter')
        .childDirectory('bin')
        .childDirectory('internal');
    final inventory = <String>[];
    void file(String name, String data) {
      final File target = install.fileSystem.file(install.fileSystem.path.join(install.path, name));
      target.parent.createSync(recursive: true);
      target.writeAsStringSync(data);
      inventory.add('F\t${utf8.encode(data).length}\t${_digest(data)}\t$name');
    }

    final String catalogDigest = _digest('catalog');
    final String selection = jsonEncode(<String, Object?>{
      'catalog_sha256': catalogDigest,
      'dart_sdk_revision': _dart,
      'diversification_profile_id': null,
      'engine_revision': _engine,
      'min_delegations_version': 2,
      'release_root': 'cm9vdA==',
      'security_profile': 'hardened',
      'toolchain_id': _id,
      'upstream_engine_revision': _upstream,
    });
    final String scope = jsonEncode(<String, Object?>{
      'catalog_sha256': catalogDigest,
      'contract_version': 1,
      'diversification_profile_id': null,
      'execution': 'native',
      'host': 'darwin-arm64',
      'producer_record_sha256': _digest('record'),
      'provenance': 'locally-controlled-build',
      'release_trust_sha256': _digest('release trust'),
      'schema': 'open-shorebird.p4-local-producer-scope',
      'scope': _scope,
      'security_profile': 'hardened',
      'selection_sha256': _digest(selection),
      'signer_policy_sha256': _digest('signer policy'),
      'target': 'android-arm64',
      'toolchain_id': _id,
    });
    file('.shorebird-install/selection.json', selection);
    file('.shorebird-install/p4-local-producer-record.json', 'record');
    file(
      'flutter/bin/internal/toolchain_security.json',
      jsonEncode(<String, Object?>{
        'schema': 'open-shorebird.toolchain-security',
        'contract_version': 2,
        'security_profile': 'hardened',
        'toolchain_id': _id,
        'development_exceptions': false,
        'release_root': 'cm9vdA==',
        'min_delegations_version': 2,
      }),
    );
    file('flutter/bin/internal/shorebird_install.tsv', '$_id\tdarwin-arm64\n');
    file('flutter/bin/internal/shorebird_artifact_trust.json', 'signer policy');
    file('flutter/bin/internal/shorebird_release_trust.json', 'release trust');
    file('flutter/bin/internal/artifact-catalog.v4.json', 'catalog');
    file('flutter/bin/internal/members/${_digest('index')}.tsv', 'index');
    file('flutter/bin/internal/shorebird_dart_sdk.pins', '''
schema open-shorebird.dart-sdk-lock
contract_version 3
engine_revision $_engine
dart_sdk_revision $_dart
upstream_engine_revision $_upstream
toolchain_id $_id
security_profile hardened
diversification_profile_id none
catalog_sha256 $catalogDigest
local_scope $_scope
local_scope_sha256 ${_digest(scope)}
asset dart-sdk-darwin-arm64.zip ${_digest('archive')} 7 ${_digest('index')} 5
''');
    final Matcher expected = throwsA(isA<ShorebirdCatalogException>());
    ShorebirdArtifactPins load() =>
        ShorebirdArtifactPins.load(internal, const <String, String>{}, _engine);
    if (Abi.current() != Abi.macosArm64) {
      expect(load, expected);
      return;
    }
    expect(load, expected);
    file('.shorebird-install/local-scope.json', scope);
    final Directory protected = install.childDirectory('.shorebird-install');
    protected.childFile('members.tsv').writeAsStringSync('${inventory.join('\n')}\n');
    expect(load().toolchainId, _id);
    protected
        .childFile('local-scope.json')
        .writeAsStringSync(scope.replaceAll('android-arm64', 'android-x64'));
    expect(load, expected);
  });
}
