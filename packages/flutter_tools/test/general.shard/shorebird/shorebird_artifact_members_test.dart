// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';

import 'package:crypto/crypto.dart' show sha256;
import 'package:file/memory.dart';
import 'package:flutter_tools/src/base/file_system.dart';
import 'package:flutter_tools/src/shorebird/shorebird_artifact_catalog.dart';
import 'package:flutter_tools/src/shorebird/shorebird_artifact_members.dart';

import '../../src/common.dart';

String _record(String path, String contents, {String kind = 'F'}) {
  final List<int> bytes = utf8.encode(contents);
  return '$kind\t${bytes.length}\t${sha256.convert(bytes)}\t$path\n';
}

void main() {
  test('member index refuses unsafe paths and portable naming collisions', () {
    for (final index in <String>[
      _record('../patch', ''),
      _record(r'a\patch', ''),
      _record('con.exe', ''),
      _record('folder./patch', ''),
      _record('z', '') + _record('a', ''),
      _record('foo', '') + _record('foo', ''),
      _record('FOO/file', '') + _record('foo/another', ''),
      _record('dir', '', kind: 'L') + _record('dir/file', ''),
    ]) {
      expect(
        () => shorebirdParseMembers(utf8.encode(index)),
        throwsA(isA<ShorebirdCatalogException>()),
        reason: index,
      );
    }
  });

  test('a shared tree verifies the signed union and fixed marker removal', () {
    final Map<String, ShorebirdMember> first = shorebirdParseMembers(
      utf8.encode(_record('Versions/A/Flutter', 'engine') + _record('entitlements.txt', 'discard')),
    );
    final Map<String, ShorebirdMember> second = shorebirdParseMembers(
      utf8.encode(
        _record('Flutter', 'Versions/Current/Flutter', kind: 'L') +
            _record('Versions/Current', 'A', kind: 'L'),
      ),
    );
    final expected = <String, ShorebirdMember>{};
    shorebirdMergeMembers(expected, first, '');
    shorebirdMergeMembers(expected, second, '');
    final fs = MemoryFileSystem.test();
    final Directory root = fs.directory('/engine')..createSync();
    fs.file('/engine/Versions/A/Flutter')
      ..createSync(recursive: true)
      ..writeAsStringSync('engine');
    fs.link('/engine/Versions/Current').createSync('A');
    fs.link('/engine/Flutter').createSync('Versions/Current/Flutter');
    expect(shorebirdVerifyMembers(root, expected, windows: false), isTrue);
    root.childFile('unsigned_binaries.txt').writeAsStringSync('local extra');
    expect(shorebirdVerifyMembers(root, expected, windows: false), isFalse);
    root.childFile('unsigned_binaries.txt').deleteSync();
    fs.link('/engine/Versions/Current').updateSync('../../outside');
    expect(shorebirdVerifyMembers(root, expected, windows: false), isFalse);

    expect(
      () => shorebirdMergeMembers(
        expected,
        shorebirdParseMembers(utf8.encode(_record('Versions/A/Flutter', 'replacement'))),
        '',
      ),
      throwsA(isA<ShorebirdCatalogException>()),
    );
  });
}
