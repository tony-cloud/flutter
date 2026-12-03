// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_tools/src/shorebird/shorebird_apple_host_identity.dart';
import 'package:test/test.dart';

const _bundle = 'com.example.app';
const _app = 'LEGACYPRE1.$_bundle';
const _team = 'ZZZZTEAM12';

String _dictionary(String claims) => '<plist version="1.0"><dict>$claims</dict></plist>';
String _string(String name, String value) => '<key>$name</key><string>$value</string>';
const _validBinary =
    'YnBsaXN0MDDSAQIDBF8QEkNGQnVuZGxlRXhlY3V0YWJsZV8QEkNGQnVuZGxlSWRlbnRpZmll'
    'clRIb3N0XxAPY29tLmV4YW1wbGUuYXBwCA0iNzwAAAAAAAABAQAAAAAAAAAFAAAAAAAAAAAAAAAAAAAATg==';
const _qualifiedBinary =
    'YnBsaXN0MDDTAQIDBAUGXxASQ0ZCdW5kbGVFeGVjdXRhYmxlXxASQ0ZCdW5kbGVJZGVudGlm'
    'aWVyXxAXQ0ZCdW5kbGVJZGVudGlmaWVyfmlwYWRUSG9zdF8QD2NvbS5leGFtcGxlLmFwcF8R'
    'Y29tLmV4YW1wbGUub3RoZXIIDyQ5U1hqAAAAAAAAAQEAAAAAAAAABwAAAAAAAAAAAAAAAAAAAH4=';

void main() {
  test('reads binary main Info.plist and rejects duplicate or qualified keys', () {
    verifyShorebirdAppleInfoKeys(base64.decode(_validBinary));
    expect(
      () => verifyShorebirdAppleInfoKeys(base64.decode(_qualifiedBinary)),
      throwsFormatException,
    );
    // Replace the first key's object reference with the second while keeping
    // both original values. A dictionary conversion can discard the duplicate.
    final Uint8List duplicate = base64.decode(_validBinary)..[9] = 2;
    expect(() => verifyShorebirdAppleInfoKeys(duplicate), throwsFormatException);
  });

  test('rejects a device-qualified private group in XML', () {
    final String raw = _dictionary(
      _string('CFBundleIdentifier', _bundle) +
          _string('$kShorebirdAppleInstallationGroup-iphoneos~ipad', _app),
    );
    expect(() => verifyShorebirdAppleInfoKeys(utf8.encode(raw)), throwsFormatException);
  });

  test('accepts a concrete legacy App ID prefix independent of the team', () {
    final String claims = _dictionary(
      '${_string('application-identifier', _app)}'
      '${_string('com.apple.developer.team-identifier', _team)}'
      '<key>keychain-access-groups</key><array><string>$_team.com.example.shared</string></array>',
    );
    final ShorebirdAppleHostIdentity identity = verifyShorebirdAppleHostIdentity(
      info: const <String, Object>{
        'CFBundleIdentifier': _bundle,
        kShorebirdAppleInstallationGroup: _app,
      },
      signedEntitlements: claims,
      team: _team,
      ios: true,
    );
    expect(identity.applicationId, _app);
    expect(identity.bundleId, _bundle);
    expect(identity.keychainGroups, <String>['ZZZZTEAM12.com.example.shared']);
  });

  test('refuses a mismatched private group or a signed debug entitlement', () {
    final String claims = _string('application-identifier', _app);
    ShorebirdAppleHostIdentity verify(String group, String entitlements) =>
        verifyShorebirdAppleHostIdentity(
          info: <String, Object>{
            'CFBundleIdentifier': _bundle,
            kShorebirdAppleInstallationGroup: group,
          },
          signedEntitlements: _dictionary(entitlements),
          team: _team,
          ios: true,
        );
    expect(() => verify('$_team.$_bundle', claims), throwsFormatException);
    expect(() => verify(_app, '$claims<key>get-task-allow</key><true/>'), throwsFormatException);
  });
}
