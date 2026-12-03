// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';
import 'dart:io';
import 'dart:mirrors';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_tools/src/shorebird/shorebird_apple_provisioning.dart';
import 'package:test/test.dart';

// The VM fixture harness invokes private functions so a caller of the shipped
// verifier can never select a different clock, trust root or signer pin.
final LibraryMirror _library = currentMirrorSystem().libraries.entries
    .singleWhere(
      (MapEntry<Uri, LibraryMirror> e) => e.key.path.endsWith('/shorebird_apple_provisioning.dart'),
    )
    .value;
T _invoke<T>(String name, List<Object> args) =>
    _library.invoke(MirrorSystem.getSymbol(name, _library), args).reflectee as T;

final Uint8List _appCert = Uint8List.fromList(utf8.encode('test application leaf'));
final Uint8List _digest = Uint8List.fromList(sha256.convert(_appCert).bytes);
final DateTime _now = DateTime.utc(2028);
const String _team = 'TEAM123456';
const String _prefix = 'LEGACY1234';
const String _bundle = 'com.example.fixture';
const String _appId = '$_prefix.$_bundle';

ShorebirdAppleProvisioningHost _host({
  String platform = 'ios',
  String signer = 'ios-device-distribution',
  Uint8List? digest,
  String bundle = _bundle,
  String team = _team,
  String app = _appId,
  String group = _appId,
  List<String> keychain = const <String>['$_prefix.shared'],
}) => ShorebirdAppleProvisioningHost(
  platform: platform,
  signerClass: signer,
  leafDerSha256: digest ?? _digest,
  bundleIdentifier: bundle,
  teamIdentifier: team,
  applicationIdentifier: app,
  appGroup: group,
  keychainGroups: keychain,
);

Map<String, Object> _claims({bool mac = false, DateTime? now}) => <String, Object>{
  'Version': 1,
  'CreationDate': (now ?? _now).subtract(const Duration(days: 3)),
  'ExpirationDate': (now ?? _now).add(const Duration(days: 3)),
  'Platform': <String>[if (mac) 'OSX' else 'iOS'],
  'ApplicationIdentifierPrefix': <String>[_prefix],
  'TeamIdentifier': <String>[_team],
  'DeveloperCertificates': <Uint8List>[_appCert],
  'Entitlements': <String, Object>{
    mac ? 'com.apple.application-identifier' : 'application-identifier': '$_prefix.com.example.*',
    'com.apple.developer.team-identifier': _team,
    'keychain-access-groups': <String>['$_prefix.*'],
    'get-task-allow': false,
  },
};

Map<String, Object> _ents(Map<String, Object> claims) =>
    claims['Entitlements']! as Map<String, Object>;

Uint8List _tlv(int tag, List<int> value) {
  final length = <int>[];
  for (int n = value.length; n != 0; n >>= 8) {
    length.insert(0, n & 255);
  }
  return Uint8List.fromList(<int>[
    tag,
    if (value.length < 128) value.length else ...<int>[128 + length.length, ...length],
    ...value,
  ]);
}

String _iso(DateTime value) => '${value.toUtc().toIso8601String().split('.').first}Z';

Uint8List _derValue(Object value) {
  return switch (value) {
    Uint8List() => _tlv(4, value),
    String() => _tlv(12, utf8.encode(value)),
    bool() => _tlv(1, <int>[if (value) 255 else 0]),
    int() => _tlv(2, <int>[value]),
    DateTime() => _tlv(23, ascii.encode(_iso(value).substring(2).replaceAll(RegExp('[-:T]'), ''))),
    List<Object>() => _tlv(48, value.expand(_derValue).toList()),
    _ => throw ArgumentError('unsupported fixture value'),
  };
}

List<int> _derEntries(Map<String, Object> claims) {
  final entries = <List<int>>[];
  for (final MapEntry<String, Object> entry in claims.entries) {
    final List<int> encoded;
    if (entry.key == 'Entitlements') {
      encoded = _tlv(0x70, <int>[
        ..._derValue(1),
        ..._tlv(0xb0, _derEntries(entry.value as Map<String, Object>)),
      ]);
    } else if (entry.key == 'DeveloperCertificates') {
      final certs = entry.value as List<Uint8List>;
      encoded = _derValue(
        certs.map((Uint8List cert) => Uint8List.fromList(sha256.convert(cert).bytes)).toList(),
      );
    } else {
      encoded = _derValue(entry.value);
    }
    entries.add(_tlv(48, <int>[..._derValue(entry.key), ...encoded]));
  }
  entries.sort((List<int> a, List<int> b) {
    for (var i = 0; i < a.length && i < b.length; i++) {
      if (a[i] != b[i]) {
        return a[i] - b[i];
      }
    }
    return a.length - b.length;
  });
  return entries.expand((List<int> e) => e).toList();
}

Uint8List _der(Map<String, Object> claims) => _tlv(49, _derEntries(claims));

String _xmlValue(Object value) => switch (value) {
  Uint8List() => '<data>${base64.encode(value)}</data>',
  String() => '<string>${const HtmlEscape().convert(value)}</string>',
  bool() => '<$value/>',
  int() => '<integer>$value</integer>',
  DateTime() => '<date>${_iso(value)}</date>',
  List<Object>() => '<array>${value.map(_xmlValue).join()}</array>',
  Map<String, Object>() =>
    '<dict>${value.entries.map((MapEntry<String, Object> e) => '<key>${e.key}</key>${_xmlValue(e.value)}').join()}</dict>',
  _ => throw ArgumentError('unsupported fixture value'),
};
Uint8List _xml(Map<String, Object> claims) =>
    Uint8List.fromList(utf8.encode('<plist version="1.0">${_xmlValue(claims)}</plist>'));

String _match(
  Map<String, Object> claims, {
  Map<String, Object>? outer,
  ShorebirdAppleProvisioningHost? host,
  DateTime? now,
}) {
  final Map<String, Object> xml = _invoke('_xmlProfile', <Object>[_xml(outer ?? claims)]);
  final Map<String, Object> der = _invoke('_derProfile', <Object>[_der(claims)]);
  return _invoke('_matchProfile', <Object>[xml, der, host ?? _host(), now ?? _now]);
}

void main() {
  test('verified channel binds platform and authorized application signer', () {
    final Map<String, Object> ios = _claims();
    expect(_match(ios), 'ios-app-store-submission');
    ios['ProvisionedDevices'] = <String>['fixture-device'];
    expect(_match(ios), 'ios-device-limited-distribution');
    ios['ProvisionsAllDevices'] = true;
    expect(() => _match(ios), throwsFormatException);
    ios.remove('ProvisionedDevices');
    expect(_match(ios), 'ios-in-house-distribution');
    final Map<String, Object> mac = _claims(mac: true);
    final ShorebirdAppleProvisioningHost store = _host(
      platform: 'macos',
      signer: 'mac-app-store-submission',
    );
    final ShorebirdAppleProvisioningHost developer = _host(
      platform: 'macos',
      signer: 'developer-id-application',
    );
    expect(_match(mac, host: store), 'mac-app-store-submission');
    expect(() => _match(mac, host: developer), throwsFormatException);
    mac['ProvisionsAllDevices'] = true;
    expect(_match(mac, host: developer), 'developer-id-application');
    expect(() => _match(mac, host: store), throwsFormatException);
    expect(() => _match(mac), throwsFormatException);
  });

  test('checks app signer, team, prefix, bundle, sealed group, explicit groups and time', () {
    final Map<String, Object> claims = _claims();
    for (final host in <ShorebirdAppleProvisioningHost>[
      _host(digest: Uint8List(32)),
      _host(team: 'OTHER12345'),
      _host(bundle: 'com.example.other'),
      _host(app: 'OTHER12345.$_bundle', group: 'OTHER12345.$_bundle'),
      _host(group: '$_prefix.shared'),
      _host(keychain: <String>['SHARED1234.other']),
      _host(keychain: <String>['$_prefix.*']),
      _host(platform: 'watchos'),
      _host(signer: 'developer-id-application'),
      _host(
        app: '$_prefix.com.examples.other',
        group: '$_prefix.com.examples.other',
        bundle: 'com.examples.other',
      ),
    ]) {
      expect(() => _match(claims, host: host), throwsFormatException);
    }
    expect(
      () => _match(claims, now: _now.subtract(const Duration(days: 4))),
      throwsFormatException,
    );
    expect(() => _match(claims, now: _now.add(const Duration(days: 3))), throwsFormatException);
    _ents(claims)['keychain-access-groups'] = <String>['$_prefix.shared'];
    expect(_match(claims), 'ios-app-store-submission');
    _ents(claims)['application-identifier'] = _appId;
    expect(_match(claims), 'ios-app-store-submission');
    _ents(claims).remove('keychain-access-groups');
    expect(_match(claims, host: _host(keychain: <String>[])), 'ios-app-store-submission');
    for (final pattern in <String>['*', 'com.*.fixture', '$_prefix.com.example*', '$_prefix.*.*']) {
      _ents(claims)['application-identifier'] = pattern;
      expect(() => _match(claims, host: _host(keychain: <String>[])), throwsFormatException);
    }
  });

  test('accepts repeated device identifiers in matching signed device lists', () {
    final Map<String, Object> claims = _claims()
      ..['ProvisionedDevices'] = <String>['one', 'two', 'one'];
    expect(_match(claims), 'ios-device-limited-distribution');

    for (final devices in <List<String>>[
      <String>['one', 'other', 'one'],
      <String>['one', 'two'],
      <String>['one', 'one', 'two'],
    ]) {
      final Map<String, Object> outer = _claims()..['ProvisionedDevices'] = devices;
      expect(
        () => _match(claims, outer: outer),
        throwsA(
          isA<FormatException>().having(
            (e) => e.message,
            'message',
            contains('signed XML and DER disagree on ProvisionedDevices'),
          ),
        ),
      );
    }
  });

  test('rejects invalid device lists and repeated values in other string lists', () {
    for (final devices in <Object>[
      'one',
      <String>[],
      <String>['one', ''],
      <Object>['one', 1],
    ]) {
      final Map<String, Object> claims = _claims()..['ProvisionedDevices'] = devices;
      expect(
        () => _match(claims),
        throwsA(
          isA<FormatException>().having(
            (e) => e.message,
            'message',
            contains('missing or invalid ProvisionedDevices'),
          ),
        ),
      );
    }

    final Map<String, Object> claims = _claims()..['TeamIdentifier'] = <String>[_team, _team];
    expect(() => _match(claims), throwsFormatException);
    claims['TeamIdentifier'] = <String>[_team];
    _ents(claims)['keychain-access-groups'] = <String>['$_prefix.*', '$_prefix.*'];
    expect(() => _match(claims), throwsFormatException);
  });

  test('refuses contradictory XML, development, duplicate keys and malformed DER', () {
    final Map<String, Object> claims = _claims();
    final Map<String, Object> conflict = _claims()..['ProvisionedDevices'] = <String>['one'];
    expect(() => _match(claims, outer: conflict), throwsFormatException);
    _ents(claims)['get-task-allow'] = true;
    expect(() => _match(claims), throwsFormatException);
    final Uint8List der = _der(claims);
    Uint8List nested = _derValue(true);
    for (var depth = 0; depth < 18; depth++) {
      nested = _tlv(48, nested);
    }
    for (final malformed in <Uint8List>[
      Uint8List.sublistView(der, 0, der.length - 1),
      Uint8List.fromList(<int>[...der, 5, 0]),
      Uint8List.fromList(<int>[49, 0x80, 0, 0]),
      Uint8List.fromList(<int>[49, 0x81, 1, 0]),
      _tlv(49, <int>[..._derEntries(claims), ..._derEntries(claims)]),
      _tlv(49, _tlv(48, <int>[..._derValue('Unknown'), ...nested])),
      _tlv(
        49,
        _tlv(48, <int>[
          ..._derValue('Entitlements'),
          ..._tlv(0x70, <int>[..._derValue(2), ..._tlv(0xb0, <int>[])]),
        ]),
      ),
    ]) {
      expect(() => _invoke<Object>('_derProfile', <Object>[malformed]), throwsFormatException);
    }
    final ambiguous = Uint8List.fromList(
      utf8.encode(
        '<plist><dict><key>Version</key><integer>1</integer><key>Version</key><integer>2</integer></dict></plist>',
      ),
    );
    expect(() => _invoke<Object>('_xmlProfile', <Object>[ambiguous]), throwsFormatException);
  });

  group('native CMS', () {
    late Directory directory;
    late _CmsFixtures fixtures;
    late DateTime clock;
    setUpAll(() {
      directory = Directory.systemTemp.createTempSync('shorebird-cms-');
      addTearDown(() => directory.deleteSync(recursive: true));
      fixtures = _CmsFixtures(directory)..issue();
      clock = DateTime.now().toUtc();
    });

    test('verifies both envelopes and pins, checks DER signer role and claims', () {
      final Map<String, Object> claims = _claims(now: clock);
      final Uint8List inner = fixtures.sign(_der(claims), 'modern');
      Uint8List outer(Uint8List nested, {String role = 'ios', Map<String, Object>? xml}) => fixtures
          .sign(_xml(<String, Object>{...xml ?? claims, 'DER-Encoded-Profile': nested}), role);
      final Uint8List good = outer(inner);
      expect(fixtures.verify(good, _host(), clock), 'ios-app-store-submission');
      expect(() => verifyShorebirdAppleProvisioning(good, _host()), throwsFormatException);
      expect(
        () => fixtures.verify(good, _host(digest: Uint8List(32)), clock),
        throwsFormatException,
      );
      expect(
        () => fixtures.verify(outer(inner, role: 'developer'), _host(), clock),
        throwsFormatException,
      );
      expect(
        () => fixtures.verify(outer(fixtures.sign(_der(claims), 'ios')), _host(), clock),
        throwsFormatException,
      );
      expect(
        () => fixtures.verify(
          outer(inner, xml: <String, Object>{...claims, 'ProvisionsAllDevices': true}),
          _host(),
          clock,
        ),
        throwsFormatException,
      );
      expect(() => fixtures.verify(good, _host(), clock, root: 'unrelated'), throwsFormatException);
      final Uint8List changed = _changeSignedBytes(inner, utf8.encode('Version'));
      expect(() => fixtures.verify(outer(changed), _host(), clock), throwsFormatException);
      expect(
        () => fixtures.verify(_changeSignedBytes(good, utf8.encode('<plist')), _host(), clock),
        throwsFormatException,
      );
      expect(
        () => fixtures.verify(Uint8List.fromList(<int>[1, 2, 3]), _host(), clock),
        throwsFormatException,
      );
      expect(
        () => fixtures.verify(
          outer(fixtures.sign(Uint8List.fromList(<int>[49, 0x80]), 'modern')),
          _host(),
          clock,
        ),
        throwsFormatException,
      );
    });

    test('macOS outer signer requires its own intermediate, marker and key usage', () {
      final Map<String, Object> claims = _claims(mac: true, now: clock)
        ..['ProvisionsAllDevices'] = true;
      final Uint8List inner = fixtures.sign(_der(claims), 'modern');
      final Uint8List plist = _xml(<String, Object>{...claims, 'DER-Encoded-Profile': inner});
      final ShorebirdAppleProvisioningHost host = _host(
        platform: 'macos',
        signer: 'developer-id-application',
      );
      expect(fixtures.verify(fixtures.sign(plist, 'mac'), host, clock), 'developer-id-application');
      for (final role in <String>['ios', 'wrong-usage', 'wrong-intermediate']) {
        expect(
          () => fixtures.verify(fixtures.sign(plist, role), host, clock),
          throwsFormatException,
        );
      }
    });
  }, skip: !Platform.isMacOS);

  final String? genuine = Platform.environment['SHOREBIRD_TEST_APPLE_DEVELOPMENT_PROFILE'];
  if (genuine != null) {
    test('Apple development fixture reaches signed claim validation', () {
      // The synthetic host's certificate is absent. Reaching membership
      // checking requires both CMS signatures and their production roles.
      expect(
        () => verifyShorebirdAppleProvisioning(File(genuine).readAsBytesSync(), _host()),
        throwsA(
          isA<FormatException>().having(
            (e) => e.message,
            'stage',
            contains('application signer is unauthorized'),
          ),
        ),
      );
    }, skip: !Platform.isMacOS);
  }
}

Uint8List _changeSignedBytes(Uint8List cms, List<int> needle) {
  final result = Uint8List.fromList(cms);
  for (var i = 0; i <= result.length - needle.length; i++) {
    var match = true;
    for (var j = 0; j < needle.length; j++) {
      match = match && result[i + j] == needle[j];
    }
    if (match) {
      result[i] ^= 1;
      return result;
    }
  }
  throw StateError('fixture does not contain signed payload');
}

final class _CmsFixtures {
  _CmsFixtures(this.dir);
  final Directory dir;
  final issuers = <String, String>{};

  File file(String name) => File('${dir.path}/$name');
  void openssl(List<String> args) {
    final ProcessResult result = Process.runSync(
      '/usr/bin/openssl',
      args,
      workingDirectory: dir.path,
    );
    if (result.exitCode != 0) {
      throw StateError('openssl ${args.first} failed: ${result.stderr}');
    }
  }

  void issue() {
    file('root.cnf').writeAsStringSync(
      <String>[
        '[req]',
        'distinguished_name=dn',
        'x509_extensions=ca',
        '[dn]',
        '[ca]',
        'basicConstraints=critical,CA:true',
        'keyUsage=critical,keyCertSign,cRLSign',
        'subjectKeyIdentifier=hash',
      ].join('\n'),
    );
    for (final name in <String>['root', 'unrelated']) {
      openssl(<String>[
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-keyout',
        '$name.key',
        '-out',
        '$name.pem',
        '-subj',
        '/CN=Fixture $name',
        '-days',
        '3',
        '-sha256',
        '-config',
        'root.cnf',
      ]);
    }
    issueCert('phone-ca', 'Apple iPhone Certification Authority', 'root', ca: true);
    issueCert('wwdr', 'Fixture WWDR', 'root', ca: true, oid: '1.2.840.113635.100.6.2.1');
    issueCert(
      'asi',
      'Apple System Integration CA 4',
      'root',
      ca: true,
      oid: '1.2.840.113635.100.6.2.17',
    );
    issueCert('ios', 'Apple iPhone OS Provisioning Profile Signing', 'phone-ca');
    issueCert('developer', 'Apple Distribution Fixture', 'phone-ca');
    issueCert(
      'modern',
      'WWDR Provisioning Profile Signing',
      'asi',
      oid: '1.2.840.113635.100.12.19',
    );
    issueCert('mac', 'Fixture Mac Profile Signing', 'wwdr', oid: '1.2.840.113635.100.4.11');
    issueCert(
      'wrong-usage',
      'Fixture Mac Profile Signing',
      'wwdr',
      oid: '1.2.840.113635.100.4.11',
      usage: 'keyEncipherment',
    );
    issueCert(
      'wrong-intermediate',
      'Fixture Mac Profile Signing',
      'phone-ca',
      oid: '1.2.840.113635.100.4.11',
    );
    for (final name in <String>['root', 'unrelated', 'modern', 'asi']) {
      openssl(<String>['x509', '-in', '$name.pem', '-outform', 'der', '-out', '$name.der']);
    }
  }

  void issueCert(
    String name,
    String cn,
    String issuer, {
    bool ca = false,
    String? oid,
    String usage = 'digitalSignature',
  }) {
    issuers[name] = issuer;
    openssl(<String>[
      'req',
      '-new',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      '$name.key',
      '-out',
      '$name.csr',
      '-subj',
      '/CN=$cn',
    ]);
    file('extensions.cnf').writeAsStringSync(
      <String>[
        'basicConstraints=critical,CA:${ca ? 'true' : 'false'}',
        'keyUsage=critical,${ca ? 'keyCertSign,cRLSign' : usage}',
        'subjectKeyIdentifier=hash',
        'authorityKeyIdentifier=keyid',
        if (oid != null) '$oid=DER:05:00',
      ].join('\n'),
    );
    openssl(<String>[
      'x509',
      '-req',
      '-in',
      '$name.csr',
      '-CA',
      '$issuer.pem',
      '-CAkey',
      '$issuer.key',
      '-set_serial',
      '${issuers.length + 10}',
      '-days',
      '2',
      '-sha256',
      '-extfile',
      'extensions.cnf',
      '-out',
      '$name.pem',
    ]);
  }

  Uint8List sign(Uint8List bytes, String name) {
    file('content').writeAsBytesSync(bytes);
    openssl(<String>[
      'smime',
      '-sign',
      '-binary',
      '-nodetach',
      '-md',
      'sha256',
      '-in',
      'content',
      '-signer',
      '$name.pem',
      '-inkey',
      '$name.key',
      '-certfile',
      '${issuers[name]}.pem',
      '-outform',
      'der',
      '-out',
      'profile.cms',
    ]);
    return file('profile.cms').readAsBytesSync();
  }

  String verify(
    Uint8List profile,
    ShorebirdAppleProvisioningHost host,
    DateTime now, {
    String root = 'root',
  }) {
    String digest(String name) => sha256.convert(file('$name.der').readAsBytesSync()).toString();
    final String rootHash = digest(root);
    return _invoke('_verifyProfile', <Object>[
      profile,
      host,
      now,
      <String, String>{rootHash: base64.encode(file('$root.der').readAsBytesSync())},
      (leaf: digest('modern'), intermediate: digest('asi'), root: rootHash),
    ]);
  }
}
