// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'package:collection/collection.dart';
import 'package:crypto/crypto.dart';
import 'package:ffi/ffi.dart';
import 'package:xml/xml.dart';
import 'package:xml/xml_events.dart';

/// Facts authenticated by the final outer application signature.
final class ShorebirdAppleProvisioningHost {
  const ShorebirdAppleProvisioningHost({
    required this.platform,
    required this.signerClass,
    required this.leafDerSha256,
    required this.bundleIdentifier,
    required this.teamIdentifier,
    required this.applicationIdentifier,
    required this.appGroup,
    required this.keychainGroups,
  });

  final String platform;
  final String signerClass;
  final Uint8List leafDerSha256;
  final String bundleIdentifier;
  final String teamIdentifier;
  final String applicationIdentifier;
  final String appGroup;
  final List<String> keychainGroups;
}

const int _maxProfileBytes = 4 * 1024 * 1024;

Never _invalid(String detail) => throw FormatException('Apple provisioning profile: $detail');

/// Returns the distribution channel authorized for this signed application.
String verifyShorebirdAppleProvisioning(
  Uint8List profileBytes,
  ShorebirdAppleProvisioningHost host,
) {
  if (!const <Abi>{Abi.macosArm64, Abi.macosX64}.contains(Abi.current())) {
    throw UnsupportedError('Apple provisioning verification requires macOS.');
  }
  return _verifyProfile(
    profileBytes,
    host,
    DateTime.now().toUtc(),
    _productionAnchors,
    _modernSigner,
  );
}

String _verifyProfile(
  Uint8List bytes,
  ShorebirdAppleProvisioningHost host,
  DateTime now,
  Map<String, String> anchors,
  _ModernSigner signer,
) {
  if (bytes.isEmpty || bytes.length > _maxProfileBytes) {
    _invalid('invalid CMS size');
  }
  if (host.platform != 'ios' && host.platform != 'macos') {
    _invalid('unsupported host platform');
  }
  try {
    return using((Arena arena) {
      final security = _AppleSecurity(arena);
      final _Ref roots = security.anchorArray(anchors);
      final Uint8List xml = security.verifyCms(
        bytes,
        roots,
        anchors.keys,
        host.platform,
        now,
        signer,
        nested: false,
      );
      final Map<String, Object> outer = _xmlProfile(xml);
      final Object? nestedCms = outer.remove('DER-Encoded-Profile');
      if (nestedCms is! Uint8List || nestedCms.isEmpty) {
        _invalid('missing DER-Encoded-Profile');
      }
      final String? nestedRoot = anchors[signer.root];
      if (nestedRoot == null) {
        _invalid('missing DER provisioning trust anchor');
      }
      final _Ref derRoots = security.anchorArray(<String, String>{signer.root: nestedRoot});
      final Uint8List der = security.verifyCms(
        nestedCms,
        derRoots,
        <String>[signer.root],
        host.platform,
        now,
        signer,
        nested: true,
      );
      return _matchProfile(outer, _derProfile(der), host, now);
    });
  } on ArgumentError catch (error) {
    // DynamicLibrary reports a missing public API on an older host this way.
    throw UnsupportedError('Apple provisioning security APIs unavailable: ${error.message}');
  }
}

const Set<String> _claims = <String>{
  'Version',
  'CreationDate',
  'ExpirationDate',
  'DeveloperCertificates',
  'ApplicationIdentifierPrefix',
  'TeamIdentifier',
  'Platform',
  'Entitlements',
  'ProvisionsAllDevices',
  'ProvisionedDevices',
  'ProfileDistributionType',
};

const Set<String> _entitlementKeys = <String>{
  'application-identifier',
  'com.apple.application-identifier',
  'com.apple.developer.team-identifier',
  'keychain-access-groups',
  'get-task-allow',
  'com.apple.security.get-task-allow',
};

Map<String, Object> _xmlProfile(Uint8List bytes) {
  final String xml = utf8.decode(bytes);
  // Apple's plist DOCTYPE refers to the standard external DTD. No profile
  // claim requires an internal entity declaration or a CDATA section.
  if (xml.contains('<!ENTITY') || xml.contains('<![CDATA[')) {
    _invalid('unsupported XML declaration');
  }
  final XmlElement plist;
  try {
    var depth = 0;
    var count = 0;
    for (final XmlEvent event in parseEvents(xml)) {
      if (event is XmlStartElementEvent && !event.isSelfClosing) {
        depth++;
      } else if (event is XmlEndElementEvent) {
        depth--;
      }
      if (++count > 65536 || depth > 16 || depth < 0) {
        _invalid('oversized or deeply nested XML plist');
      }
    }
    plist = XmlDocument.parse(xml).rootElement;
  } on XmlException {
    _invalid('invalid signed XML plist');
  }
  if (plist.name.qualified != 'plist' || plist.childElements.length != 1) {
    _invalid('expected a plist dictionary');
  }
  return _xmlDictionary(plist.childElements.single, top: true);
}

Map<String, Object> _xmlDictionary(XmlElement node, {required bool top}) {
  if (node.name.qualified != 'dict') {
    _invalid('expected a signed plist dictionary');
  }
  final Iterator<XmlElement> entries = node.childElements.iterator;
  final seen = <String>{};
  final result = <String, Object>{};
  while (entries.moveNext()) {
    final XmlElement key = entries.current;
    if (key.name.qualified != 'key' || key.childElements.isNotEmpty || !entries.moveNext()) {
      _invalid('invalid plist dictionary entry');
    }
    final String name = key.innerText;
    if (!seen.add(name) || seen.length > 4096) {
      _invalid('ambiguous or oversized plist dictionary');
    }
    final XmlElement value = entries.current;
    if (top && name == 'Entitlements') {
      result[name] = _xmlDictionary(value, top: false);
    } else if ((top ? _claims : _entitlementKeys).contains(name) ||
        (top && name == 'DER-Encoded-Profile')) {
      result[name] = value.name.qualified == 'array'
          ? value.childElements.map(_xmlScalar).toList()
          : _xmlScalar(value);
    }
  }
  return result;
}

Object _xmlScalar(XmlElement node) {
  if (node.childElements.isNotEmpty) {
    _invalid('unexpected nested plist value');
  }
  final String text = node.innerText;
  return switch (node.name.qualified) {
    'string' => text,
    'true' when text.isEmpty => true,
    'false' when text.isEmpty => false,
    'date' => _date(text),
    'integer' => int.parse(text),
    'data' => base64.decode(text.replaceAll(RegExp(r'[ \t\r\n]'), '')),
    _ => _invalid('unsupported plist claim type'),
  };
}

DateTime _date(String iso) {
  if (!RegExp(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$').hasMatch(iso)) {
    _invalid('invalid UTC date');
  }
  final DateTime? date = DateTime.tryParse(iso);
  if (date == null || date.toIso8601String().replaceFirst('.000Z', 'Z') != iso) {
    _invalid('invalid calendar date');
  }
  return date;
}

// TN3125's inner profile has a SET of name/value pairs and a versioned
// application-tagged entitlement dictionary. CMS and certificates are
// decoded and verified by Security.framework.
final class _Der {
  _Der(this.tag, this.bytes);
  final int tag;
  final Uint8List bytes;

  static List<_Der> read(Uint8List input) {
    var offset = 0;
    final values = <_Der>[];
    while (offset < input.length) {
      if (offset + 2 > input.length || values.length >= 4096) {
        _invalid('truncated or oversized DER sequence');
      }
      final int tag = input[offset++];
      int length = input[offset++];
      if (tag == 0 || (tag & 0x1f) == 0x1f) {
        _invalid('unsupported DER tag');
      }
      if (length >= 128) {
        final int count = length - 128;
        if (count < 1 || count > 3 || offset + count > input.length || input[offset] == 0) {
          _invalid('invalid DER length');
        }
        length = 0;
        for (var i = 0; i < count; i++) {
          length = length * 256 + input[offset++];
        }
        if (length < 128) {
          _invalid('nonminimal DER length');
        }
      }
      if (offset + length > input.length) {
        _invalid('DER value exceeds enclosing length');
      }
      values.add(_Der(tag, Uint8List.sublistView(input, offset, offset + length)));
      offset += length;
    }
    return values;
  }

  List<_Der> children(int expected) {
    if (tag != expected) {
      _invalid('unexpected DER container');
    }
    return read(bytes);
  }

  String string() {
    if (tag != 0x0c) {
      _invalid('expected a DER UTF8String');
    }
    return utf8.decode(bytes);
  }

  Object scalar() {
    switch (tag) {
      case 0x0c:
        return string();
      case 0x04:
        return bytes;
      case 0x01:
        if (bytes.length == 1 && (bytes.first == 0 || bytes.first == 255)) {
          return bytes.first == 255;
        }
      case 0x02:
        if (bytes.length == 1 && bytes.first < 128) {
          return bytes.first;
        }
      case 0x17:
      case 0x18:
        String text = ascii.decode(bytes);
        if (tag == 0x17 && RegExp(r'^\d{12}Z$').hasMatch(text)) {
          text = '${int.parse(text.substring(0, 2)) < 50 ? '20' : '19'}$text';
        } else if (tag != 0x18 || !RegExp(r'^\d{14}Z$').hasMatch(text)) {
          _invalid('unsupported DER time');
        }
        return _date(
          '${text.substring(0, 4)}-${text.substring(4, 6)}-${text.substring(6, 8)}'
          'T${text.substring(8, 10)}:${text.substring(10, 12)}:${text.substring(12, 14)}Z',
        );
    }
    _invalid('unsupported DER scalar');
  }
}

Map<String, Object> _derProfile(Uint8List bytes) {
  if (bytes.isEmpty || bytes.length > _maxProfileBytes) {
    _invalid('invalid DER profile size');
  }
  final List<_Der> roots = _Der.read(bytes);
  if (roots.length != 1) {
    _invalid('trailing DER data');
  }
  var count = 0;
  void bound(_Der value, int depth) {
    if (++count > 65536 || depth > 16) {
      _invalid('oversized or deeply nested DER profile');
    }
    if ((value.tag & 0x20) != 0) {
      for (final _Der child in _Der.read(value.bytes)) {
        bound(child, depth + 1);
      }
    }
  }

  bound(roots.single, 0);
  return _derDictionary(roots.single.children(0x31), top: true);
}

Map<String, Object> _derDictionary(List<_Der> entries, {required bool top}) {
  final seen = <String>{};
  final result = <String, Object>{};
  for (final entry in entries) {
    final List<_Der> pair = entry.children(0x30);
    if (pair.length != 2) {
      _invalid('invalid DER profile entry');
    }
    final String name = pair.first.string();
    if (!seen.add(name)) {
      _invalid('duplicate DER profile claim');
    }
    final _Der value = pair.last;
    if (top && name == 'Entitlements') {
      final List<_Der> wrapper = value.children(0x70);
      if (wrapper.length != 2 || wrapper.first.tag != 2 || wrapper.first.scalar() != 1) {
        _invalid('unsupported DER entitlement version');
      }
      result[name] = _derDictionary(wrapper.last.children(0xb0), top: false);
    } else if ((top ? _claims : _entitlementKeys).contains(name)) {
      result[name] = value.tag == 0x30
          ? value.children(0x30).map((_Der v) => v.scalar()).toList()
          : value.scalar();
    }
  }
  return result;
}

List<String> _strings(Object? value, String claim, {bool allowDuplicates = false}) {
  if (value is! List<Object> ||
      value.isEmpty ||
      value.any((Object v) => v is! String || v.isEmpty)) {
    _invalid('missing or invalid $claim');
  }
  final List<String> result = value.cast<String>();
  if (!allowDuplicates && result.toSet().length != result.length) {
    _invalid('duplicate $claim');
  }
  return result;
}

List<String> _certificates(Object? value, {required bool digests}) {
  if (value is! List<Object> || value.isEmpty || value.length > 256) {
    _invalid('missing or invalid DeveloperCertificates');
  }
  return value.map((Object cert) {
    if (cert is! Uint8List || cert.isEmpty || (digests && cert.length != 32)) {
      _invalid('invalid DeveloperCertificates entry');
    }
    return digests ? Digest(cert).toString() : sha256.convert(cert).toString();
  }).toList();
}

final RegExp _identifier = RegExp(r'^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*$');
final RegExp _prefix = RegExp(r'^[A-Z0-9]{10}$');

bool _authorized(String pattern, String actual) {
  final bool wildcard = pattern.endsWith('.*');
  final String literal = wildcard ? pattern.substring(0, pattern.length - 2) : pattern;
  if (!_identifier.hasMatch(literal)) {
    _invalid('invalid profile identifier wildcard');
  }
  return wildcard ? actual.startsWith('$literal.') : actual == literal;
}

String _matchProfile(
  Map<String, Object> outer,
  Map<String, Object> inner,
  ShorebirdAppleProvisioningHost host,
  DateTime now,
) {
  final List<String> allowed = _certificates(inner['DeveloperCertificates'], digests: true);
  inner['DeveloperCertificates'] = allowed;
  outer['DeveloperCertificates'] = _certificates(outer['DeveloperCertificates'], digests: false);
  // Apple can add ProfileDistributionType only to the authoritative modern form.
  if (outer.containsKey('ProfileDistributionType') &&
      outer['ProfileDistributionType'] != inner['ProfileDistributionType']) {
    _invalid('conflicting distribution type');
  }
  for (final String claim in _claims.where((String key) => key != 'ProfileDistributionType')) {
    if (!const DeepCollectionEquality().equals(outer[claim], inner[claim])) {
      _invalid('signed XML and DER disagree on $claim');
    }
  }
  if (inner['Version'] != 1 ||
      host.leafDerSha256.length != 32 ||
      !allowed.contains(Digest(host.leafDerSha256).toString())) {
    _invalid('unsupported version or application signer is unauthorized');
  }
  final Object? creation = inner['CreationDate'];
  final Object? expiration = inner['ExpirationDate'];
  if (creation is! DateTime ||
      expiration is! DateTime ||
      now.isBefore(creation) ||
      !now.isBefore(expiration)) {
    _invalid('profile is outside its validity period');
  }
  final List<String> platforms = _strings(inner['Platform'], 'Platform');
  final ios = host.platform == 'ios';
  if (!(ios
      ? platforms.contains('iOS')
      : host.platform == 'macos' && platforms.any(const <String>{'OSX', 'macOS'}.contains))) {
    _invalid('platform does not authorize host');
  }
  final Object? ents = inner['Entitlements'];
  if (ents is! Map<String, Object> ||
      !_prefix.hasMatch(host.teamIdentifier) ||
      !_strings(inner['TeamIdentifier'], 'TeamIdentifier').contains(host.teamIdentifier) ||
      ents['com.apple.developer.team-identifier'] != host.teamIdentifier) {
    _invalid('team does not authorize host');
  }
  final String appId = host.applicationIdentifier;
  final String prefix = appId.split('.').first;
  if (!_identifier.hasMatch(host.bundleIdentifier) ||
      !_prefix.hasMatch(prefix) ||
      !_strings(
        inner['ApplicationIdentifierPrefix'],
        'ApplicationIdentifierPrefix',
      ).contains(prefix) ||
      appId != '$prefix.${host.bundleIdentifier}' ||
      host.appGroup != appId) {
    _invalid('application identifier, prefix or private group mismatch');
  }
  final appKey = ios ? 'application-identifier' : 'com.apple.application-identifier';
  final Object? pattern = ents[appKey];
  if (pattern is! String || !_authorized(pattern, appId)) {
    _invalid('application identifier is unauthorized');
  }
  final Object? alternate =
      ents[ios ? 'com.apple.application-identifier' : 'application-identifier'];
  if (alternate != null && alternate != pattern) {
    _invalid('conflicting application identifier entitlements');
  }
  final List<String> groups = ents.containsKey('keychain-access-groups')
      ? _strings(ents['keychain-access-groups'], 'keychain-access-groups')
      : <String>[];
  for (final group in groups) {
    _authorized(group, appId);
  }
  for (final String group in host.keychainGroups) {
    if (!_identifier.hasMatch(group) || !groups.any((String entry) => _authorized(entry, group))) {
      _invalid('explicit keychain group is unauthorized');
    }
  }
  for (final key in <String>['get-task-allow', 'com.apple.security.get-task-allow']) {
    if (ents.containsKey(key) && ents[key] != false) {
      _invalid('development provisioning cannot authorize distribution');
    }
  }
  final Object? all = inner['ProvisionsAllDevices'];
  if (all != null && all is! bool) {
    _invalid('invalid ProvisionsAllDevices');
  }
  final bool limited = inner.containsKey('ProvisionedDevices');
  if (limited) {
    // Apple-issued profiles can repeat a device identifier in both signed lists.
    _strings(inner['ProvisionedDevices'], 'ProvisionedDevices', allowDuplicates: true);
    if (all == true) {
      _invalid('conflicting device restrictions');
    }
  }
  return switch ((host.platform, host.signerClass)) {
    ('macos', 'developer-id-application') when all == true => 'developer-id-application',
    ('macos', 'mac-app-store-submission') when all == null && !limited =>
      'mac-app-store-submission',
    ('ios', 'ios-device-distribution') when all == true => 'ios-in-house-distribution',
    ('ios', 'ios-device-distribution') when limited => 'ios-device-limited-distribution',
    ('ios', 'ios-device-distribution') when all == null => 'ios-app-store-submission',
    _ => _invalid('distribution channel does not authorize the verified host signer'),
  };
}

// Exact Apple PKI roots are part of the publisher snapshot.
const _productionAnchors = <String, String>{
  // https://www.apple.com/appleca/AppleIncRootCertificate.cer
  'b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024':
      'MIIEuzCCA6OgAwIBAgIBAjANBgkqhkiG9w0BAQUFADBiMQswCQYDVQQGEwJVUzETMBEGA1UEChMKQXBwbGUgSW5jLjEm'
      'MCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkxFjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwHhcNMDYw'
      'NDI1MjE0MDM2WhcNMzUwMjA5MjE0MDM2WjBiMQswCQYDVQQGEwJVUzETMBEGA1UEChMKQXBwbGUgSW5jLjEmMCQGA1UE'
      'CxMdQXBwbGUgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkxFjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwggEiMA0GCSqGSIb3'
      'DQEBAQUAA4IBDwAwggEKAoIBAQDkkakJH5HbHkdQ6wXtXnmELes2oldMVeyLGYne+Uts9QerIjAC6Bg++FAJ039BqJj5'
      '0cpmnCRrEdCju+QbKsMflZ56DKRHi1vUFjczy8QPTc4UadHJGXL1XQ7Vf1+b8iUDulWPTV0N8WQ1IxVLFVkds5T39pye'
      'z1C6wVhQZ48ItCD3y6wsIG9wtj8BMIy3Q88PnT3zK0koGsj+zrW5DtleHNbLPbU6rfQPDgCSC7EhFi501TwN22IWq6Nx'
      'kkdTVcGvL0Gz+PvjcM3mo0xFfh9Ma1CWQYnEdGILEINBhzOKgbEwWOxaBDKMaLOPHd5lc/9nXmW8Sdh2nzMUZaF3lMkt'
      'AgMBAAGjggF6MIIBdjAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUK9BpR5R2Cf70a40u'
      'QKb3R01/CF4wHwYDVR0jBBgwFoAUK9BpR5R2Cf70a40uQKb3R01/CF4wggERBgNVHSAEggEIMIIBBDCCAQAGCSqGSIb3'
      'Y2QFATCB8jAqBggrBgEFBQcCARYeaHR0cHM6Ly93d3cuYXBwbGUuY29tL2FwcGxlY2EvMIHDBggrBgEFBQcCAjCBthqB'
      's1JlbGlhbmNlIG9uIHRoaXMgY2VydGlmaWNhdGUgYnkgYW55IHBhcnR5IGFzc3VtZXMgYWNjZXB0YW5jZSBvZiB0aGUg'
      'dGhlbiBhcHBsaWNhYmxlIHN0YW5kYXJkIHRlcm1zIGFuZCBjb25kaXRpb25zIG9mIHVzZSwgY2VydGlmaWNhdGUgcG9s'
      'aWN5IGFuZCBjZXJ0aWZpY2F0aW9uIHByYWN0aWNlIHN0YXRlbWVudHMuMA0GCSqGSIb3DQEBBQUAA4IBAQBcNplMLXi3'
      '7Yyb3PN3m/J20ncwT8EfhYOFG5k9RzfyqZtAjizUsZAS2L70c5vu0mQPy3lPNNiiPvl4/2vIB+x9OYOLUyDTOMSxv5pP'
      'Cmv/K/xZpwUJfBdAVhEedNO3iyM7R6PVbyTi69G3cN8PReEnyvFteO3ntRcXqNx+IjXKJdXZD9Zr1KIkIxH3oayPc4Fg'
      'xhtbCS+SsvhESPBgOJ4V9T0mZyCKM2r3DYLP3uujL/lTaltkwGMzd/c6ByxW69oPIQ7aunMZT7XZNn/Bh1XZp5m5MkL7'
      '2NVxnn6hUrcbvZNCJBIqxw8dtk2cXmPIS4AXUKqK1drk/NAJBzewdXUh',
  // https://www.apple.com/certificateauthority/AppleRootCA-G2.cer
  'c2b9b042dd57830e7d117dac55ac8ae19407d38e41d88f3215bc3a890444a050':
      'MIIFkjCCA3qgAwIBAgIIAeDltYNno+AwDQYJKoZIhvcNAQEMBQAwZzEbMBkGA1UEAwwSQXBwbGUgUm9vdCBDQSAtIEcy'
      'MSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UE'
      'BhMCVVMwHhcNMTQwNDMwMTgxMDA5WhcNMzkwNDMwMTgxMDA5WjBnMRswGQYDVQQDDBJBcHBsZSBSb290IENBIC0gRzIx'
      'JjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9yaXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQG'
      'EwJVUzCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBANgREkhI2imKScUcx+xuM23+TfvgHN6sXuI2pyT5f1Br'
      'TM65MFQn5bPW7SXmMLYFN14UIhHF6Kob0vuy0gmVOKTvKkmMXT5xZgM4+xb1hYjkWpIMBDLyyED7Ul+f9sDx47pFoFDV'
      'Eovy3d6RhiPw9bZyLgHaC/YuOQhfGaFjQQscp5TBhsRTL3b2CtcM0YM/GlMZ81fVJ3/8E7j4ko380yhDPLVoACVdJ2LT'
      '3VXdRCCQgzWTxb+4Gftr49wIQuavbfqeQMpOhYV4SbHXw8EwOTKrfl+q04tvny0aIWhwZ7Oj8ZhBbZF8+NfbqOdfIRqM'
      'M78xdLe40fTgIvS/cjTf94FNcX1RoeKz8NMoFnNvzcytN31O661A4T+B/fc9Cj6i8b0xlilZ3MIZgIxbdMYs0xBTJh0U'
      'T8TUgWY8h2czJxQI6bR3hDRSj4n4aJgXv8O7qhOTH11UL6jHfPsNFL4VPSQ08prcdUFmIrQB1guvkJ4M6mL4m1k8COKW'
      'NORj3rw31OsMiANDC1CvoDTdUE0V+1ok2Az6DGOeHwOx4e7hqkP0ZmUoNwIx7wHHHtHMn23KVDpA287PT0aLSmWaasZo'
      'bNfMmRtHsHLDd4/E92GcdB/O/WuhwpyUgquUoue9G7q5cDmVF8Up8zlYNPXEpMZ7YLlmQ1A/bmH8DvmGqmAMQ0uVAgMB'
      'AAGjQjBAMB0GA1UdDgQWBBTEmRNsGAPCe8CjoA1/coB6HHcmjTAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIB'
      'BjANBgkqhkiG9w0BAQwFAAOCAgEAUabz4vS4PZO/Lc4Pu1vhVRROTtHlznldgX/+tvCHM/jvlOV+3Gp5pxy+8JS3ptEw'
      'nMgNCnWefZKVfhidfsJxaXwU6s+DDuQUQp50DhDNqxq6EWGBeNjxtUVAeKuowM77fWM3aPbn+6/Gw0vsHzYmE1SGlHKy'
      '6gLti23kDKaQwFd1z4xCfVzmMX3zybKSaUYOiPjjLUKyOKimGY3xn83uamW8GrAlvacp/fQ+onVJv57byfenHmOZ4VxG'
      '/5IFjPoeIPmGlFYl5bRXOJ3riGQUIUkhOb9iZqmxospvPyFgxYnURTbImHy99v6ZSYA7LNKmp4gDBDEZt7Y6YUX6yfIj'
      'yGNzv1aJMbDZfGKnexWoiIqrOEDCzBL/FePwN983csvMmOa/orz6JopxVtfnJBtIRD6e/J/JzBrsQzwBvDR4yGn1xuZW'
      '7AYJNpDrFEobXsmII9oDMJELuDY++ee1KG++P+w8j2Ud5cAeh6Squpj9kuNsJnfdBrRkBof0Tta6SqoWqPQFZ2aWuuJV'
      'ecMsXUmPgEkrihLHdoBR37q9ZV0+N0djMenl9MU/S60EinpxLK8JQzcPqOMyT/RFtm2XNuyE9QoB6he7hY1Ck3DDUOUU'
      'i78/w0EP3SIEIwiKum1xRKtzCTrJ+VKACd+66eYWyi4uTLLT3OUEVLLUNIAytbwPF+E=',
  // https://www.apple.com/certificateauthority/AppleRootCA-G3.cer
  '63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179':
      'MIICQzCCAcmgAwIBAgIILcX8iNLFS5UwCgYIKoZIzj0EAwMwZzEbMBkGA1UEAwwSQXBwbGUgUm9vdCBDQSAtIEczMSYw'
      'JAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMC'
      'VVMwHhcNMTQwNDMwMTgxOTA2WhcNMzkwNDMwMTgxOTA2WjBnMRswGQYDVQQDDBJBcHBsZSBSb290IENBIC0gRzMxJjAk'
      'BgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9yaXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJV'
      'UzB2MBAGByqGSM49AgEGBSuBBAAiA2IABJjpLz1AcqTtkyJygRMc3RCV8cWjTnHcFBbZDuWmBSp3ZHtfTjjTuxxEtX/1'
      'H7YyYl3J6YRbTzBPEVoA/VhYDKX1DyxNB0cTddqXl5dvMVztK517IDvYuVTZXpmkOlEKMaNCMEAwHQYDVR0OBBYEFLuw'
      '3qFYM4iapIqZ3r6966/ayySrMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMDA2gAMGUC'
      'MQCD6cHEFl4aXTQY2e3v9GwOAEZLuN+yRhHFD/3meoyhpmvOwgPUnPWTxnS4at+qIxUCMG1mihDK1A3UT82NQz60imOl'
      'M27jbdoXt2QfyFMm+YhidDkLF1vLUagM6BgD56KyKA==',
};

typedef _Ref = Pointer<Void>;
typedef _Out = Pointer<_Ref>;
typedef _ModernSigner = ({String leaf, String intermediate, String root});

// Pins from the evaluated DER-Encoded-Profile signing family. A new
// certificate needs its own provisioning-role evidence before admission.
const _ModernSigner _modernSigner = (
  root: '63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179',
  intermediate: '7da79ba48b1c160852433c15a684dfe4747b81d1720787c339609cab7c68326c',
  leaf: 'bedc2ee628a166d4b0e1a63bae96efb80c3736f30fb78b9a93ddd4096049a809',
);

final class _AppleSecurity {
  _AppleSecurity(this.arena);
  final Arena arena;
  final DynamicLibrary cf = DynamicLibrary.open(
    '/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation',
  );
  final DynamicLibrary sec = DynamicLibrary.open(
    '/System/Library/Frameworks/Security.framework/Security',
  );

  late final void Function(_Ref) release = cf
      .lookupFunction<Void Function(_Ref), void Function(_Ref)>('CFRelease');
  late final _Ref Function(_Ref, _Out, int, _Ref) arrayCreate = cf
      .lookupFunction<
        _Ref Function(_Ref, _Out, IntPtr, _Ref),
        _Ref Function(_Ref, _Out, int, _Ref)
      >('CFArrayCreate');
  late final _Ref Function(_Ref, int) arrayAt = cf
      .lookupFunction<_Ref Function(_Ref, IntPtr), _Ref Function(_Ref, int)>(
        'CFArrayGetValueAtIndex',
      );
  late final int Function(_Ref) arraySize = cf
      .lookupFunction<IntPtr Function(_Ref), int Function(_Ref)>('CFArrayGetCount');
  late final _Ref Function(_Ref, Pointer<Uint8>, int) dataCreate = cf
      .lookupFunction<
        _Ref Function(_Ref, Pointer<Uint8>, IntPtr),
        _Ref Function(_Ref, Pointer<Uint8>, int)
      >('CFDataCreate');
  late final int Function(_Ref) dataSize = cf
      .lookupFunction<IntPtr Function(_Ref), int Function(_Ref)>('CFDataGetLength');
  late final Pointer<Uint8> Function(_Ref) dataPtr = cf
      .lookupFunction<Pointer<Uint8> Function(_Ref), Pointer<Uint8> Function(_Ref)>(
        'CFDataGetBytePtr',
      );
  late final _Ref Function(_Ref, Pointer<Utf8>, int) stringCreate = cf
      .lookupFunction<
        _Ref Function(_Ref, Pointer<Utf8>, Uint32),
        _Ref Function(_Ref, Pointer<Utf8>, int)
      >('CFStringCreateWithCString');
  late final int Function(_Ref, _Ref) equal = cf
      .lookupFunction<Uint8 Function(_Ref, _Ref), int Function(_Ref, _Ref)>('CFEqual');
  late final _Ref Function(_Ref, _Ref) dictionaryAt = cf
      .lookupFunction<_Ref Function(_Ref, _Ref), _Ref Function(_Ref, _Ref)>('CFDictionaryGetValue');
  late final int Function(_Ref) typeId = cf
      .lookupFunction<UintPtr Function(_Ref), int Function(_Ref)>('CFGetTypeID');
  late final int Function() dictionaryId = cf.lookupFunction<UintPtr Function(), int Function()>(
    'CFDictionaryGetTypeID',
  );
  late final int Function() numberId = cf.lookupFunction<UintPtr Function(), int Function()>(
    'CFNumberGetTypeID',
  );
  late final int Function(_Ref, int, Pointer<Int32>) numberValue = cf
      .lookupFunction<
        Uint8 Function(_Ref, IntPtr, Pointer<Int32>),
        int Function(_Ref, int, Pointer<Int32>)
      >('CFNumberGetValue');
  late final _Ref Function(_Ref, double) dateCreate = cf
      .lookupFunction<_Ref Function(_Ref, Double), _Ref Function(_Ref, double)>('CFDateCreate');

  late final _Ref Function(_Ref, _Ref) certificate = sec
      .lookupFunction<_Ref Function(_Ref, _Ref), _Ref Function(_Ref, _Ref)>(
        'SecCertificateCreateWithData',
      );
  late final _Ref Function(_Ref) certificateData = sec
      .lookupFunction<_Ref Function(_Ref), _Ref Function(_Ref)>('SecCertificateCopyData');
  late final int Function(_Ref, _Out) certificateName = sec
      .lookupFunction<Int32 Function(_Ref, _Out), int Function(_Ref, _Out)>(
        'SecCertificateCopyCommonName',
      );
  late final _Ref Function(_Ref, _Ref, _Out) certificateValues = sec
      .lookupFunction<_Ref Function(_Ref, _Ref, _Out), _Ref Function(_Ref, _Ref, _Out)>(
        'SecCertificateCopyValues',
      );
  late final _Ref Function() basicPolicy = sec.lookupFunction<_Ref Function(), _Ref Function()>(
    'SecPolicyCreateBasicX509',
  );
  late final _Ref Function(int) revocationPolicy = sec
      .lookupFunction<_Ref Function(UintPtr), _Ref Function(int)>('SecPolicyCreateRevocation');
  late final int Function(_Ref, _Ref) setAnchors = sec
      .lookupFunction<Int32 Function(_Ref, _Ref), int Function(_Ref, _Ref)>(
        'SecTrustSetAnchorCertificates',
      );
  late final int Function(_Ref, int) anchorsOnly = sec
      .lookupFunction<Int32 Function(_Ref, Uint8), int Function(_Ref, int)>(
        'SecTrustSetAnchorCertificatesOnly',
      );
  late final int Function(_Ref, _Ref) setVerifyDate = sec
      .lookupFunction<Int32 Function(_Ref, _Ref), int Function(_Ref, _Ref)>(
        'SecTrustSetVerifyDate',
      );
  late final int Function(_Ref, int) setNetwork = sec
      .lookupFunction<Int32 Function(_Ref, Uint8), int Function(_Ref, int)>(
        'SecTrustSetNetworkFetchAllowed',
      );
  late final bool Function(_Ref, _Out) evaluate = sec
      .lookupFunction<Bool Function(_Ref, _Out), bool Function(_Ref, _Out)>(
        'SecTrustEvaluateWithError',
      );
  late final _Ref Function(_Ref) chain = sec
      .lookupFunction<_Ref Function(_Ref), _Ref Function(_Ref)>('SecTrustCopyCertificateChain');

  late final int Function(_Out) decoderCreate = sec
      .lookupFunction<Int32 Function(_Out), int Function(_Out)>('CMSDecoderCreate');
  late final int Function(_Ref, Pointer<Uint8>, int) decoderUpdate = sec
      .lookupFunction<
        Int32 Function(_Ref, Pointer<Uint8>, Size),
        int Function(_Ref, Pointer<Uint8>, int)
      >('CMSDecoderUpdateMessage');
  late final int Function(_Ref) decoderFinish = sec
      .lookupFunction<Int32 Function(_Ref), int Function(_Ref)>('CMSDecoderFinalizeMessage');
  late final int Function(_Ref, Pointer<Size>) signerCount = sec
      .lookupFunction<Int32 Function(_Ref, Pointer<Size>), int Function(_Ref, Pointer<Size>)>(
        'CMSDecoderGetNumSigners',
      );
  late final int Function(_Ref, int, _Ref, int, Pointer<Uint32>, _Out, Pointer<Int32>)
  signerStatus = sec
      .lookupFunction<
        Int32 Function(_Ref, Size, _Ref, Uint8, Pointer<Uint32>, _Out, Pointer<Int32>),
        int Function(_Ref, int, _Ref, int, Pointer<Uint32>, _Out, Pointer<Int32>)
      >('CMSDecoderCopySignerStatus');
  late final int Function(_Ref, _Out) content = sec
      .lookupFunction<Int32 Function(_Ref, _Out), int Function(_Ref, _Out)>(
        'CMSDecoderCopyContent',
      );

  _Ref own(_Ref value) {
    if (value == nullptr) {
      _invalid('system security API returned no result');
    }
    return arena.using(value, release);
  }

  void check(int status, String operation) {
    if (status != 0) {
      _invalid('$operation failed (OSStatus $status)');
    }
  }

  _Ref copyOut(String operation, int Function(_Out) call) {
    final _Out result = arena<_Ref>();
    final int status = call(result);
    if (result.value != nullptr) {
      arena.using(result.value, release);
    }
    check(status, operation);
    if (result.value == nullptr) {
      _invalid('$operation returned no result');
    }
    return result.value;
  }

  _Ref array(List<_Ref> values) {
    final _Out elements = arena<_Ref>(values.length);
    for (var i = 0; i < values.length; i++) {
      elements[i] = values[i];
    }
    // SecCertificateCopyValues searches this array for its own CFString OIDs.
    // CFType callbacks compare equal strings from separate allocations.
    return own(
      arrayCreate(nullptr, elements, values.length, cf.lookup<Void>('kCFTypeArrayCallBacks')),
    );
  }

  Pointer<Uint8> buffer(Uint8List bytes) {
    final Pointer<Uint8> ptr = arena<Uint8>(bytes.length);
    ptr.asTypedList(bytes.length).setAll(0, bytes);
    return ptr;
  }

  Uint8List bytesOf(_Ref data) {
    final int size = dataSize(data);
    final Pointer<Uint8> ptr = dataPtr(data);
    if (size <= 0 || size > _maxProfileBytes || ptr == nullptr) {
      _invalid('invalid encapsulated content size');
    }
    return Uint8List.fromList(ptr.asTypedList(size));
  }

  _Ref anchorArray(Map<String, String> roots) {
    final certificates = <_Ref>[];
    for (final MapEntry<String, String> entry in roots.entries) {
      final Uint8List bytes = base64.decode(entry.value);
      if (sha256.convert(bytes).toString() != entry.key) {
        _invalid('pinned trust root digest mismatch');
      }
      final _Ref data = own(dataCreate(nullptr, buffer(bytes), bytes.length));
      certificates.add(own(certificate(nullptr, data)));
    }
    return array(certificates);
  }

  _Ref cfString(String value) =>
      own(stringCreate(nullptr, value.toNativeUtf8(allocator: arena), 0x08000100));

  bool commonName(_Ref cert, String expected) {
    final _Ref name = copyOut(
      'SecCertificateCopyCommonName',
      (_Out out) => certificateName(cert, out),
    );
    return equal(name, cfString(expected)) != 0;
  }

  _Ref values(_Ref cert, List<String> keys) =>
      own(certificateValues(cert, array(keys.map(cfString).toList()), nullptr));

  bool marker(_Ref fields, String oid) => dictionaryAt(fields, cfString(oid)) != nullptr;

  bool digitalSignature(_Ref fields) {
    final _Ref usage = dictionaryAt(fields, sec.lookup<_Ref>('kSecOIDKeyUsage').value);
    if (usage == nullptr || typeId(usage) != dictionaryId()) {
      return false;
    }
    final _Ref value = dictionaryAt(usage, sec.lookup<_Ref>('kSecPropertyKeyValue').value);
    final Pointer<Int32> flags = arena<Int32>();
    // kCFNumberSInt32Type (3), kSecKeyUsageDigitalSignature (bit 0).
    return value != nullptr &&
        typeId(value) == numberId() &&
        numberValue(value, 3, flags) != 0 &&
        (flags.value & 1) != 0;
  }

  String fingerprint(_Ref cert) => sha256.convert(bytesOf(own(certificateData(cert)))).toString();

  void checkRole(
    _Ref path,
    Iterable<String> roots,
    String platform,
    _ModernSigner signer, {
    required bool nested,
  }) {
    if (arraySize(path) != 3) {
      _invalid('unexpected provisioning signer chain length');
    }
    final _Ref leaf = arrayAt(path, 0);
    final _Ref intermediate = arrayAt(path, 1);
    final String root = fingerprint(arrayAt(path, 2));
    if (!roots.contains(root)) {
      _invalid('unexpected evaluated trust anchor');
    }
    if (nested) {
      const leafOid = '1.2.840.113635.100.12.19';
      const issuerOid = '1.2.840.113635.100.6.2.17';
      final _Ref fields = values(leaf, <String>[leafOid, '2.5.29.15']);
      if (root != signer.root ||
          fingerprint(intermediate) != signer.intermediate ||
          fingerprint(leaf) != signer.leaf ||
          !commonName(leaf, 'WWDR Provisioning Profile Signing') ||
          !commonName(intermediate, 'Apple System Integration CA 4')) {
        _invalid('unrecognized DER provisioning signer chain');
      }
      requireProvisioningExtensions(fields, intermediate, leafOid, issuerOid);
    } else if (platform == 'ios') {
      if (!commonName(intermediate, 'Apple iPhone Certification Authority') ||
          !commonName(leaf, 'Apple iPhone OS Provisioning Profile Signing')) {
        _invalid('unauthorized iOS provisioning signer');
      }
    } else {
      const leafOid = '1.2.840.113635.100.4.11';
      const issuerOid = '1.2.840.113635.100.6.2.1';
      final _Ref fields = values(leaf, <String>[leafOid, '2.5.29.15']);
      requireProvisioningExtensions(fields, intermediate, leafOid, issuerOid);
    }
  }

  void requireProvisioningExtensions(
    _Ref fields,
    _Ref intermediate,
    String leafOid,
    String issuerOid,
  ) {
    if (!digitalSignature(fields)) {
      _invalid('provisioning signer lacks digitalSignature key usage');
    }
    if (!marker(fields, leafOid)) {
      _invalid('provisioning signer lacks required extension $leafOid');
    }
    if (!marker(values(intermediate, <String>[issuerOid]), issuerOid)) {
      _invalid('provisioning issuer lacks required extension $issuerOid');
    }
  }

  Uint8List verifyCms(
    Uint8List bytes,
    _Ref roots,
    Iterable<String> rootDigests,
    String platform,
    DateTime now,
    _ModernSigner signer, {
    required bool nested,
  }) {
    final _Ref decoder = copyOut('CMSDecoderCreate', decoderCreate);
    check(decoderUpdate(decoder, buffer(bytes), bytes.length), 'CMSDecoderUpdateMessage');
    check(decoderFinish(decoder), 'CMSDecoderFinalizeMessage');
    final Pointer<Size> count = arena<Size>();
    check(signerCount(decoder, count), 'CMSDecoderGetNumSigners');
    if (count.value != 1) {
      _invalid('expected exactly one CMS signer');
    }
    final _Ref policies = array(<_Ref>[
      own(basicPolicy()),
      if (nested || platform == 'macos') own(revocationPolicy(1)), // kSecRevocationOCSPMethod
    ]);
    final Pointer<Uint32> status = arena<Uint32>();
    final _Ref trust = copyOut(
      'CMSDecoderCopySignerStatus',
      (_Out out) => signerStatus(decoder, 0, policies, 0, status, out, nullptr),
    );
    if (status.value != 1) {
      // kCMSSignerValid
      _invalid('invalid CMS content signature');
    }
    check(setAnchors(trust, roots), 'SecTrustSetAnchorCertificates');
    check(anchorsOnly(trust, 1), 'SecTrustSetAnchorCertificatesOnly');
    // CMSDecoder may select the CMS signing time. Verify validity against the
    // publisher clock, independent of any date supplied by the message.
    final double seconds =
        now.difference(DateTime.utc(2001)).inMicroseconds / Duration.microsecondsPerSecond;
    check(setVerifyDate(trust, own(dateCreate(nullptr, seconds))), 'SecTrustSetVerifyDate');
    check(
      setNetwork(trust, nested || platform == 'macos' ? 1 : 0),
      'SecTrustSetNetworkFetchAllowed',
    );
    if (!evaluate(trust, nullptr)) {
      _invalid('CMS signer trust evaluation failed');
    }
    checkRole(own(chain(trust)), rootDigests, platform, signer, nested: nested);
    return bytesOf(copyOut('CMSDecoderCopyContent', (_Out out) => content(decoder, out)));
  }
}
