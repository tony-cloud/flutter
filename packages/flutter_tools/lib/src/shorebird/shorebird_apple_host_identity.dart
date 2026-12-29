// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';
import 'dart:typed_data';

import 'package:xml/xml.dart';

const kShorebirdAppleInstallationGroup = 'ShorebirdInstallationKeyAccessGroup';
const _appleIdentityKeys = <String>{
  'CFBundleIdentifier',
  'CFBundleExecutable',
  'CFBundleSupportedPlatforms',
  kShorebirdAppleInstallationGroup,
};

Never _invalidPlist() => throw const FormatException('invalid Apple identity property list');

/// Reject ambiguous raw identity keys before the platform plist parser
/// converts the top-level dictionary to a map.
void verifyShorebirdAppleInfoKeys(Uint8List raw) {
  if (raw.isEmpty || raw.length > 512 * 1024) {
    _invalidPlist();
  }
  final bool binary =
      raw.length >= 8 && ascii.decode(raw.take(8).toList(), allowInvalid: true) == 'bplist00';
  final Iterable<String> keys = binary
      ? _BinaryPlistKeys(raw).read()
      : _xmlDictionary(utf8.decode(raw)).keys;
  final seen = <String>{};
  for (final key in keys) {
    if (!seen.add(key) ||
        _appleIdentityKeys.any(
          (String name) => key.startsWith('$name-') || key.startsWith('$name~'),
        )) {
      _invalidPlist();
    }
  }
  if (!seen.contains('CFBundleIdentifier')) {
    _invalidPlist();
  }
}

Map<String, XmlElement> _xmlDictionary(String contents) {
  try {
    final XmlElement root = XmlDocument.parse(contents).rootElement;
    final List<XmlElement> objects = root.childElements.toList();
    if (root.name.local != 'plist' || objects.length != 1 || objects.single.name.local != 'dict') {
      _invalidPlist();
    }
    final List<XmlElement> pairs = objects.single.childElements.toList();
    if (pairs.length.isOdd) {
      _invalidPlist();
    }
    final result = <String, XmlElement>{};
    for (var i = 0; i < pairs.length; i += 2) {
      final XmlElement key = pairs[i];
      if (key.name.local != 'key' ||
          key.childElements.isNotEmpty ||
          result.containsKey(key.innerText)) {
        _invalidPlist();
      }
      result[key.innerText] = pairs[i + 1];
    }
    return result;
  } on XmlException {
    _invalidPlist();
  }
}

/// Claims read from one independently verified main executable slice.
typedef ShorebirdAppleHostIdentity = ({
  String applicationId,
  String bundleId,
  List<String> keychainGroups,
});

ShorebirdAppleHostIdentity verifyShorebirdAppleHostIdentity({
  required Map<String, Object> info,
  required String signedEntitlements,
  required String team,
  required bool ios,
}) {
  final Object? bundleId = info['CFBundleIdentifier'];
  if (bundleId is! String ||
      bundleId.length > 255 ||
      !RegExp(r'^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*$').hasMatch(bundleId)) {
    throw const FormatException('invalid signed main bundle identifier');
  }
  if (signedEntitlements.isEmpty || signedEntitlements.length > 512 * 1024) {
    throw const FormatException('invalid signed entitlements');
  }
  final Map<String, XmlElement> claims = _xmlDictionary(signedEntitlements);
  String? stringClaim(String name) {
    final XmlElement? value = claims[name];
    if (value == null) {
      return null;
    }
    if (value.name.local != 'string' || value.childElements.isNotEmpty) {
      _invalidPlist();
    }
    return value.innerText;
  }

  final String? applicationId = stringClaim(
    ios ? 'application-identifier' : 'com.apple.application-identifier',
  );
  final String? alternate = stringClaim(
    ios ? 'com.apple.application-identifier' : 'application-identifier',
  );
  final String? claimedTeam = stringClaim('com.apple.developer.team-identifier');
  if (applicationId == null ||
      !RegExp(r'^[A-Z0-9]{10}\.').hasMatch(applicationId) ||
      applicationId.substring(11) != bundleId ||
      alternate != null && alternate != applicationId ||
      claimedTeam != null && claimedTeam != team ||
      ios && info[kShorebirdAppleInstallationGroup] != applicationId) {
    throw const FormatException(
      'the sealed application identifier or private Keychain group differs',
    );
  }
  for (final key in <String>['get-task-allow', 'com.apple.security.get-task-allow']) {
    if (claims[key] case final XmlElement value when value.name.local != 'false') {
      throw const FormatException('a production Apple app must disable task debugging');
    }
  }
  final groups = <String>{};
  if (claims['keychain-access-groups'] case final XmlElement array) {
    if (array.name.local != 'array') {
      _invalidPlist();
    }
    for (final XmlElement item in array.childElements) {
      final String group = item.innerText;
      if (item.name.local != 'string' ||
          item.childElements.isNotEmpty ||
          group.length > 255 ||
          !RegExp(r'^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*$').hasMatch(group) ||
          !groups.add(group)) {
        _invalidPlist();
      }
    }
  }
  return (
    applicationId: applicationId,
    bundleId: bundleId,
    keychainGroups: groups.toList()..sort(),
  );
}

/// Reads just the original dictionary keys. Native plist parsing still
/// supplies the values, after the raw dictionary has proved unambiguous.
class _BinaryPlistKeys {
  _BinaryPlistKeys(this.raw) : bytes = ByteData.sublistView(raw);

  final Uint8List raw;
  final ByteData bytes;
  late final int _table;
  late final int _objects;
  late final int _references;
  late final int _offsets;

  // The following uses sync* because validation stops decoding keys at the first duplicate.
  Iterable<String> read() sync* {
    final int trailer = raw.length - 32;
    if (trailer < 8) {
      _invalidPlist();
    }
    _offsets = raw[trailer + 6];
    _references = raw[trailer + 7];
    _objects = _unsigned(trailer + 8, 8, raw.length);
    final int root = _unsigned(trailer + 16, 8, raw.length);
    _table = _unsigned(trailer + 24, 8, raw.length);
    if (_offsets < 1 ||
        _offsets > 8 ||
        _references < 1 ||
        _references > 8 ||
        _objects == 0 ||
        _objects > 65536 ||
        _table < 8 ||
        _table + _objects * _offsets != trailer) {
      _invalidPlist();
    }
    final int dict = _objectOffset(root);
    if (raw[dict] >> 4 != 0xd) {
      _invalidPlist();
    }
    final (int count, int start) = _length(dict);
    if (count > _objects || start + 2 * count * _references > _table) {
      _invalidPlist();
    }
    for (var i = 0; i < count; i++) {
      final int index = _unsigned(start + i * _references, _references, _table);
      final int offset = _objectOffset(index);
      final int kind = raw[offset] >> 4;
      final (int size, int data) = _length(offset);
      if (size > 1024 || data + (kind == 0x6 ? size * 2 : size) > _table) {
        _invalidPlist();
      }
      switch (kind) {
        case 0x5:
          yield ascii.decode(raw.sublist(data, data + size));
        case 0x6:
          yield String.fromCharCodes(<int>[
            for (var i = 0; i < size; i++) bytes.getUint16(data + 2 * i),
          ]);
        case 0x7:
          yield utf8.decode(raw.sublist(data, data + size));
        default:
          _invalidPlist();
      }
    }
  }

  int _objectOffset(int index) {
    if (index >= _objects) {
      _invalidPlist();
    }
    final int offset = _unsigned(_table + index * _offsets, _offsets, raw.length - 32);
    if (offset < 8 || offset >= _table) {
      _invalidPlist();
    }
    return offset;
  }

  (int, int) _length(int offset) {
    final int short = raw[offset] & 0x0f;
    if (short != 0x0f) {
      return (short, offset + 1);
    }
    final int markerAt = offset + 1;
    if (markerAt >= _table || raw[markerAt] >> 4 != 1 || (raw[markerAt] & 0x0f) > 3) {
      _invalidPlist();
    }
    final int width = 1 << (raw[markerAt] & 0x0f);
    return (_unsigned(offset + 2, width, _table), offset + 2 + width);
  }

  int _unsigned(int offset, int width, int end) {
    if (offset < 0 || offset + width > end) {
      _invalidPlist();
    }
    var result = 0;
    for (var i = 0; i < width; i++) {
      if (result > 0x400000) {
        _invalidPlist();
      }
      result = (result << 8) | raw[offset + i];
    }
    return result;
  }
}
