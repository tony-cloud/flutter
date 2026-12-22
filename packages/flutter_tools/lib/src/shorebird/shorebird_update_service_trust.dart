// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:collection';
import 'dart:convert';
import 'dart:io' show InternetAddress, InternetAddressType;
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';
import 'package:collection/collection.dart';
import 'package:x509/x509.dart' as x509;
import 'package:yaml/yaml.dart';

import 'shorebird_ed25519.dart';

const kShorebirdUpdateServiceCaDer = 'update_service_ca_der';
const kShorebirdUpdateServiceSpkiPins = 'update_service_spki_pins';
const _kSpkiPinPrefix = 'sha256/';
const _kMinSpkiPins = 2;
const _kMaxSpkiPins = 8;
const _kMaxSpkiPinsBytes = 512;

/// Reads the opted-in first-party origin from its canonical signed spelling.
Uri validateShorebirdPrivateUpdateBase(Object? value) {
  Never invalid() => throw const FormatException(
    'update_service_ca_der requires an explicit canonical HTTPS base_url',
  );

  if (value is! String) {
    invalid();
  }
  final RegExpMatch? parts = RegExp(
    r'^https://(\[[0-9a-f:.]+\]|[a-z0-9.-]+)'
    r'(?::([1-9][0-9]{0,4}))?(/(?:[A-Za-z0-9._~-]+/)*[A-Za-z0-9._~-]*)?$',
  ).firstMatch(value);
  if (parts == null || parts.end != value.length) {
    invalid();
  }
  final String host = parts.group(1)!;
  final String? port = parts.group(2);
  if (port != null && (port == '443' || int.parse(port) > 65535)) {
    invalid();
  }
  if (host.startsWith('[')) {
    final String literal = host.substring(1, host.length - 1);
    final InternetAddress? address = InternetAddress.tryParse(literal);
    if (address?.type != InternetAddressType.IPv6 ||
        _canonicalIpv6(address!.rawAddress) != literal) {
      invalid();
    }
  } else {
    final List<String> labels = host.split('.');
    if (RegExp(r'^(?:[0-9]+|0x[0-9a-f]*)$').hasMatch(labels.last)) {
      if (labels.length != 4 ||
          labels.any(
            (String label) =>
                !RegExp(r'^(0|[1-9][0-9]{0,2})$').hasMatch(label) || int.parse(label) > 255,
          )) {
        invalid();
      }
    } else if (host.length > 253 ||
        labels.any(
          (String label) => !RegExp(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$').hasMatch(label),
        )) {
      invalid();
    }
  }
  final String? prefix = parts.group(3);
  if (prefix != null &&
      prefix.split('/').any((String segment) => segment == '.' || segment == '..')) {
    invalid();
  }
  return Uri.parse(value);
}

String _canonicalIpv6(Uint8List bytes) {
  if (bytes.take(10).every((int byte) => byte == 0) && bytes[10] == 255 && bytes[11] == 255) {
    return '::ffff:${bytes.skip(12).join('.')}';
  }
  final words = <int>[
    for (var offset = 0; offset < 16; offset += 2) bytes[offset] * 256 + bytes[offset + 1],
  ];
  var longest = 1;
  int? start;
  for (var index = 0; index < words.length;) {
    if (words[index] != 0) {
      index++;
      continue;
    }
    final runStart = index;
    while (index < words.length && words[index] == 0) {
      index++;
    }
    if (index - runStart > longest) {
      start = runStart;
      longest = index - runStart;
    }
  }
  final List<String> hex = words.map((int word) => word.toRadixString(16)).toList();
  if (start == null) {
    return hex.join(':');
  }
  return '${hex.take(start).join(':')}::${hex.skip(start + longest).join(':')}';
}

/// Extracts the exact flat YAML scalar, rejecting nested and indirectly typed
/// values before the certificate parser sees them.
String? shorebirdUpdateServiceCaValue(
  YamlMap yaml, {
  required String text,
  required bool compiled,
  required bool allowed,
}) {
  final seen = HashSet<YamlNode>.identity();
  void rejectNested(YamlNode node) {
    if (!seen.add(node)) {
      return;
    }
    if (node is YamlMap) {
      for (final MapEntry<Object?, YamlNode> entry in node.nodes.entries) {
        final Object? key = entry.key;
        if (key == kShorebirdUpdateServiceCaDer ||
            (key is YamlScalar && key.value == kShorebirdUpdateServiceCaDer)) {
          throw const FormatException('update_service_ca_der must be a flat top-level value');
        }
        rejectNested(entry.value);
      }
    }
    if (node is YamlList) {
      node.nodes.forEach(rejectNested);
    }
  }

  yaml.nodes.values.forEach(rejectNested);
  if (!yaml.containsKey(kShorebirdUpdateServiceCaDer)) {
    return null;
  }
  if (!allowed) {
    throw const FormatException('update_service_ca_der requires a production protocol-3 build');
  }
  final Object? value = yaml[kShorebirdUpdateServiceCaDer];
  if (value is! String ||
      value.isEmpty ||
      value.length > 10924 ||
      !RegExp(r'^[A-Za-z0-9+/]+={0,2}$').hasMatch(value)) {
    throw const FormatException('invalid update_service_ca_der encoding');
  }
  final exact = '$kShorebirdUpdateServiceCaDer: $value';
  if (compiled) {
    if (text.split('\n').where((String line) => line == exact).length != 1) {
      throw const FormatException('invalid compiled update_service_ca_der spelling');
    }
  } else {
    final String escaped = RegExp.escape(value);
    final Iterable<RegExpMatch> matches = RegExp(
      '''^$kShorebirdUpdateServiceCaDer:[ \\t]+(?:$escaped|'$escaped'|"$escaped")[ \\t]*(?:#.*)?\\r?\$''',
      multiLine: true,
    ).allMatches(text);
    if (matches.length != 1) {
      throw const FormatException('update_service_ca_der needs a literal scalar');
    }
  }
  return value;
}

/// Verifies the single configured root at issuance or package admission.
void verifyShorebirdUpdateServiceCertificate(String value, DateTime now) {
  try {
    if (value.length > 10924) {
      _invalidCertificate();
    }
    final Uint8List decoded = base64.decode(value);
    if (decoded.isEmpty || decoded.length > 8192 || base64.encode(decoded) != value) {
      _invalidCertificate();
    }
    final certificate = _oneDer(decoded) as ASN1Sequence;
    final List<ASN1Object> outer = certificate.elements;
    if (outer.length != 3) {
      _invalidCertificate();
    }
    final tbs = outer[0] as ASN1Sequence;
    final List<ASN1Object> fields = tbs.elements;
    if (fields.length < 8 || fields.first.tag != 0xa0 || fields.last.tag != 0xa3) {
      _invalidCertificate();
    }
    final version = _oneDer(fields.first.valueBytes()) as ASN1Integer;
    const equality = ListEquality<int>();
    if (version.valueAsBigInteger != BigInt.two ||
        (fields[1] as ASN1Integer).valueAsBigInteger <= BigInt.zero ||
        !equality.equals(fields[2].encodedBytes, outer[1].encodedBytes) ||
        !equality.equals(fields[3].encodedBytes, fields[5].encodedBytes)) {
      _invalidCertificate();
    }
    var previousTag = 0x80;
    for (final ASN1Object optional in fields.skip(7).take(fields.length - 8)) {
      if (optional.tag <= previousTag || optional.tag > 0x82) {
        _invalidCertificate();
      }
      previousTag = optional.tag;
    }
    final validity = fields[4] as ASN1Sequence;
    if (validity.elements.length != 2 ||
        now.isBefore(_certificateTime(validity.elements[0])) ||
        !now.isBefore(_certificateTime(validity.elements[1]))) {
      _invalidCertificate();
    }
    _verifyExtensions(fields.last);
    final algorithm = outer[1] as ASN1Sequence;
    final signature = outer[2] as ASN1BitString;
    final String oid = (algorithm.elements.first as ASN1ObjectIdentifier).identifier!;
    if (signature.unusedbits != 0 ||
        !_verifyCertificateSignature(certificate, tbs, algorithm, oid, signature)) {
      _invalidCertificate();
    }
  } on Object {
    _invalidCertificate();
  }
}

/// Extracts the exact flat YAML scalar for `update_service_spki_pins`,
/// rejecting nested and indirectly typed values before pin parsing.
String? shorebirdUpdateServiceSpkiPinsValue(
  YamlMap yaml, {
  required String text,
  required bool compiled,
  required bool allowed,
}) {
  final seen = HashSet<YamlNode>.identity();
  void rejectNested(YamlNode node) {
    if (!seen.add(node)) {
      return;
    }
    if (node is YamlMap) {
      for (final MapEntry<Object?, YamlNode> entry in node.nodes.entries) {
        final Object? key = entry.key;
        if (key == kShorebirdUpdateServiceSpkiPins ||
            (key is YamlScalar && key.value == kShorebirdUpdateServiceSpkiPins)) {
          throw const FormatException(
            'update_service_spki_pins must be a flat top-level value',
          );
        }
        rejectNested(entry.value);
      }
    }
    if (node is YamlList) {
      node.nodes.forEach(rejectNested);
    }
  }

  yaml.nodes.values.forEach(rejectNested);
  if (!yaml.containsKey(kShorebirdUpdateServiceSpkiPins)) {
    return null;
  }
  if (!allowed) {
    throw const FormatException(
      'update_service_spki_pins requires a production protocol-3 build',
    );
  }
  final Object? value = yaml[kShorebirdUpdateServiceSpkiPins];
  if (value is! String ||
      value.isEmpty ||
      value.length > _kMaxSpkiPinsBytes ||
      !RegExp(r'^[\x20-\x7e]+$').hasMatch(value)) {
    throw const FormatException('invalid update_service_spki_pins encoding');
  }
  final exact = '$kShorebirdUpdateServiceSpkiPins: $value';
  if (compiled) {
    if (text.split('\n').where((String line) => line == exact).length != 1) {
      throw const FormatException('invalid compiled update_service_spki_pins spelling');
    }
  } else {
    final String escaped = RegExp.escape(value);
    final Iterable<RegExpMatch> matches = RegExp(
      '''^$kShorebirdUpdateServiceSpkiPins:[ \\t]+(?:$escaped|'$escaped'|"$escaped")[ \\t]*(?:#.*)?\\r?\$''',
      multiLine: true,
    ).allMatches(text);
    if (matches.length != 1) {
      throw const FormatException('update_service_spki_pins needs a literal scalar');
    }
  }
  return value;
}

/// Validates a comma-separated list of 2 to 8 distinct canonical `sha256/<b64>`
/// SPKI pins (requiring at least current + backup).
void verifyShorebirdUpdateServiceSpkiPins(String value) {
  if (value.isEmpty || value.length > _kMaxSpkiPinsBytes) {
    throw const FormatException('invalid update_service_spki_pins');
  }
  final List<String> parts = value.split(',');
  if (parts.length < _kMinSpkiPins || parts.length > _kMaxSpkiPins) {
    throw const FormatException(
      'update_service_spki_pins requires between 2 and 8 distinct pins (current + backup)',
    );
  }
  final seen = <String>{};
  for (final String part in parts) {
    if (!part.startsWith(_kSpkiPinPrefix)) {
      throw const FormatException('update_service_spki_pins entries must start with sha256/');
    }
    final String b64 = part.substring(_kSpkiPinPrefix.length);
    if (b64.length != 44 || !RegExp(r'^[A-Za-z0-9+/]{43}=$').hasMatch(b64)) {
      throw const FormatException(
        'update_service_spki_pins entries must be 44-character canonical base64 SHA-256 digests',
      );
    }
    final Uint8List raw;
    try {
      raw = base64.decode(b64);
    } on FormatException {
      throw const FormatException('invalid update_service_spki_pins base64');
    }
    if (raw.length != 32 || base64.encode(raw) != b64) {
      throw const FormatException('invalid update_service_spki_pins canonical digest');
    }
    if (!seen.add(b64)) {
      throw const FormatException('update_service_spki_pins must not contain duplicates');
    }
  }
}

/// Verifies the signed declaration using the same profile and origin rules as
/// the compiler. A missing field keeps the ordinary trust configuration.
void verifyShorebirdSignedUpdateServiceTrust(YamlMap yaml, String text, DateTime now) {
  final bool allowed =
      yaml['selection_protocol'] == 3 &&
      const <String>{'hardened', 'hardened-diversified'}.contains(yaml['security_profile']) &&
      yaml['security_development_exceptions'] == false;
  final String? value = shorebirdUpdateServiceCaValue(
    yaml,
    text: text,
    compiled: true,
    allowed: allowed,
  );
  if (value != null) {
    validateShorebirdPrivateUpdateBase(yaml['base_url']);
    verifyShorebirdUpdateServiceCertificate(value, now);
  }
  final String? pins = shorebirdUpdateServiceSpkiPinsValue(
    yaml,
    text: text,
    compiled: true,
    allowed: allowed,
  );
  if (pins != null) {
    validateShorebirdPrivateUpdateBase(yaml['base_url']);
    verifyShorebirdUpdateServiceSpkiPins(pins);
  }
}

Never _invalidCertificate() =>
    throw const FormatException('invalid update_service_ca_der certificate');

/// The ASN.1 library supports BER. Require complete lengths and the canonical
/// DER encodings used by X.509 before passing data to the certificate parser.
ASN1Object _oneDer(Uint8List bytes) {
  final parser = ASN1Parser(bytes);
  final ASN1Object object = parser.nextObject();
  if (parser.hasNext() || object.totalEncodedByteLength != bytes.length) {
    _invalidCertificate();
  }
  _verifyDerObject(object, 0);
  return object;
}

void _verifyDerObject(ASN1Object object, int depth) {
  final Uint8List encoded = object.encodedBytes;
  final Uint8List value = object.valueBytes();
  final int length = value.length;
  if (depth > 24 ||
      object.hasExtendedTag ||
      (length < 128
          ? encoded[1] != length
          : length <= 255
          ? encoded[1] != 0x81 || encoded[2] != length
          : encoded[1] != 0x82 || encoded[2] != length >> 8 || encoded[3] != length & 255) ||
      object.totalEncodedByteLength !=
          length +
              (length < 128
                  ? 2
                  : length <= 255
                  ? 3
                  : 4)) {
    _invalidCertificate();
  }
  if (object is ASN1Boolean && (length != 1 || value.single != 0 && value.single != 255) ||
      object is ASN1Integer &&
          (length == 0 ||
              length > 1 &&
                  (value[0] == 0 && value[1] < 128 || value[0] == 255 && value[1] >= 128)) ||
      object is ASN1BitString &&
          (object.unusedbits > 7 ||
              length == 0 ||
              object.unusedbits != 0 &&
                  (length < 2 || value.last & ((1 << object.unusedbits) - 1) != 0)) ||
      object is ASN1Null && length != 0) {
    _invalidCertificate();
  }
  if (object is ASN1ObjectIdentifier) {
    var start = true;
    for (final octet in value) {
      if (start && octet == 0x80) {
        _invalidCertificate();
      }
      start = octet < 128;
    }
    if (value.isEmpty || !start) {
      _invalidCertificate();
    }
  }
  if (object is ASN1Sequence) {
    for (final ASN1Object child in object.elements) {
      _verifyDerObject(child, depth + 1);
    }
  } else if (object is ASN1Set) {
    ASN1Object? previous;
    for (final ASN1Object child in object.elements) {
      if (previous != null && _compareBytes(previous.encodedBytes, child.encodedBytes) > 0) {
        _invalidCertificate();
      }
      _verifyDerObject(child, depth + 1);
      previous = child;
    }
  } else if (object.tag & 0x20 != 0) {
    final parser = ASN1Parser(value);
    while (parser.hasNext()) {
      _verifyDerObject(parser.nextObject(), depth + 1);
    }
  }
}

int _compareBytes(List<int> first, List<int> second) {
  for (var i = 0; i < first.length && i < second.length; i++) {
    if (first[i] != second[i]) {
      return first[i] - second[i];
    }
  }
  return first.length - second.length;
}

DateTime _certificateTime(ASN1Object object) {
  final String raw = ascii.decode(object.valueBytes());
  final String text;
  if (object.tag == 0x17 && RegExp(r'^[0-9]{12}Z$').hasMatch(raw)) {
    text = '${int.parse(raw.substring(0, 2)) >= 50 ? '19' : '20'}$raw';
  } else if (object.tag == 0x18 && RegExp(r'^[0-9]{14}Z$').hasMatch(raw)) {
    text = raw;
  } else {
    _invalidCertificate();
  }
  int part(int start, int size) => int.parse(text.substring(start, start + size));
  final value = DateTime.utc(
    part(0, 4),
    part(4, 2),
    part(6, 2),
    part(8, 2),
    part(10, 2),
    part(12, 2),
  );
  final String canonical = value
      .toIso8601String()
      .replaceAll(RegExp('[-:T]'), '')
      .replaceFirst('.000Z', 'Z');
  if (canonical != text) {
    _invalidCertificate();
  }
  return value;
}

void _verifyExtensions(ASN1Object wrapper) {
  const constraints = '2.5.29.19';
  const usage = '2.5.29.15';
  const restricted = <String>{
    '2.5.29.30', // Name Constraints.
    '2.5.29.37', // Extended Key Usage.
    '2.5.29.36', // Policy Constraints.
    '2.5.29.33', // Policy Mappings.
    '2.5.29.54', // Inhibit Any Policy.
  };
  final extensions = _oneDer(wrapper.valueBytes()) as ASN1Sequence;
  final seen = <String>{};
  for (final ASN1Sequence extension in extensions.elements.cast<ASN1Sequence>()) {
    final List<ASN1Object> elements = extension.elements;
    final critical = elements.length == 3;
    if ((elements.length != 2 && !critical) ||
        critical && !(elements[1] as ASN1Boolean).booleanValue) {
      _invalidCertificate();
    }
    final String oid = (elements.first as ASN1ObjectIdentifier).identifier!;
    if (!seen.add(oid) ||
        restricted.contains(oid) ||
        critical && oid != constraints && oid != usage) {
      _invalidCertificate();
    }
    final ASN1Object value = _oneDer((elements.last as ASN1OctetString).octets);
    x509.Extension.fromAsn1(extension);
    if (oid == constraints) {
      final List<ASN1Object> content = (value as ASN1Sequence).elements;
      if (content.length != 1 || !(content.single as ASN1Boolean).booleanValue) {
        _invalidCertificate();
      }
    } else if (oid == usage) {
      final bits = value as ASN1BitString;
      final List<int> bytes = bits.stringValue;
      if (bytes.isEmpty ||
          bytes.length > 2 ||
          bytes[0] & 0x04 == 0 ||
          (bytes.length == 2 && (bits.unusedbits != 7 || bytes.last != 0x80))) {
        _invalidCertificate();
      }
    }
  }
  if (!seen.contains(constraints)) {
    _invalidCertificate();
  }
}

bool _verifyCertificateSignature(
  ASN1Sequence certificate,
  ASN1Sequence tbs,
  ASN1Sequence identifier,
  String oid,
  ASN1BitString signature,
) {
  const ed25519 = '1.3.101.112';
  if (oid == ed25519) {
    final subjectKey = tbs.elements[6] as ASN1Sequence;
    final publicAlgorithm = subjectKey.elements.first as ASN1Sequence;
    final key = subjectKey.elements.last as ASN1BitString;
    x509.Name.fromAsn1(tbs.elements[3] as ASN1Sequence);
    return identifier.elements.length == 1 &&
        subjectKey.elements.length == 2 &&
        publicAlgorithm.elements.length == 1 &&
        (publicAlgorithm.elements.single as ASN1ObjectIdentifier).identifier == ed25519 &&
        key.unusedbits == 0 &&
        ed25519Verify(key.stringValue, tbs.encodedBytes, signature.stringValue);
  }
  final x509.Identifier? algorithm = switch (oid) {
    '1.2.840.113549.1.1.11' => x509.algorithms.signing.rsa.sha256,
    '1.2.840.113549.1.1.12' => x509.algorithms.signing.rsa.sha384,
    '1.2.840.113549.1.1.13' => x509.algorithms.signing.rsa.sha512,
    '1.2.840.10045.4.3.2' => x509.algorithms.signing.ecdsa.sha256,
    '1.2.840.10045.4.3.3' => x509.algorithms.signing.ecdsa.sha384,
    '1.2.840.10045.4.3.4' => x509.algorithms.signing.ecdsa.sha512,
    _ => null,
  };
  if (algorithm == null) {
    return false;
  }
  final x509.PublicKey key = x509.X509Certificate.fromAsn1(certificate).publicKey;
  final Uint8List bytes;
  if (oid.startsWith('1.2.840.113549.1.1.')) {
    if (key is! x509.RsaPublicKey ||
        (identifier.elements.length != 1 &&
            (identifier.elements.length != 2 || identifier.elements[1] is! ASN1Null))) {
      return false;
    }
    bytes = Uint8List.fromList(signature.stringValue);
  } else {
    if (key is! x509.EcPublicKey || identifier.elements.length != 1) {
      return false;
    }
    final int? width = <x509.Identifier, int>{
      x509.curves.p256: 32,
      x509.curves.p384: 48,
      x509.curves.p521: 66,
    }[key.curve];
    final sequence = _oneDer(Uint8List.fromList(signature.stringValue)) as ASN1Sequence;
    if (width == null || sequence.elements.length != 2) {
      return false;
    }
    final values = <int>[];
    for (final ASN1Integer part in sequence.elements.cast<ASN1Integer>()) {
      final BigInt integer = part.valueAsBigInteger;
      if (integer <= BigInt.zero || integer.bitLength > width * 8) {
        return false;
      }
      values.addAll(
        List<int>.generate(
          width,
          (int index) => ((integer >> (8 * (width - index - 1))) & BigInt.from(255)).toInt(),
        ),
      );
    }
    bytes = Uint8List.fromList(values);
  }
  return key.createVerifier(algorithm).verify(tbs.encodedBytes, x509.Signature(bytes));
}
