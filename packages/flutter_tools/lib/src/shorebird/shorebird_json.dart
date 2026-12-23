// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';

const _kMaxJsonDepth = 128;

/// JSON's standard decoder accepts duplicate keys. Reject them before using
/// that decoded object, including keys spelled with different Unicode escapes.
Object? decodeShorebirdJson(String source, {required String document}) {
  final Object? decoded = jsonDecode(source);
  var offset = 0;
  void whitespace() {
    while (offset < source.length && ' \r\n\t'.contains(source[offset])) {
      offset++;
    }
  }

  String string() {
    final int start = offset++;
    while (source[offset] != '"') {
      if (source[offset++] == r'\') {
        offset++;
      }
    }
    offset++;
    return jsonDecode(source.substring(start, offset)) as String;
  }

  void value(int depth) {
    if (depth > _kMaxJsonDepth) {
      throw FormatException('$document JSON exceeds maximum nesting depth');
    }
    whitespace();
    final String token = source[offset];
    if (token == '{' || token == '[') {
      offset++;
      whitespace();
      final keys = <String>{};
      final end = token == '{' ? '}' : ']';
      while (source[offset] != end) {
        if (token == '{') {
          if (!keys.add(string())) {
            throw FormatException('Duplicate $document JSON key');
          }
          whitespace();
          offset++;
        }
        value(depth + 1);
        whitespace();
        if (source[offset] == ',') {
          offset++;
          whitespace();
        }
      }
      offset++;
    } else if (token == '"') {
      string();
    } else {
      while (offset < source.length && !',]} \r\n\t'.contains(source[offset])) {
        offset++;
      }
    }
  }

  value(0);
  return decoded;
}
