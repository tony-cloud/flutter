// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';

import 'package:archive/archive.dart' show InputStreamBase, ZipFile, getCrc32;
import 'package:crypto/crypto.dart' show Digest, sha256;

import '../base/file_system.dart';
import '../base/io.dart' show ZLibDecoder;
import 'shorebird_artifact_catalog.dart';

/// Measures a ZIP member without retaining uncompressed engine binaries in
/// memory. The declared member size bounds the decompressor's output.
({String sha256Hex, String? target}) shorebirdMeasureZipMember(
  ZipFile member, {
  required String name,
  required int size,
  required int crc,
  required bool link,
  File? destination,
}) {
  final RandomAccessFile? output = destination?.openSync(mode: FileMode.writeOnly);
  final linkBytes = <int>[];
  late Digest digest;
  final ByteConversionSink hash = sha256.startChunkedConversion(
    ChunkedConversionSink<Digest>.withCallback((List<Digest> digests) => digest = digests.single),
  );
  var actualSize = 0;
  var actualCrc = 0;
  final sink = _ZipOutput((List<int> chunk) {
    if (chunk.length > size - actualSize) {
      throw ShorebirdCatalogException('ZIP member $name exceeds its declared size.');
    }
    actualSize += chunk.length;
    actualCrc = getCrc32(chunk, actualCrc);
    hash.add(chunk);
    if (link) {
      linkBytes.addAll(chunk);
    }
    output?.writeFromSync(chunk);
  });
  final ByteConversionSink decoded = member.compressionMethod == ZipFile.zipCompressionDeflate
      ? ZLibDecoder(raw: true).startChunkedConversion(sink)
      : sink;
  try {
    final InputStreamBase input = member.rawContent!;
    while (!input.isEOS) {
      final List<int> chunk = input.readBytes(64 * 1024).toUint8List();
      if (chunk.isEmpty) {
        throw ShorebirdCatalogException('Truncated ZIP data for $name.');
      }
      decoded.add(chunk);
    }
    decoded.close();
    hash.close();
    if (actualSize != size || actualCrc != crc) {
      throw ShorebirdCatalogException('ZIP member $name has a wrong size or CRC.');
    }
    return (sha256Hex: digest.toString(), target: link ? utf8.decode(linkBytes) : null);
  } finally {
    output?.closeSync();
  }
}

class _ZipOutput extends ByteConversionSink {
  _ZipOutput(this._write);

  final void Function(List<int>) _write;

  @override
  void add(List<int> chunk) => _write(chunk);

  @override
  void close() {}
}
