// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';
import 'dart:typed_data';

import 'package:file/file.dart';
import 'package:flutter_tools/src/base/context.dart';
import 'package:flutter_tools/src/base/io.dart';
import 'package:process/process.dart';
import 'package:test/fake.dart';
import 'package:test/test.dart';

const fixtureStripPath = '/NDK & tools/llvm-strip';

/// Runs the real signing path against a simulated NDK symlink and process.
Future<T> withEngineStrip<T>(
  FileSystem fs,
  T Function() body, {
  void Function(File input, File output)? transform,
  int exitCode = 0,
  int count = 1,
}) async {
  if (!fs.file(fixtureStripPath).existsSync()) {
    final File target = fs.file('/NDK & tools/llvm-objcopy')..createSync(recursive: true);
    fs.link(fixtureStripPath).createSync(target.path);
  }
  final strip = _EngineStrip(fs, transform, exitCode);
  final T result = await context.run<T>(
    body: body,
    overrides: <Type, Generator>{ProcessManager: () => strip},
  );
  expect(strip.workDirectories, hasLength(count));
  for (final String dir in strip.workDirectories) {
    expect(fs.directory(dir).existsSync(), isFalse);
  }
  return result;
}

class _EngineStrip extends Fake implements ProcessManager {
  _EngineStrip(this.fs, this.transform, this.exitCode);

  final FileSystem fs;
  final void Function(File input, File output)? transform;
  final int exitCode;
  final workDirectories = <String>[];

  @override
  ProcessResult runSync(
    List<dynamic> command, {
    String? workingDirectory,
    Map<String, String>? environment,
    bool includeParentEnvironment = true,
    bool runInShell = false,
    Encoding? stdoutEncoding,
    Encoding? stderrEncoding,
  }) {
    expect(command.take(3), <String>[fixtureStripPath, '--strip-unneeded', '-o']);
    expect(command, hasLength(5));
    expect(includeParentEnvironment, isFalse);
    expect(runInShell, isFalse);
    final File output = fs.file(command[3]);
    final File input = fs.file(command[4]);
    expect(output.parent.path, input.parent.path);
    expect(output.existsSync(), isFalse);
    expect(input.existsSync(), isTrue);
    expect(environment!.keys, everyElement(isIn(<String>['SystemRoot', 'TMPDIR', 'TEMP', 'TMP'])));
    workDirectories.add(input.parent.path);
    if (transform != null) {
      transform!(input, output);
    } else {
      input.copySync(output.path);
    }
    return ProcessResult(1, exitCode, '', '');
  }
}

/// A little-endian ARM ELF32 shared object with a read/execute load segment.
Uint8List armEngineFixture({int salt = 0}) {
  final binary = Uint8List(0x200)..setRange(0, 7, <int>[0x7f, 0x45, 0x4c, 0x46, 1, 1, 1]);
  ByteData.sublistView(binary)
    ..setUint16(0x10, 3, Endian.little)
    ..setUint16(0x12, 40, Endian.little)
    ..setUint32(0x14, 1, Endian.little)
    ..setUint32(0x1c, 0x34, Endian.little)
    ..setUint16(0x28, 52, Endian.little)
    ..setUint16(0x2a, 32, Endian.little)
    ..setUint16(0x2c, 1, Endian.little)
    ..setUint32(0x34, 1, Endian.little)
    ..setUint32(0x38, 0x100, Endian.little)
    ..setUint32(0x3c, 0x1100, Endian.little)
    ..setUint32(0x44, 0x80, Endian.little)
    ..setUint32(0x48, 0x80, Endian.little)
    ..setUint32(0x4c, 5, Endian.little)
    ..setUint32(0x50, 0x100, Endian.little);
  for (var i = 0; i < 0x80; i++) {
    binary[0x100 + i] = (i * 5 + salt) % 251;
  }
  return binary;
}

void _set32(Uint8List b, int at, int v) => ByteData.sublistView(b).setUint32(at, v, Endian.little);
void _set64(Uint8List b, int at, int v) => ByteData.sublistView(b).setUint64(at, v, Endian.little);
void _set16(Uint8List b, int at, int v) => ByteData.sublistView(b).setUint16(at, v, Endian.little);

Uint8List machoEngineFixture() {
  final b = Uint8List(0x400);
  _set32(b, 0, 0xfeedfacf);
  _set32(b, 4, 0x0100000c);
  _set32(b, 12, 6);
  _set32(b, 16, 2);
  _set32(b, 20, 2 * 72 + 2 * 80 + 80);
  var at = 32;
  _set32(b, at, 0x19);
  _set32(b, at + 4, 72 + 2 * 80);
  b.setRange(at + 8, at + 14, ascii.encode('__TEXT'));
  _set64(b, at + 24, 0x100000000);
  _set64(b, at + 32, 0x400);
  _set64(b, at + 40, 0);
  _set64(b, at + 48, 0x300);
  _set32(b, at + 56, 5);
  _set32(b, at + 60, 5);
  _set32(b, at + 64, 2);
  final int s = at + 72;
  b.setRange(s, s + 6, ascii.encode('__text'));
  b.setRange(s + 16, s + 22, ascii.encode('__TEXT'));
  _set64(b, s + 32, 0x100000200);
  _set64(b, s + 40, 0x60);
  _set32(b, s + 48, 0x200);
  final int z = s + 80;
  b.setRange(z, z + 6, ascii.encode('__bss0'));
  b.setRange(z + 16, z + 22, ascii.encode('__TEXT'));
  _set64(b, z + 32, 0x100000300);
  _set64(b, z + 40, 0x10);
  _set32(b, z + 64, 1);
  at += 72 + 2 * 80;
  _set32(b, at, 0x19);
  _set32(b, at + 4, 72 + 80);
  b.setRange(at + 8, at + 14, ascii.encode('__DATA'));
  _set64(b, at + 24, 0x100000400);
  _set64(b, at + 40, 0x300);
  _set64(b, at + 48, 0x100);
  _set32(b, at + 60, 3);
  _set32(b, at + 64, 1);
  final int d = at + 72;
  b.setRange(d, d + 6, ascii.encode('__data'));
  b.setRange(d + 16, d + 22, ascii.encode('__DATA'));
  _set64(b, d + 32, 0x100000400);
  _set64(b, d + 40, 0x40);
  _set32(b, d + 48, 0x300);
  for (var i = 0; i < 0x200; i++) {
    b[0x200 + i] = i * 13 % 251;
  }
  return b;
}

Uint8List peEngineFixture() {
  final b = Uint8List(0x400);
  b[0] = 0x4d;
  b[1] = 0x5a;
  _set32(b, 0x3c, 0x80);
  b.setRange(0x80, 0x84, <int>[0x50, 0x45, 0, 0]);
  _set16(b, 0x84, 0xaa64);
  _set16(b, 0x86, 2);
  _set16(b, 0x94, 0xf0);
  _set16(b, 0x98, 0x20b);
  const int table = 0x80 + 24 + 0xf0;
  final sections = <(String, int, int, int, int)>[
    ('.text', 0x1000, 0x80, 0x200, 0x60000020),
    ('.data', 0x2000, 0x40, 0x300, 0xc0000040),
  ];
  for (var i = 0; i < sections.length; i++) {
    final int at = table + i * 40;
    final (String name, int va, int size, int offset, int ch) = sections[i];
    b.setRange(at, at + name.length, ascii.encode(name));
    _set32(b, at + 8, size);
    _set32(b, at + 12, va);
    _set32(b, at + 16, size);
    _set32(b, at + 20, offset);
    _set32(b, at + 36, ch);
  }
  for (var i = 0; i < 0x200; i++) {
    b[0x200 + i] = i * 31 % 251;
  }
  return b;
}
