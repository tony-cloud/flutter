// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';

import 'package:archive/archive.dart';
import 'package:archive/archive_io.dart' show InputFileStream;
import 'package:crypto/crypto.dart' show sha256;

import '../base/file_system.dart';
import '../base/os.dart';
import 'shorebird_artifact_catalog.dart';
import 'shorebird_artifact_origins.dart';
import 'shorebird_zip_member.dart';

typedef ShorebirdMember = ({String kind, int size, String sha256});

final _row = RegExp(r'^([FL])\t(0|[1-9][0-9]*)\t([0-9a-f]{64})\t(.+)$');
final _portableComponent = RegExp(r'^[\x20-\x7e]+$');
final _reserved = RegExp(r'^(?:con|prn|aux|nul|(?:com|lpt)[1-9])$', caseSensitive: false);
final _unsafe = RegExp(r'[<>:"\\|?*]');
const _discardedMarkers = <String>{
  'entitlements.txt',
  'without_entitlements.txt',
  'unsigned_binaries.txt',
};
final _executable = RegExp(
  r'^(?:patch|dart|dartaotruntime|flutter_tester|font-subset|gen_snapshot(?:_(?:arm64|x64))?|analyze_snapshot(?:_(?:arm64|x64))?)$',
);

Never _invalid(String message) => throw ShorebirdCatalogException(message);

List<String> _safePath(String name, {bool link = false}) {
  final List<String> parts = name.split('/');
  for (final part in parts) {
    if (link && (part == '.' || part == '..')) {
      continue;
    }
    if (!_portableComponent.hasMatch(part) ||
        _unsafe.hasMatch(part) ||
        part.endsWith('.') ||
        part.endsWith(' ') ||
        _reserved.hasMatch(part.split('.').first.trimRight())) {
      _invalid('Unsafe or nonportable artifact member path $name.');
    }
  }
  return parts;
}

/// Validates the portable filesystem namespace, including implicit directories.
Map<String, String> _namespace(
  Map<String, ShorebirdMember> files, [
  Iterable<String> directories = const <String>[],
]) {
  final tree = <String, String>{for (final String dir in directories) dir: 'D'};
  for (final MapEntry<String, ShorebirdMember> entry in files.entries) {
    if (tree.containsKey(entry.key)) {
      _invalid('Artifact member ${entry.key} collides with a directory.');
    }
    tree[entry.key] = entry.value.kind;
  }
  for (final String path in tree.keys.toList()) {
    final List<String> parts = _safePath(path);
    for (var i = 1; i < parts.length; i++) {
      final String parent = parts.take(i).join('/');
      if (tree.putIfAbsent(parent, () => 'D') != 'D') {
        _invalid('Artifact member $path traverses a non-directory.');
      }
    }
  }
  final seen = <String>{};
  for (final String path in tree.keys) {
    if (!seen.add(path.toLowerCase())) {
      _invalid('Artifact member $path collides on a case-insensitive host.');
    }
  }
  return tree;
}

Map<String, ShorebirdMember> shorebirdParseMembers(List<int> bytes) {
  final String text = utf8.decode(bytes);
  if (!text.endsWith('\n')) {
    _invalid('Signed member index must end with LF.');
  }
  final members = <String, ShorebirdMember>{};
  var previous = '';
  for (final String line in text.substring(0, text.length - 1).split('\n')) {
    final RegExpMatch? row = _row.firstMatch(line);
    final int? size = row == null ? null : int.tryParse(row[2]!);
    if (row == null || size == null || size < 0) {
      _invalid('Malformed signed artifact member index.');
    }
    final String path = row[4]!;
    _safePath(path);
    // The portable path alphabet is ASCII, so compareTo uses UTF-8 byte order.
    if (path.compareTo(previous) <= 0 || (row[1] == 'L' && (size == 0 || size > 4096))) {
      _invalid('Invalid member size or record order in the signed index for $path.');
    }
    previous = path;
    members[path] = (kind: row[1]!, size: size, sha256: row[3]!);
  }
  _namespace(members);
  return members;
}

bool shorebirdKeepMember(String name) => !_discardedMarkers.contains(name.split('/').last);

String shorebirdMemberPath(Directory root, String relative) =>
    root.fileSystem.path.joinAll(<String>[root.path, ...relative.split('/')]);

void _validateLinks(Map<String, String> tree, Map<String, String> links) {
  List<String> walk(List<String> parts, List<String> target, Set<String> active) {
    for (final name in target) {
      if (parts.isNotEmpty && tree[parts.join('/')] != 'D') {
        _invalid('Artifact link ${active.first} traverses a non-directory.');
      }
      if (name == '.') {
        continue;
      }
      if (name == '..') {
        if (parts.isEmpty) {
          _invalid('Artifact link ${active.first} escapes the installation directory.');
        }
        parts = parts.sublist(0, parts.length - 1);
        continue;
      }
      final String path = <String>[...parts, name].join('/');
      if (!tree.containsKey(path)) {
        _invalid('Artifact link ${active.first} has missing target $path.');
      }
      final String? nested = links[path];
      if (nested == null) {
        parts = <String>[...parts, name];
      } else {
        if (active.contains(path) || active.length >= 40) {
          _invalid('Cyclic or excessive artifact link chain at $path.');
        }
        parts = walk(parts, _safePath(nested, link: true), <String>{...active, path});
      }
    }
    return parts;
  }

  for (final MapEntry<String, String> link in links.entries) {
    final List<String> parent = link.key.split('/')..removeLast();
    walk(parent, _safePath(link.value, link: true), <String>{link.key});
  }
}

/// Reads the ZIP central directory without handing archive paths to a native
/// unzip command. Real files are written before any link is created.
Map<String, ShorebirdMember> shorebirdReadZip(
  File archive, {
  Map<String, ShorebirdMember>? indexed,
  Directory? destination,
  OperatingSystemUtils? os,
}) {
  final input = InputFileStream(archive.path);
  try {
    final zip = ZipDirectory.read(input);
    if (zip.numberOfThisDisk != 0 ||
        zip.diskWithTheStartOfTheCentralDirectory != 0 ||
        zip.totalCentralDirectoryEntries != zip.fileHeaders.length ||
        zip.fileHeaders.isEmpty) {
      _invalid('Invalid ZIP directory for ${archive.path}.');
    }
    final names = <String>{};
    final directories = <String>{};
    final members = <String, ShorebirdMember>{};
    final links = <String, String>{};
    for (final ZipFileHeader header in zip.fileHeaders) {
      final ZipFile file = header.file!;
      final bool directory = header.filename.endsWith('/');
      final String name = directory
          ? header.filename.substring(0, header.filename.length - 1)
          : header.filename;
      _safePath(name);
      final int attributes = header.externalFileAttributes!;
      final int mode = header.versionMadeBy >> 8 == 3 ? attributes >> 16 : 0;
      final int type = mode & 0xf000;
      final int? size = header.uncompressedSize;
      if (!names.add(name) ||
          header.diskNumberStart != 0 ||
          (header.generalPurposeBitFlag & 1) != 0 ||
          (file.flags & 1) != 0 ||
          header.compressionMethod != file.compressionMethod ||
          !const <int>{0, 8}.contains(file.compressionMethod) ||
          size == null ||
          size < 0) {
        _invalid('Invalid ZIP member $name.');
      }
      if (directory) {
        if ((type != 0 && type != 0x4000) || size != 0) {
          _invalid('Invalid ZIP directory $name.');
        }
        shorebirdMeasureZipMember(file, name: name, size: 0, crc: header.crc32!, link: false);
        directories.add(name);
        continue;
      }
      final link = type == 0xa000;
      if ((attributes & 0x10) != 0 ||
          (!link && type != 0 && type != 0x8000) ||
          (link && (size == 0 || size > 4096))) {
        _invalid('Invalid ZIP member type for $name.');
      }
      final kind = link ? 'L' : 'F';
      final ShorebirdMember? expected = indexed?[name];
      if (indexed != null && (expected == null || expected.kind != kind || expected.size != size)) {
        _invalid('ZIP member $name does not match its signed index.');
      }
      final File? output = destination != null && !link && shorebirdKeepMember(name)
          ? destination.fileSystem.file(shorebirdMemberPath(destination, name))
          : null;
      output?.parent.createSync(recursive: true);
      final ({String sha256Hex, String? target}) measured = shorebirdMeasureZipMember(
        file,
        name: name,
        size: size,
        crc: header.crc32!,
        link: link,
        destination: output,
      );
      final ShorebirdMember member = (kind: kind, size: size, sha256: measured.sha256Hex);
      if (expected != null && member != expected) {
        _invalid('ZIP member $name has a wrong SHA-256.');
      }
      members[name] = member;
      if (link) {
        links[name] = measured.target!;
      }
      if (output != null && (mode & 0x49 != 0 || output.basename == 'flutter_tester')) {
        os!.chmod(output, 'a+r,a+x');
      }
    }
    if (members.isEmpty || (indexed != null && indexed.length != members.length)) {
      _invalid('ZIP contents do not match the signed member index.');
    }
    _validateLinks(_namespace(members, directories), links);
    if (destination != null) {
      final installed = Map<String, ShorebirdMember>.of(members)
        ..removeWhere((String path, ShorebirdMember value) => !shorebirdKeepMember(path));
      links.removeWhere((String path, String target) => !installed.containsKey(path));
      _validateLinks(_namespace(installed), links);
      for (final MapEntry<String, String> link in links.entries) {
        final Link output = destination.fileSystem.link(shorebirdMemberPath(destination, link.key));
        output.parent.createSync(recursive: true);
        output.createSync(link.value);
      }
    }
    return members;
  } on ArchiveException catch (error) {
    _invalid('Invalid archive ${archive.path}: $error');
  } finally {
    input.closeSync();
  }
}

/// Verifies the exact filesystem tree and link contents without following links.
bool shorebirdVerifyMembers(
  Directory root,
  Map<String, ShorebirdMember> expected, {
  required bool windows,
}) {
  final FileSystem fs = root.fileSystem;
  if (fs.typeSync(root.path, followLinks: false) != FileSystemEntityType.directory) {
    return false;
  }
  try {
    final Map<String, String> tree = _namespace(expected);
    final links = <String, String>{};
    var seen = 0;
    for (final FileSystemEntity entity in root.listSync(recursive: true, followLinks: false)) {
      final String path = fs.path.split(fs.path.relative(entity.path, from: root.path)).join('/');
      if (entity is Directory && tree[path] == 'D') {
        continue;
      }
      final ShorebirdMember? member = expected[path];
      if (member == null) {
        return false;
      }
      if (entity is Link && member.kind == 'L') {
        final String target = entity.targetSync();
        final List<int> bytes = utf8.encode(target);
        if (bytes.length != member.size || sha256.convert(bytes).toString() != member.sha256) {
          return false;
        }
        links[path] = target;
      } else if (entity is File && member.kind == 'F') {
        final FileStat stat = entity.statSync();
        if (stat.type != FileSystemEntityType.file ||
            (!windows && _executable.hasMatch(entity.basename) && (stat.mode & 0x49) == 0) ||
            stat.size != member.size ||
            shorebirdFileSha256(entity) != member.sha256) {
          return false;
        }
      } else {
        return false;
      }
      seen++;
    }
    _validateLinks(tree, links);
    return seen == expected.length;
  } on FileSystemException {
    return false;
  } on ShorebirdCatalogException {
    return false;
  }
}

/// Merges archive members into a single owned tree and checks for conflicts
/// before a staged installation can become active.
void shorebirdMergeMembers(
  Map<String, ShorebirdMember> expected,
  Map<String, ShorebirdMember> index,
  String prefix,
) {
  for (final MapEntry<String, ShorebirdMember> entry in index.entries) {
    if (!shorebirdKeepMember(entry.key)) {
      continue;
    }
    final String path = prefix.isEmpty ? entry.key : '$prefix/${entry.key}';
    if (expected.putIfAbsent(path, () => entry.value) != entry.value) {
      _invalid('Conflicting signed bytes for shared Flutter artifact member $path.');
    }
  }
  _namespace(expected);
}
