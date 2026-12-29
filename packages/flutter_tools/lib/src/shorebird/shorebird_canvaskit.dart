// Copyright 2014 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import '../base/common.dart';
import '../base/file_system.dart';
import '../cache.dart';
import '../convert.dart';
import '../globals.dart' as globals;

/// The release pin records `engine` from this SDK's `engine.version` and
/// `upstreamEngine` from the matching upstream Flutter release.
const kShorebirdUpstreamEnginePath = 'bin/internal/shorebird_upstream_engine.json';

/// Flutter's CDN serves CanvasKit and skwasm under upstream engine revisions.
/// This mapping is valid while the fork builds them from unchanged sources.
/// A missing or stale mapping leaves the current engine revision intact.
String shorebirdCanvasKitCdnRevision(String engineRevision) {
  final String? flutterRoot = Cache.flutterRoot;
  if (flutterRoot == null) {
    return engineRevision;
  }
  final File file = globals.fs.file(
    globals.fs.path.join(flutterRoot, kShorebirdUpstreamEnginePath),
  );
  if (!file.existsSync()) {
    return engineRevision;
  }
  // A malformed file is a bad release commit. Fail the build rather than fall
  // back to our own revision, which 404s on the CDN and renders a blank app.
  final Object? mapping;
  try {
    mapping = json.decode(file.readAsStringSync());
  } on FormatException catch (e) {
    throwToolExit(
      '${file.path} is not valid JSON ($e). It maps the engine to the upstream '
      "engine whose CanvasKit Flutter's CDN serves. Pass --no-web-resources-cdn "
      'to load CanvasKit from the build output instead.',
    );
  }
  if (mapping is Map<String, Object?> &&
      mapping['engine'] == engineRevision &&
      mapping['upstreamEngine'] is String) {
    return mapping['upstreamEngine']! as String;
  }
  return engineRevision;
}
