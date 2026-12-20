// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

const shorebirdEngineRoute = r'flutter_infra_release/flutter/$engine/';
const shorebirdAppleInterpreterArchive = 'darwin-arm64-release/shorebird-interpreter-full.zip';
const shorebirdAppleInterpreterRoute = '$shorebirdEngineRoute$shorebirdAppleInterpreterArchive';
const shorebirdAppleInterpreterEngine =
    'FlutterMacOS.xcframework/macos-arm64/FlutterMacOS.framework/Versions/A/FlutterMacOS';
const shorebirdIosReleaseArchive = 'ios-release/artifacts.zip';
const shorebirdIosReleaseRoute = '$shorebirdEngineRoute$shorebirdIosReleaseArchive';
const shorebirdIosReleaseEngine = 'Flutter.xcframework/ios-arm64/Flutter.framework/Flutter';
const shorebirdMavenRoute = 'download.flutter.io/io/flutter/';
const shorebirdArtifactHosts = <String>{
  'darwin-arm64',
  'darwin-x64',
  'linux-arm64',
  'linux-x64',
  'windows-arm64',
  'windows-x64',
};
const shorebirdMavenReleaseModules = <String>{
  'flutter_embedding_release',
  'armeabi_v7a_release',
  'arm64_v8a_release',
  'x86_64_release',
};

const shorebirdBootstrapRoutes = <String>{
  'tools/bootstrap-sources.zip',
  'tools/bootstrap-packages.zip',
};

final _enginePath = RegExp(r'^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$');
final _mavenPath = RegExp(
  r'^download\.flutter\.io/io/flutter/([a-z0-9_]+)/(1\.0\.0-\$engine|1\.0\.0-sb\.\$toolchain)/\1-\2\.(pom|jar)$',
);
final _officialMaven = RegExp(
  r'^(?:flutter_embedding|armeabi_v7a|arm64_v8a|x86_64|x86)_(?:debug|profile)$',
);
final _patchPath = RegExp(r'^tools/patch-([a-z0-9-]+)\.zip$');
final _analyzerPath = RegExp(
  r'^tools/analyze-snapshot-macos-(arm64|x64)(?:-(darwin-(?:arm64|x64)))?$',
);

String shorebirdReleaseMavenRoute(String module, String extension) =>
    '$shorebirdMavenRoute$module/1.0.0-sb.\$toolchain/$module-1.0.0-sb.\$toolchain.$extension';

bool shorebirdPermittedOrigin(Uri uri, {bool allowLoopback = false}) =>
    uri.hasAuthority &&
    uri.host.isNotEmpty &&
    uri.userInfo.isEmpty &&
    !uri.hasQuery &&
    !uri.hasFragment &&
    (uri.scheme == 'https' ||
        (allowLoopback &&
            uri.scheme == 'http' &&
            const <String>{'localhost', '127.0.0.1', '::1'}.contains(uri.host)));

bool shorebirdRequiresV4CustomArtifact(String path) {
  if (path.startsWith('tools/')) {
    return true;
  }
  if (path.startsWith(shorebirdMavenRoute)) {
    return path.substring(shorebirdMavenRoute.length).split('/').first.endsWith('_release');
  }
  if (!path.startsWith(shorebirdEngineRoute)) {
    return false;
  }
  final String suffix = path.substring(shorebirdEngineRoute.length);
  return suffix.startsWith('dart-sdk-') ||
      suffix.startsWith('flutter_patched_sdk') ||
      suffix.endsWith('/font-subset.zip') ||
      RegExp(r'^(?:android-[^/]+|ios|darwin(?:-[^/]+)?|linux-[^/]+)-release/').hasMatch(suffix) ||
      RegExp(r'^windows-(x64|arm64)-release/windows-\1-flutter\.zip$').hasMatch(suffix) ||
      shorebirdArtifactHosts.any((String host) => suffix == '$host/artifacts.zip');
}

/// Source-defined routes that may be translated to the official upstream revision.
bool shorebirdKnownOfficialArtifact(String path) {
  final RegExpMatch? maven = _mavenPath.firstMatch(path);
  if (maven != null) {
    return maven[2] == r'1.0.0-$engine' && _officialMaven.hasMatch(maven[1]!);
  }
  if (!path.startsWith(shorebirdEngineRoute)) {
    return false;
  }
  final String suffix = path.substring(shorebirdEngineRoute.length);
  return const <String>{
        'sky_engine.zip',
        'flutter_gpu.zip',
        'engine_stamp.json',
        'flutter-web-sdk.zip',
        'ios/artifacts.zip',
        'ios-profile/artifacts.zip',
        'darwin-x64/framework.zip',
        'darwin-x64/gen_snapshot.zip',
        'darwin-x64-profile/framework.zip',
        'darwin-x64-profile/gen_snapshot.zip',
        'darwin-x64-profile/artifacts.zip',
      }.contains(suffix) ||
      RegExp(
        r'^linux-(?:x64|arm64)-(?:debug|profile)/linux-(?:x64|arm64)-flutter-gtk\.zip$',
      ).hasMatch(suffix) ||
      RegExp(
        r'^windows-(?:x64|arm64)-debug/windows-(?:x64|arm64)-flutter\.zip$',
      ).hasMatch(suffix) ||
      RegExp(r'^windows-(?:x64|arm64)/flutter-cpp-client-wrapper\.zip$').hasMatch(suffix) ||
      RegExp(
        r'^windows-(?:x64|arm64)-profile/windows-(?:x64|arm64)-flutter\.zip$',
      ).hasMatch(suffix) ||
      RegExp(r'^android-(?:x86|arm|arm64|x64)(?:-profile)?/artifacts\.zip$').hasMatch(suffix) ||
      RegExp(
        r'^android-(?:arm|arm64|x64)-profile/(?:darwin|linux|windows)-x64\.zip$',
      ).hasMatch(suffix);
}

bool shorebirdValidV4Route(
  String path, {
  required String host,
  required String platform,
  required bool custom,
  required bool indexed,
  required bool requiredArtifact,
}) {
  if ((host != 'any' && !shorebirdArtifactHosts.contains(host)) ||
      indexed != (custom && path.endsWith('.zip'))) {
    return false;
  }
  if (path.startsWith(shorebirdEngineRoute)) {
    final String suffix = path.substring(shorebirdEngineRoute.length);
    if (!_enginePath.hasMatch(suffix) ||
        suffix.split('/').any((String part) => part == '.' || part == '..') ||
        (!custom && shorebirdRequiresV4CustomArtifact(path))) {
      return false;
    }
    for (final String sdkHost in shorebirdArtifactHosts) {
      if (suffix == 'dart-sdk-$sdkHost.zip') {
        return custom && host == sdkHost && platform == sdkHost;
      }
    }
    if (path == shorebirdAppleInterpreterRoute) {
      return custom && requiredArtifact && host == 'darwin-arm64' && platform == host;
    }
    return true;
  }
  final RegExpMatch? maven = _mavenPath.firstMatch(path);
  if (maven != null) {
    return host == 'any' &&
        (custom
            ? maven[2] == r'1.0.0-sb.$toolchain' && shorebirdMavenReleaseModules.contains(maven[1])
            : shorebirdKnownOfficialArtifact(path));
  }
  if (shorebirdBootstrapRoutes.contains(path)) {
    return custom && host == 'any' && platform == 'any' && requiredArtifact;
  }
  final RegExpMatch? patch = _patchPath.firstMatch(path);
  if (patch != null) {
    return custom &&
        shorebirdArtifactHosts.contains(patch[1]) &&
        host == patch[1] &&
        platform == host;
  }
  final RegExpMatch? analyzer = _analyzerPath.firstMatch(path);
  if (analyzer != null) {
    return custom && platform == 'darwin-${analyzer[1]}' && host == (analyzer[2] ?? 'any');
  }
  return custom && path == 'tools/aot-tools.dill' && host == 'any' && platform == 'any';
}
