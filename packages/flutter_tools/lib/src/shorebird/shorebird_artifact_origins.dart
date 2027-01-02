// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

/// The Open Shorebird origin resolver used by the Flutter tool.
///
/// One precedence model is shared by `bin/internal/shorebird_dart_sdk.{sh,ps1}`
/// (the Dart SDK bootstrap), this file (Flutter tool artifacts), and the
/// Shorebird CLI (`shorebird_env.dart`, its launchers). It is documented in
/// shorebird-workspace `docs/HARDENING_CONTRACTS.md` section 8:
///
///  * `PUB_HOSTED_URL` applies to Pub only and is never read here.
///  * `FLUTTER_STORAGE_BASE_URL` names an origin of *official-compatible*
///    artifacts. It never serves a custom (patched) route.
///  * `SHOREBIRD_ARTIFACT_BASE_URL` names the custom artifact store. A
///    hardened distribution resolves its signed v4 catalog and custom routes
///    beneath `<store>/shorebird/toolchains/<toolchain-hex>/`.
///  * `SHOREBIRD_ORIGIN_MODE=legacy-mirror`, or the compatibility aliases
///    `SHOREBIRD_DOWNLOAD_URL` / `SHOREBIRD_FLUTTER_STORAGE_BASE_URL` (or
///    `FLUTTER_STORAGE_BASE_URL` naming the open artifact proxy), select one
///    all-in-one artifact proxy for every artifact, as before.
///  * Conflicting settings are errors, never a silent choice.
library;

import 'dart:convert';

import 'package:crypto/crypto.dart' show Digest, sha256;

import '../base/file_system.dart';
import 'shorebird_apple_boot_mount.dart';
import 'shorebird_artifact_catalog.dart';
import 'shorebird_artifact_pins.dart';
import 'shorebird_artifact_routes.dart';
import 'shorebird_release_trust.dart';

/// The open artifact proxy; as `FLUTTER_STORAGE_BASE_URL` it is the legacy
/// all-in-one mirror alias. Equal to `kOpenFlutterStorageUrl` in cache.dart.
const kShorebirdOpenProxyUrl = 'http://localhost:8080/download.flutter.io';

/// The official Flutter artifact origin.
const kShorebirdOfficialStorageUrl = 'https://storage.googleapis.com';

/// The default custom artifact store: the operator's self-hosted server.
const kShorebirdDefaultArtifactStoreUrl = 'http://localhost:8080/artifacts';

const kShorebirdPinnedCatalogFileName = 'artifact-catalog.v4.json';
const kShorebirdCatalogFileName = 'artifact-catalog.v1.json';

const _materialFontsPrefix = 'flutter_infra_release/flutter/fonts/';
final _materialFontsPath = RegExp('^$_materialFontsPrefix[0-9a-f]{40}/fonts\\.zip\$');

/// The public SDK layout is provisioned by the managed Shorebird installer.
bool shorebirdIsManagedInstallation(FileSystem fileSystem, String root) =>
    fileSystem.isFileSync(fileSystem.path.join(root, 'bin', 'internal', 'shorebird_install.tsv'));

/// Thrown for an unusable origin configuration; the message is user-facing.
class ShorebirdOriginException implements Exception {
  ShorebirdOriginException(this.message);

  final String message;

  @override
  String toString() => message;
}

enum ShorebirdOriginMode { split, legacyMirror }

String? _value(Map<String, String> environment, String name) {
  // Not trimmed: a malformed URL must still fail loudly where it is parsed.
  String? value = environment[name];
  if (value == null || value.trim().isEmpty) {
    return null;
  }
  while (value!.endsWith('/')) {
    value = value.substring(0, value.length - 1);
  }
  return value;
}

/// The resolved origins for one environment.
class ShorebirdArtifactOrigins {
  ShorebirdArtifactOrigins._({
    required this.mode,
    required this.officialBaseUrl,
    required this.mirrorUrl,
    required this.artifactStoreUrl,
  });

  /// Resolves [environment], throwing [ShorebirdOriginException] on conflicts.
  factory ShorebirdArtifactOrigins.fromEnvironment(Map<String, String> environment) {
    String? legacy;
    String? legacyName;
    for (final name in <String>['SHOREBIRD_DOWNLOAD_URL', 'SHOREBIRD_FLUTTER_STORAGE_BASE_URL']) {
      final String? value = _value(environment, name);
      if (value == null) {
        continue;
      }
      if (legacy != null && legacy != value) {
        throw ShorebirdOriginException(
          'Conflicting artifact mirror overrides: $legacyName=$legacy but $name=$value. '
          'Both name a legacy all-in-one artifact mirror. Set one of them, or neither.',
        );
      }
      legacy = value;
      legacyName = name;
    }
    final String? official = _value(environment, 'FLUTTER_STORAGE_BASE_URL');
    if (legacy == null && official == kShorebirdOpenProxyUrl) {
      legacy = official;
      legacyName = 'FLUTTER_STORAGE_BASE_URL';
    }
    final ShorebirdOriginMode mode;
    switch (_value(environment, 'SHOREBIRD_ORIGIN_MODE')) {
      case null:
        mode = legacy == null ? ShorebirdOriginMode.split : ShorebirdOriginMode.legacyMirror;
      case 'split':
        if (legacy != null) {
          throw ShorebirdOriginException(
            'SHOREBIRD_ORIGIN_MODE=split conflicts with $legacyName=$legacy, a legacy all-in-one mirror. '
            'Unset the mirror variable, or set SHOREBIRD_ORIGIN_MODE=legacy-mirror.',
          );
        }
        mode = ShorebirdOriginMode.split;
      case 'legacy-mirror':
        mode = ShorebirdOriginMode.legacyMirror;
        legacy ??= official ?? kShorebirdOpenProxyUrl;
      case final String other:
        throw ShorebirdOriginException(
          'Unknown SHOREBIRD_ORIGIN_MODE=$other. Use split (default) or legacy-mirror.',
        );
    }
    if (mode == ShorebirdOriginMode.legacyMirror && official != null && official != legacy) {
      throw ShorebirdOriginException(
        'Conflicting artifact origins: FLUTTER_STORAGE_BASE_URL=$official but the legacy all-in-one '
        'mirror is $legacy. In legacy-mirror mode one mirror serves every artifact. Unset '
        'FLUTTER_STORAGE_BASE_URL or set it to the mirror.',
      );
    }
    return ShorebirdArtifactOrigins._(
      mode: mode,
      officialBaseUrl: mode == ShorebirdOriginMode.split
          ? (official ?? kShorebirdOfficialStorageUrl)
          : legacy!,
      mirrorUrl: mode == ShorebirdOriginMode.legacyMirror ? legacy : null,
      artifactStoreUrl:
          _value(environment, 'SHOREBIRD_ARTIFACT_BASE_URL') ?? kShorebirdDefaultArtifactStoreUrl,
    );
  }

  final ShorebirdOriginMode mode;

  /// Where official-compatible artifacts come from: `FLUTTER_STORAGE_BASE_URL`
  /// or the official origin in split mode, the mirror in legacy-mirror mode.
  /// This is the Flutter tool's storage base URL.
  final String officialBaseUrl;

  /// The all-in-one mirror (legacy-mirror mode only).
  final String? mirrorUrl;

  /// The custom artifact store (`SHOREBIRD_ARTIFACT_BASE_URL`).
  final String artifactStoreUrl;
}

/// A download the resolver redirected and, where the catalog pins it, must
/// match [sha256] and [size] before it is unpacked.
class ShorebirdResolvedDownload {
  ShorebirdResolvedDownload({
    required this.url,
    required this.route,
    required this.custom,
    this.sha256,
    this.size,
    this.members,
  });

  final Uri url;
  final String route;
  final bool custom;
  final String? sha256;
  final int? size;
  final ShorebirdMemberPin? members;
}

/// Fetches [url]; returns null for HTTP 404 and throws on any other failure.
typedef ShorebirdFetch = Future<List<int>?> Function(Uri url);

/// Maps Flutter artifact routes to the origins authorized by the selected
/// toolchain catalog.
class ShorebirdArtifactResolver {
  ShorebirdArtifactResolver({
    required Map<String, String> environment,
    required FileSystem fileSystem,
    required String flutterRoot,
    required String Function() engineRevision,
    required void Function(String message) warn,
  }) : _environment = environment,
       _fileSystem = fileSystem,
       _flutterRoot = flutterRoot,
       _engineRevision = engineRevision,
       _warn = warn;

  final Map<String, String> _environment;
  final FileSystem _fileSystem;
  final String _flutterRoot;
  final String Function() _engineRevision;
  final void Function(String message) _warn;
  ShorebirdArtifactCatalog? _catalog;

  ShorebirdArtifactOrigins get origins => ShorebirdArtifactOrigins.fromEnvironment(_environment);

  String get _securityProfile => _environment['SHOREBIRD_SECURITY_PROFILE'] ?? 'legacy';

  Directory get _internal =>
      _fileSystem.directory(_fileSystem.path.join(_flutterRoot, 'bin', 'internal'));

  bool get isManagedInstallation => shorebirdIsManagedInstallation(_fileSystem, _flutterRoot);

  bool _observedAppleClaim = false;

  bool get _requiresAppleInstallation {
    _observedAppleClaim = _observedAppleClaim || _hasAppleClaim();
    return _observedAppleClaim;
  }

  bool get isManagedApple {
    if (!_requiresAppleInstallation) {
      return false;
    }
    if (!isManagedInstallation || (!pins.appleInterpreter && !pins.iosAotLink)) {
      throw ShorebirdOriginException('The protected Apple authority requires its installed scope.');
    }
    return true;
  }

  bool get isManagedAppleInterpreter => isManagedApple && pins.appleInterpreter;

  bool get isManagedIosAotLink => isManagedApple && pins.iosAotLink;

  bool _hasAppleClaim() {
    final File lock = _internal.childFile('shorebird_dart_sdk.pins');
    final Directory metadata = _internal.parent.parent.parent.childDirectory('.shorebird-install');
    final File authority = metadata.childFile('cache-authority.json');
    final File scope = metadata.childFile('local-scope.json');
    final bool appleLock =
        lock.existsSync() &&
        lock.lengthSync() <= 16 * 1024 &&
        lock.readAsLinesSync().any(
          (String line) => shorebirdAppleScopes.any((String kind) => line == 'local_scope $kind'),
        );
    final bool appleAuthority =
        authority.existsSync() &&
        authority.lengthSync() <= 1024 &&
        authority.readAsStringSync().contains('"layout":"shorebird-apple-immutable-v1"');
    final bool appleScope =
        scope.existsSync() &&
        scope.lengthSync() <= 16 * 1024 &&
        shorebirdAppleScopes.any(scope.readAsStringSync().contains);
    return appleLock ||
        appleAuthority ||
        appleScope ||
        shorebirdSignedAppleClaimed(metadata.parent);
  }

  bool get isHardened =>
      _requiresAppleInstallation ||
      isManagedInstallation ||
      _securityProfile == 'hardened' ||
      _securityProfile == 'hardened-diversified' ||
      _hasHardenedLock() ||
      _hasHardenedDescriptor();

  bool _hasHardenedLock() {
    final File lock = _internal.childFile('shorebird_dart_sdk.pins');
    return lock.existsSync() &&
        lock.readAsLinesSync().any(RegExp(r'^\s*contract_version\s+[23](?:\s|$)').hasMatch);
  }

  bool _hasHardenedDescriptor() {
    final File file = _internal.childFile('toolchain_security.json');
    if (!file.existsSync()) {
      return false;
    }
    final Object? descriptor = jsonDecode(file.readAsStringSync());
    return descriptor is! Map<String, Object?> ||
        descriptor['schema'] != 'open-shorebird.toolchain-security' ||
        descriptor['security_profile'] != 'legacy';
  }

  bool get offlineByDefault =>
      isManagedApple ||
      const <String>{'1', 'true'}.contains(_environment['SHOREBIRD_ARTIFACT_OFFLINE']);

  late final ShorebirdArtifactPins pins = ShorebirdArtifactPins.load(
    _internal,
    _environment,
    _engineRevision(),
  );

  Future<ShorebirdArtifactCatalog>? _pinnedCatalog;

  Future<ShorebirdArtifactCatalog> pinnedCatalog(
    ShorebirdFetch fetch, {
    bool offline = false,
  }) async {
    if (origins.mode != ShorebirdOriginMode.split) {
      throw ShorebirdOriginException('Hardened Flutter requires split artifact origins.');
    }
    if (isManagedApple) {
      return protectedAppleCatalog;
    }
    final Future<ShorebirdArtifactCatalog> pending = _pinnedCatalog ??= _loadPinnedCatalog(
      fetch,
      offline: offline || offlineByDefault,
    );
    try {
      return await pending;
    } on Object {
      if (identical(pending, _pinnedCatalog)) {
        _pinnedCatalog = null;
      }
      rethrow;
    }
  }

  Uri _networkUrl(String value, {required bool explicit}) {
    final Uri? url = Uri.tryParse(value);
    if (url == null || !shorebirdPermittedOrigin(url, allowLoopback: explicit)) {
      throw ShorebirdOriginException(
        'Hardened artifact origins require HTTPS or an explicit loopback URL.',
      );
    }
    return url;
  }

  String _storeBase(ShorebirdArtifactCatalog? catalog) {
    final String? override = _value(_environment, 'SHOREBIRD_ARTIFACT_BASE_URL');
    final String? base = override ?? catalog?.origins['project-artifacts']?.baseUrl;
    if (base == null) {
      throw ShorebirdOriginException(
        'Set SHOREBIRD_ARTIFACT_BASE_URL to the store for this toolchain, or install its catalog pair.',
      );
    }
    return _networkUrl(base, explicit: override != null).toString();
  }

  String toolchainBase(ShorebirdArtifactCatalog catalog) =>
      '${_storeBase(catalog)}/shorebird/toolchains/${pins.toolchainHex}';

  String officialBase(ShorebirdArtifactCatalog catalog) {
    final String? override = _value(_environment, 'FLUTTER_STORAGE_BASE_URL');
    return _networkUrl(
      override ?? catalog.origins['flutter-official']!.baseUrl,
      explicit: override != null,
    ).toString();
  }

  /// Material Fonts has its own revision in the authenticated Flutter source.
  String get materialFontsRoute {
    final File version = _internal.childFile('material_fonts.version');
    final String? route = version.existsSync() ? version.readAsStringSync().trim() : null;
    if (route == null || !_materialFontsPath.hasMatch(route)) {
      throw ShorebirdOriginException('Invalid Flutter Material Fonts version in ${version.path}.');
    }
    return route;
  }

  ShorebirdArtifactCatalog _verifyPinnedCatalog(List<int> bytes, List<int>? signature) {
    final File trust = _internal.childFile('shorebird_artifact_trust.json');
    final ShorebirdReleaseTrust releaseTrust = pins.releaseTrust();
    final ShorebirdArtifactCatalog result = verifyShorebirdArtifactCatalog(
      catalogBytes: bytes,
      signatureBytes: signature,
      trustBytes: trust.readAsBytesSync(),
      securityProfile: pins.profile,
      engineRevision: pins.engineRevision,
      releaseTrust: releaseTrust,
      diversificationProfileId: pins.lineage,
      expectedToolchainId: pins.toolchainId,
      expectedCatalogSha256: pins.catalogSha256,
      expectedUpstreamEngineRevision: pins.upstreamEngineRevision,
    ).$1;
    pins.checkSdk(result);
    if (isManagedInstallation &&
        !result.artifacts.keys.toSet().containsAll(shorebirdBootstrapRoutes)) {
      throw ShorebirdOriginException(
        'The managed toolchain catalog lacks its signed source or package archive.',
      );
    }
    return result;
  }

  ShorebirdArtifactCatalog _readPinnedPair(File catalog) {
    final File signature = _fileSystem.file('${catalog.path}.sig');
    if (!catalog.existsSync() ||
        !signature.existsSync() ||
        catalog.lengthSync() > 8 * 1024 * 1024 ||
        signature.lengthSync() > 16 * 1024) {
      throw ShorebirdOriginException(
        'Missing or oversized signed catalog pair at ${catalog.path}.',
      );
    }
    return _verifyPinnedCatalog(catalog.readAsBytesSync(), signature.readAsBytesSync());
  }

  // Assemble can run in a separate process from the original Flutter build.
  late final ShorebirdArtifactCatalog _protectedAppleCatalog = _readPinnedPair(
    _internal.childFile(kShorebirdPinnedCatalogFileName),
  );

  ShorebirdArtifactCatalog get protectedAppleCatalog {
    final File catalog = _internal.childFile(kShorebirdPinnedCatalogFileName);
    verifyProtectedApplePaths(<String>[catalog.path, '${catalog.path}.sig']);
    return _protectedAppleCatalog;
  }

  void verifyProtectedApplePaths(Iterable<String> paths) {
    final Directory root = _internal.parent.parent.parent;
    final ShorebirdSignedApple? signedApple = isManagedApple ? pins.signedApple : null;
    if (signedApple != null) {
      if (!shorebirdSignedAppleValid(root, paths, signedApple)) {
        throw ShorebirdOriginException('The signed Apple installation failed verification.');
      }
      return;
    }
    if (!isManagedApple || !shorebirdAppleMountsValid(root.path, paths)) {
      throw ShorebirdOriginException(
        'Select a protected Apple installation on the boot Data volume.',
      );
    }
  }

  Future<ShorebirdArtifactCatalog> _loadPinnedCatalog(
    ShorebirdFetch fetch, {
    required bool offline,
  }) async {
    final String? explicit = _environment['SHOREBIRD_ARTIFACT_CATALOG'];
    if (explicit != null) {
      return _readPinnedPair(_fileSystem.file(explicit));
    }
    final File installed = _internal.childFile(kShorebirdPinnedCatalogFileName);
    if (installed.existsSync() ||
        _internal.childFile('$kShorebirdPinnedCatalogFileName.sig').existsSync()) {
      return _readPinnedPair(installed);
    }

    final Directory cache = _fileSystem.directory(
      _fileSystem.path.join(
        _flutterRoot,
        'bin',
        'cache',
        'shorebird',
        'catalog',
        pins.toolchainHex,
        pins.catalogSha256,
      ),
    );
    _ensureCatalogDirectory(cache.parent);
    final FileSystemEntityType cacheType = _fileSystem.typeSync(cache.path, followLinks: false);
    if (cacheType == FileSystemEntityType.directory) {
      return _readPinnedPair(cache.childFile(kShorebirdPinnedCatalogFileName));
    }
    if (cacheType != FileSystemEntityType.notFound) {
      throw ShorebirdOriginException('Invalid catalog cache directory ${cache.path}.');
    }
    if (offline) {
      throw ShorebirdOriginException('The pinned toolchain catalog is unavailable offline.');
    }
    final Uri url = Uri.parse(
      '${_storeBase(null)}/shorebird/toolchains/${pins.toolchainHex}/$kShorebirdPinnedCatalogFileName',
    );
    final List<int>? bytes = await fetch(url);
    if (bytes == null) {
      throw ShorebirdOriginException('The pinned toolchain catalog is missing at $url.');
    }
    final List<int>? signature = await fetch(Uri.parse('$url.sig'));
    final ShorebirdArtifactCatalog result = _verifyPinnedCatalog(bytes, signature);
    final Directory stage = cache.parent.createTempSync('.catalog-');
    try {
      stage.childFile(kShorebirdPinnedCatalogFileName).writeAsBytesSync(bytes, flush: true);
      stage
          .childFile('$kShorebirdPinnedCatalogFileName.sig')
          .writeAsBytesSync(signature!, flush: true);
      try {
        stage.renameSync(cache.path);
      } on FileSystemException {
        if (!cache.existsSync()) {
          rethrow;
        }
        return _readPinnedPair(cache.childFile(kShorebirdPinnedCatalogFileName));
      }
    } finally {
      if (stage.existsSync()) {
        stage.deleteSync(recursive: true);
      }
    }
    return result;
  }

  void _ensureCatalogDirectory(Directory directory) {
    if (directory.absolute.path == _fileSystem.path.absolute(_flutterRoot)) {
      return;
    }
    _ensureCatalogDirectory(directory.parent);
    final FileSystemEntityType type = _fileSystem.typeSync(directory.path, followLinks: false);
    if (type == FileSystemEntityType.notFound) {
      directory.createSync();
    } else if (type != FileSystemEntityType.directory) {
      throw ShorebirdOriginException('Invalid catalog cache parent ${directory.path}.');
    }
  }

  ShorebirdResolvedDownload resolvePinnedRoute(
    ShorebirdArtifactCatalog catalog,
    String route, {
    String? host,
    String? target,
  }) {
    if (route == shorebirdAppleInterpreterRoute && !isManagedAppleInterpreter) {
      throw ShorebirdOriginException(
        'The macOS full interpreter archive requires the protected local P4 scope.',
      );
    }
    final ShorebirdCatalogArtifact? artifact = catalog.artifacts[route];
    if (artifact != null) {
      if ((host != null && artifact.host != 'any' && artifact.host != host) ||
          (target != null && artifact.platform != 'any' && artifact.platform != target)) {
        throw ShorebirdOriginException(
          'Signed artifact $route is unavailable for host $host and target $target.',
        );
      }
      final String? maven = route.startsWith(shorebirdMavenRoute)
          ? _value(_environment, 'SHOREBIRD_MAVEN_BASE_URL')
          : null;
      final Uri url = artifact.custom && maven != null
          ? Uri.parse(
              '${_networkUrl(maven, explicit: true)}/${route.substring('download.flutter.io/'.length).replaceAll(r'$toolchain', pins.toolchainHex)}',
            )
          : artifact.urlFrom(
              artifact.custom ? toolchainBase(catalog) : officialBase(catalog),
              toolchainHex: pins.toolchainHex,
            );
      return ShorebirdResolvedDownload(
        url: url,
        route: route,
        custom: artifact.custom,
        sha256: artifact.sha256,
        size: artifact.size,
        members: artifact.members,
      );
    }
    if (isManagedApple) {
      throw ShorebirdOriginException('No installed Apple artifact route $route.');
    }
    if (shorebirdKnownOfficialArtifact(route)) {
      return ShorebirdResolvedDownload(
        url: Uri.parse(
          '${officialBase(catalog)}/${route.replaceAll(r'$engine', catalog.upstreamEngineRevision)}',
        ),
        route: route,
        custom: false,
      );
    }
    throw ShorebirdOriginException('No signed artifact route $route for ${catalog.toolchainId}.');
  }

  /// Returns where [url] must really be downloaded from, or null when the URL
  /// is not an engine-revision route this resolver owns (or the mode is
  /// legacy-mirror). Throws [ShorebirdOriginException] when a custom artifact
  /// cannot be resolved, so a stock artifact is never substituted.
  Future<ShorebirdResolvedDownload?> resolve(
    Uri url,
    ShorebirdFetch fetch, {
    String? host,
    String? target,
    bool offline = false,
  }) async {
    final ShorebirdArtifactOrigins origins = this.origins;
    final bool hardened = isHardened;
    if (!hardened && origins.mode != ShorebirdOriginMode.split) {
      return null;
    }
    final String engine = _engineRevision();
    final text = url.toString();
    final String? relative = _relativeTo(text, origins.officialBaseUrl);
    if (relative == null) {
      return null;
    }
    if (hardened) {
      if (!relative.startsWith('flutter_infra_release/flutter/') &&
          !relative.startsWith(shorebirdMavenRoute)) {
        return null;
      }
      final ShorebirdArtifactCatalog catalog = await pinnedCatalog(fetch, offline: offline);
      if (relative.startsWith(_materialFontsPrefix)) {
        if (relative != materialFontsRoute) {
          throw ShorebirdOriginException('Material Fonts route must match the installed version.');
        }
        return ShorebirdResolvedDownload(
          url: Uri.parse('${officialBase(catalog)}/$relative'),
          route: relative,
          custom: false,
        );
      }
      final String route;
      if (relative.startsWith('flutter_infra_release/flutter/$engine/')) {
        route = relative.replaceFirst('/$engine/', r'/$engine/');
      } else if (relative.startsWith(shorebirdMavenRoute)) {
        final version = '1.0.0-sb.${pins.toolchainHex}';
        route = relative
            .replaceAll(version, r'1.0.0-sb.$toolchain')
            .replaceAll('1.0.0-${catalog.upstreamEngineRevision}', r'1.0.0-$engine');
      } else {
        throw ShorebirdOriginException('Engine route must match the pinned engine $engine.');
      }
      return resolvePinnedRoute(catalog, route, host: host, target: target);
    }
    final String route;
    if (relative.startsWith('flutter_infra_release/flutter/$engine/')) {
      route = relative.replaceFirst('/$engine/', r'/$engine/');
    } else if (RegExp(
      '^download\\.flutter\\.io/io/flutter/[a-z0-9_]+/1\\.0\\.0-$engine/',
    ).hasMatch(relative)) {
      route = relative.replaceAll(engine, r'$engine');
    } else {
      return null;
    }
    final ShorebirdArtifactCatalog catalog = await _loadCatalog(
      engine,
      origins,
      fetch,
      offline: offline || offlineByDefault,
    );
    final ShorebirdCatalogArtifact? artifact = catalog.artifacts[route];
    if (artifact != null) {
      final Uri resolved = artifact.custom
          ? artifact.urlFrom('${origins.artifactStoreUrl}/shorebird')
          : artifact.urlFrom(origins.officialBaseUrl);
      return ShorebirdResolvedDownload(
        url: resolved,
        route: route,
        custom: artifact.custom,
        sha256: artifact.sha256,
        size: artifact.size,
      );
    }
    if (shorebirdRequiresCustomArtifact(route)) {
      throw ShorebirdOriginException(
        'Missing custom artifact: the signed artifact catalog for engine $engine has no $route. '
        'This toolchain did not publish it, and a stock Flutter artifact cannot replace a patched '
        'runtime, SDK or kernel tool. Build and publish this target first.',
      );
    }
    // An unchanged official artifact the catalog does not pin: fetched
    // directly from the official origin at the upstream engine revision,
    // under Flutter's own transport checks.
    return ShorebirdResolvedDownload(
      url: Uri.parse(
        '${origins.officialBaseUrl}/${route.replaceAll(r'$engine', catalog.upstreamEngineRevision)}',
      ),
      route: route,
      custom: false,
    );
  }

  String? _relativeTo(String url, String base) {
    for (final candidate in <String>[base, kShorebirdOfficialStorageUrl]) {
      if (url.startsWith('$candidate/')) {
        return url.substring(candidate.length + 1);
      }
    }
    return null;
  }

  /// The verified catalog cache: `bin/cache/shorebird/artifact-catalog/<engine>/`.
  Directory _cacheDir(String engine) => _fileSystem.directory(
    _fileSystem.path.join(_flutterRoot, 'bin', 'cache', 'shorebird', 'artifact-catalog', engine),
  );

  Future<ShorebirdArtifactCatalog> _loadCatalog(
    String engine,
    ShorebirdArtifactOrigins origins,
    ShorebirdFetch fetch, {
    bool offline = false,
  }) async {
    final ShorebirdArtifactCatalog? loaded = _catalog;
    if (loaded != null && loaded.engineRevision == engine) {
      return loaded;
    }
    final File trustFile = _fileSystem.file(
      _fileSystem.path.join(_flutterRoot, 'bin', 'internal', 'shorebird_artifact_trust.json'),
    );
    if (!trustFile.existsSync()) {
      throw ShorebirdOriginException(
        'Missing ${trustFile.path}; this Flutter checkout cannot verify artifact catalogs.',
      );
    }
    final List<int> trust = trustFile.readAsBytesSync();
    List<int>? catalogBytes;
    List<int>? signatureBytes;
    String source;
    final String? explicit = _environment['SHOREBIRD_ARTIFACT_CATALOG'];
    final Directory cache = _cacheDir(engine);
    final File cachedCatalog = cache.childFile(kShorebirdCatalogFileName);
    final File cachedSignature = cache.childFile('$kShorebirdCatalogFileName.sig');
    var fromNetwork = false;
    if (explicit != null && explicit.isNotEmpty) {
      source = explicit;
      final File file = _fileSystem.file(explicit);
      if (!file.existsSync()) {
        throw ShorebirdOriginException(
          'SHOREBIRD_ARTIFACT_CATALOG names a missing file: $explicit',
        );
      }
      catalogBytes = file.readAsBytesSync();
      final File signature = _fileSystem.file('$explicit.sig');
      signatureBytes = signature.existsSync() ? signature.readAsBytesSync() : null;
    } else if (offline) {
      if (cachedCatalog.existsSync()) {
        source = cachedCatalog.path;
        catalogBytes = cachedCatalog.readAsBytesSync();
        signatureBytes = cachedSignature.existsSync() ? cachedSignature.readAsBytesSync() : null;
      } else {
        throw ShorebirdOriginException(
          'The signed artifact catalog for engine $engine is unavailable offline. '
          'Pre-populate the cache or set SHOREBIRD_ARTIFACT_CATALOG to a local copy.',
        );
      }
    } else {
      final Uri catalogUrl = Uri.parse(
        '${origins.artifactStoreUrl}/shorebird/$engine/$kShorebirdCatalogFileName',
      );
      source = catalogUrl.toString();
      try {
        catalogBytes = await fetch(catalogUrl);
        if (catalogBytes != null) {
          signatureBytes = await fetch(Uri.parse('$catalogUrl.sig'));
          fromNetwork = true;
        }
      } on Exception catch (error) {
        // Offline: reuse the last verified catalog for this engine.
        if (cachedCatalog.existsSync()) {
          _warn(
            'Could not reach $catalogUrl ($error); using the cached verified artifact catalog.',
          );
          source = cachedCatalog.path;
          catalogBytes = cachedCatalog.readAsBytesSync();
          signatureBytes = cachedSignature.existsSync() ? cachedSignature.readAsBytesSync() : null;
        } else {
          throw ShorebirdOriginException(
            'Could not fetch the signed artifact catalog for engine $engine from $catalogUrl: $error\n'
            'Custom artifacts resolve only through a verified catalog. Start or configure the custom '
            'artifact store (SHOREBIRD_ARTIFACT_BASE_URL), point SHOREBIRD_ARTIFACT_CATALOG at a local '
            'copy, or opt into SHOREBIRD_ORIGIN_MODE=legacy-mirror with an artifact proxy.',
          );
        }
      }
      if (catalogBytes == null) {
        throw ShorebirdOriginException(
          'No artifact catalog is published for engine $engine at $catalogUrl (HTTP 404). '
          'Publish the signed catalog with the toolchain, or point SHOREBIRD_ARTIFACT_CATALOG at it.',
        );
      }
    }
    final ShorebirdArtifactCatalog catalog;
    final ShorebirdCatalogTrust trustLevel;
    try {
      (catalog, trustLevel) = verifyShorebirdArtifactCatalog(
        catalogBytes: catalogBytes,
        signatureBytes: signatureBytes,
        trustBytes: trust,
        securityProfile: _securityProfile,
        engineRevision: engine,
        allowUnsigned: _environment['SHOREBIRD_ALLOW_UNSIGNED_ARTIFACT_CATALOG'] == '1',
        releaseTrust: _securityProfile == 'hardened' || _securityProfile == 'hardened-diversified'
            ? loadShorebirdReleaseTrust(_environment, _fileSystem)
            : null,
        diversificationProfileId: _securityProfile == 'hardened-diversified'
            ? _environment['SHOREBIRD_DIVERSIFICATION_PROFILE_ID'] ?? ''
            : null,
      );
    } on FormatException catch (error) {
      throw ShorebirdOriginException(
        'Refusing the artifact catalog from $source: ${error.message}',
      );
    } on ShorebirdCatalogException catch (error) {
      throw ShorebirdOriginException('Refusing the artifact catalog from $source: $error');
    }
    if (trustLevel != ShorebirdCatalogTrust.production) {
      _warn(
        'WARNING: the artifact catalog for engine $engine is ${trustLevel.name}'
        '${trustLevel == ShorebirdCatalogTrust.unsigned ? '' : '-signed'} ($source). '
        'It is accepted only because this is a legacy (non-hardened) toolchain. '
        'Never build a production release from it.',
      );
    }
    if (fromNetwork) {
      cache.createSync(recursive: true);
      cachedCatalog.writeAsBytesSync(catalogBytes);
      if (signatureBytes != null) {
        cachedSignature.writeAsBytesSync(signatureBytes);
      } else if (cachedSignature.existsSync()) {
        cachedSignature.deleteSync();
      }
    }
    return _catalog = catalog;
  }
}

/// SHA-256 of [file] as lowercase hex.
String shorebirdFileSha256(File file) {
  late Digest digest;
  final ByteConversionSink sink = sha256.startChunkedConversion(
    ChunkedConversionSink<Digest>.withCallback((List<Digest> digests) => digest = digests.single),
  );
  final RandomAccessFile handle = file.openSync();
  try {
    for (
      List<int> chunk = handle.readSync(1024 * 1024);
      chunk.isNotEmpty;
      chunk = handle.readSync(1024 * 1024)
    ) {
      sink.add(chunk);
    }
    sink.close();
    return digest.toString();
  } finally {
    handle.closeSync();
  }
}

/// Open Shorebird: the environment for a Gradle build.
///
/// The Flutter Gradle plugin resolves `io.flutter` Maven coordinates from
/// `FLUTTER_STORAGE_BASE_URL` (default: the open artifact proxy). In split mode
/// that variable names official-compatible artifacts only, which have no
/// coordinate at a custom engine revision, so Gradle keeps the compatibility
/// route until it gets catalog-aware repositories: `SHOREBIRD_MAVEN_BASE_URL`,
/// else the open artifact proxy. Legacy-mirror mode is unchanged.
Map<String, String>? shorebirdGradleEnvironment(
  Map<String, String>? base,
  Map<String, String> processEnvironment,
) {
  final ShorebirdArtifactOrigins origins;
  try {
    origins = ShorebirdArtifactOrigins.fromEnvironment(processEnvironment);
  } on ShorebirdOriginException {
    // Reported by the cache before any build; leave Gradle as configured.
    return base;
  }
  if (origins.mode != ShorebirdOriginMode.split) {
    return base;
  }
  return <String, String>{
    ...?base,
    'FLUTTER_STORAGE_BASE_URL':
        _value(processEnvironment, 'SHOREBIRD_MAVEN_BASE_URL') ?? kShorebirdOpenProxyUrl,
  };
}
