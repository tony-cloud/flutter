// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha256;
import 'package:xml/xml.dart';

import '../base/file_system.dart';
import '../base/io.dart';
import '../base/os.dart';
import 'shorebird_aot_link.dart' show kShorebirdAotLinkToolEnvVar;
import 'shorebird_artifact_catalog.dart';
import 'shorebird_artifact_members.dart';
import 'shorebird_artifact_origins.dart';
import 'shorebird_artifact_routes.dart';

typedef ShorebirdArchivePlan = ({
  String route,
  Directory destination,
  String prefix,
  String host,
  String? target,
  String? license,
});

/// Materializes and validates the selected toolchain under its Flutter root.
class ShorebirdArtifactStore {
  ShorebirdArtifactStore({
    required this.resolver,
    required Directory flutterRoot,
    required OperatingSystemUtils os,
    required HttpClient client,
    required this.host,
  }) : _root = flutterRoot,
       _fs = flutterRoot.fileSystem,
       _os = os,
       _client = client;

  final ShorebirdArtifactResolver resolver;
  final Directory _root;
  final FileSystem _fs;
  final OperatingSystemUtils _os;
  final HttpClient _client;
  final String host;
  // Flutter and its build subprocesses may read these trees after the global
  // cache lock is released. Keep their shared leases until this process exits.
  final _leases = <String, RandomAccessFile>{};

  Directory get _internal => _root.childDirectory('bin').childDirectory('internal');
  Directory get _cache => _root.childDirectory('bin').childDirectory('cache');
  String get _privateScope => sha256
      .convert(
        utf8.encode('${resolver.pins.toolchainHex}\n${resolver.pins.catalogSha256}\n$host'),
      )
      .toString()
      .substring(0, 32);
  Directory get _private => _cache
      .childDirectory('shorebird')
      .childDirectory('installed')
      .childDirectory(_privateScope);
  bool get _windows => host.startsWith('windows-');

  Never _fail(String reason) => throw ShorebirdOriginException(reason);

  Future<HttpClientResponse?> _get(Uri uri) async {
    if (resolver.isManagedApple) {
      _fail('Use the installed Apple toolchain artifacts.');
    }
    final HttpClientRequest request = await _client
        .getUrl(uri)
        .timeout(const Duration(seconds: 10));
    request.followRedirects = false;
    final HttpClientResponse response = await request.close().timeout(const Duration(seconds: 30));
    if (response.statusCode == HttpStatus.notFound) {
      unawaited(response.listen(null).cancel());
      return null;
    }
    if (response.statusCode != HttpStatus.ok) {
      unawaited(response.listen(null).cancel());
      _fail('Received HTTP ${response.statusCode} for $uri.');
    }
    return response;
  }

  Future<bool> doesRemoteExist(Uri uri) async {
    if (resolver.isManagedApple) {
      _fail('Use the installed Apple toolchain artifacts.');
    }
    final HttpClientRequest request = await _client
        .headUrl(uri)
        .timeout(const Duration(seconds: 10));
    request.followRedirects = false;
    final HttpClientResponse response = await request.close().timeout(const Duration(seconds: 30));
    unawaited(response.listen(null).cancel());
    return response.statusCode == HttpStatus.ok;
  }

  Future<List<int>?> fetchMetadata(Uri uri) async {
    final HttpClientResponse? response = await _get(uri);
    if (response == null) {
      return null;
    }
    final int limit = uri.path.endsWith('.sig') ? 16 * 1024 : 8 * 1024 * 1024;
    final bytes = <int>[];
    await for (final List<int> chunk in response.timeout(const Duration(seconds: 30))) {
      if (chunk.length > limit - bytes.length) {
        _fail('Catalog response exceeds its size limit: $uri.');
      }
      bytes.addAll(chunk);
    }
    return bytes;
  }

  Future<ShorebirdArtifactCatalog> catalog({bool offline = false}) async {
    if (!shorebirdArtifactHosts.contains(host)) {
      _fail('Unsupported Flutter artifact host $host.');
    }
    if (resolver.isManagedApple) {
      return resolver.protectedAppleCatalog;
    }
    final ShorebirdArtifactCatalog result = await resolver.pinnedCatalog(
      fetchMetadata,
      offline: offline,
    );
    await _checkActiveIdentity();
    return result;
  }

  Directory _archiveDestination(Directory published) {
    if (resolver.isManagedApple) {
      _fail('The protected Apple installation requires verify-only artifact resolution.');
    }
    if (!resolver.isManagedInstallation) {
      return published;
    }
    final String name = published.basename;
    if (_fs.path.absolute(published.parent.path) != _fs.path.absolute(_cache.path) ||
        !const <String>{'pkg', 'flutter_web_sdk'}.contains(name)) {
      return published;
    }
    final Directory writable = _cache.childDirectory('shorebird').childDirectory('working');
    _checkedParent(writable);
    final Directory physical = writable.childDirectory(name);
    if (_fs.typeSync(published.path, followLinks: false) != FileSystemEntityType.link ||
        _fs.path.normalize(_fs.path.join(_cache.path, _fs.link(published.path).targetSync())) !=
            _fs.path.normalize(physical.path) ||
        _fs.typeSync(physical.path, followLinks: false) == FileSystemEntityType.link) {
      _fail('The installed Flutter cache mapping for $name is invalid.');
    }
    return physical;
  }

  Future<void> _checkActiveIdentity() async {
    if (resolver.isManagedInstallation &&
        _internal.childFile('shorebird_install.tsv').readAsStringSync() !=
            '${resolver.pins.toolchainId}\t$host\n') {
      _fail('The managed installation identity or host does not match this SDK.');
    }
    final Directory state = _cache.childDirectory('shorebird');
    _checkedParent(state);
    final File marker = state.childFile('active-toolchain');
    final identity = '${resolver.pins.toolchainId} ${resolver.pins.catalogSha256} $host\n';
    final RandomAccessFile lock = await _lockFile(state.childFile('identity.lock'));
    try {
      if (marker.existsSync()) {
        if (marker.readAsStringSync() != identity) {
          _fail('This Flutter cache belongs to another toolchain identity or host.');
        }
        return;
      }
      final Directory stage = state.createTempSync('.identity-');
      try {
        stage.childFile('identity').writeAsStringSync(identity, flush: true);
        stage.childFile('identity').renameSync(marker.path);
      } finally {
        stage.deleteSync(recursive: true);
      }
    } finally {
      lock.closeSync();
    }
  }

  /// Guards every cache path that becomes a parent of a write or extraction.
  void _checkedParent(Directory directory) {
    final String root = _fs.path.absolute(_root.path);
    final String path = _fs.path.absolute(directory.path);
    if (path == root) {
      return;
    }
    if (!_fs.path.isWithin(root, path)) {
      _fail('Artifact directory is outside the selected Flutter installation: $path.');
    }
    _checkedParent(directory.parent);
    final FileSystemEntityType type = _fs.typeSync(path, followLinks: false);
    if (type == FileSystemEntityType.notFound) {
      directory.createSync();
    } else if (type != FileSystemEntityType.directory) {
      _fail('Artifact path is not a regular directory: $path.');
    }
  }

  Future<RandomAccessFile> _lockFile(File file, {bool shared = false, bool wait = true}) async {
    if (_fs.typeSync(file.path, followLinks: false) == FileSystemEntityType.link) {
      _fail('Artifact lock path is a link: ${file.path}.');
    }
    final RandomAccessFile handle = file.openSync(mode: FileMode.append);
    try {
      if (wait) {
        await handle.lock(shared ? FileLock.blockingShared : FileLock.blockingExclusive);
      } else {
        handle.lockSync();
      }
      return handle;
    } on Object {
      handle.closeSync();
      rethrow;
    }
  }

  File _destinationLock(Directory destination) {
    final Directory locks = _cache.childDirectory('shorebird').childDirectory('locks');
    _checkedParent(locks);
    final String relative = _fs.path.relative(destination.path, from: _root.path);
    return locks.childFile('${sha256.convert(utf8.encode(relative))}.lock');
  }

  bool _matches(File file, int size, String digest) {
    if (_fs.typeSync(file.path, followLinks: false) != FileSystemEntityType.file) {
      return false;
    }
    try {
      return file.lengthSync() == size && shorebirdFileSha256(file) == digest;
    } on FileSystemException {
      return false;
    }
  }

  File _localBlob(String digest) => _private.childDirectory('blobs').childFile(digest);

  bool _hasBlob(ShorebirdResolvedDownload download) =>
      download.sha256 != null && _localBlob(download.sha256!).existsSync();

  Future<File> _blob(
    Uri uri,
    int size,
    String digest, {
    required bool offline,
    File? installed,
  }) async {
    if (installed != null && installed.existsSync()) {
      if (!_matches(installed, size, digest)) {
        _fail('Installed artifact input ${installed.path} does not match its signed pin.');
      }
      return installed;
    }
    final File blob = _localBlob(digest);
    _checkedParent(blob.parent);
    if (_matches(blob, size, digest)) {
      return blob;
    }
    if (offline || resolver.offlineByDefault) {
      _fail('Digest $digest for $uri is unavailable offline.');
    }
    final RandomAccessFile lock = await _lockFile(
      _destinationLock(blob.parent.childDirectory(digest)),
    );
    try {
      if (_matches(blob, size, digest)) {
        return blob;
      }
      final Directory stage = blob.parent.createTempSync('.blob-');
      try {
        final File payload = stage.childFile('payload');
        final HttpClientResponse? response = await _get(uri);
        if (response == null) {
          _fail('Missing signed artifact $uri.');
        }
        if (response.contentLength >= 0 && response.contentLength != size) {
          unawaited(response.listen(null).cancel());
          _fail('Artifact $uri does not match the signed transfer size of $size bytes.');
        }
        final RandomAccessFile output = payload.openSync(mode: FileMode.writeOnly);
        var written = 0;
        try {
          await for (final List<int> chunk in response.timeout(const Duration(seconds: 30))) {
            if (chunk.length > size - written) {
              _fail('Artifact $uri exceeds its signed size of $size bytes.');
            }
            written += chunk.length;
            output.writeFromSync(chunk);
          }
          output.flushSync();
        } finally {
          output.closeSync();
        }
        if (!_matches(payload, size, digest)) {
          _fail('Artifact $uri does not match its signed size or SHA-256 $digest.');
        }
        payload.renameSync(blob.path);
      } finally {
        stage.deleteSync(recursive: true);
      }
      return blob;
    } finally {
      lock.closeSync();
    }
  }

  Future<File> archive(ShorebirdResolvedDownload artifact, {required bool offline}) {
    if (resolver.isManagedApple) {
      _fail('The immutable Apple installation serves installed members, not artifact archives.');
    }
    final String? digest = artifact.sha256;
    final int? size = artifact.size;
    if (digest == null || size == null) {
      _fail('The shared Flutter artifact ${artifact.route} needs a signed digest and size.');
    }
    return _blob(artifact.url, size, digest, offline: offline);
  }

  Future<Map<String, ShorebirdMember>> members(
    ShorebirdArtifactCatalog catalog,
    ShorebirdResolvedDownload artifact, {
    required bool offline,
  }) async {
    if (resolver.isManagedApple) {
      return _protectedAppleIndex(catalog, artifact.route);
    }
    final ShorebirdMemberPin? pin = artifact.members;
    if (pin == null) {
      return shorebirdReadZip(await archive(artifact, offline: offline));
    }
    if (pin.size > 32 * 1024 * 1024) {
      _fail('Signed artifact member index is too large for ${artifact.route}.');
    }
    final path = 'members/${pin.sha256}.tsv';
    final File bundled = _internal.childDirectory('members').childFile('${pin.sha256}.tsv');
    final File bootstrap = _cache
        .childDirectory('shorebird')
        .childDirectory('bootstrap')
        .childFile('${pin.sha256}.tsv');
    final File index = await _blob(
      Uri.parse('${resolver.toolchainBase(catalog)}/$path'),
      pin.size,
      pin.sha256,
      offline: offline,
      installed: bundled.existsSync() ? bundled : bootstrap,
    );
    return shorebirdParseMembers(index.readAsBytesSync());
  }

  /// Reuses any previous installation only after hashing its actual members.
  /// A shared lock remains held for engine directories used by this invocation.
  Future<void> _install(
    Directory destination,
    Map<String, ShorebirdMember> expected,
    Future<void> Function(Directory stage) populate, {
    bool lease = false,
    void Function(Directory)? validate,
  }) async {
    if (resolver.isManagedApple) {
      _fail('The protected Apple installation requires verify-only artifact resolution.');
    }
    _checkedParent(destination.parent);
    final File lock = _destinationLock(destination);
    if (_leases.containsKey(lock.path)) {
      if (shorebirdVerifyMembers(destination, expected, windows: _windows)) {
        validate?.call(destination);
        return;
      }
      _leases.remove(lock.path)!.closeSync();
    }
    final RandomAccessFile reader = await _lockFile(lock, shared: true);
    var keep = false;
    try {
      if (shorebirdVerifyMembers(destination, expected, windows: _windows)) {
        validate?.call(destination);
        if (lease) {
          _leases[lock.path] = reader;
          keep = true;
        }
        return;
      }
    } finally {
      if (!keep) {
        reader.closeSync();
      }
    }

    final RandomAccessFile writer;
    try {
      // An existing engine tree may be open in a Flutter or Xcode process
      // which could itself start a nested Flutter invocation.
      writer = await _lockFile(lock, wait: !lease || !destination.existsSync());
    } on FileSystemException {
      _fail('The Flutter artifact tree is in use and cannot be replaced: ${destination.path}.');
    }
    try {
      final Directory previous = destination.parent.childDirectory(
        '.${destination.basename}.previous',
      );
      if (_fs.typeSync(previous.path, followLinks: false) == FileSystemEntityType.link) {
        _fail('Invalid rollback directory: ${previous.path}.');
      }
      if (_fs.typeSync(destination.path, followLinks: false) == FileSystemEntityType.notFound &&
          previous.existsSync()) {
        previous.renameSync(destination.path);
      }
      if (!shorebirdVerifyMembers(destination, expected, windows: _windows)) {
        final Directory stage = destination.parent.createTempSync(
          '.${destination.basename}.stage-',
        );
        try {
          await populate(stage);
          if (!shorebirdVerifyMembers(stage, expected, windows: _windows)) {
            _fail('Staged Flutter artifact members do not match the signed install plan.');
          }
          validate?.call(stage);
          if (_fs.typeSync(previous.path, followLinks: false) != FileSystemEntityType.notFound) {
            previous.deleteSync(recursive: true);
          }
          if (_fs.typeSync(destination.path, followLinks: false) != FileSystemEntityType.notFound) {
            if (_fs.typeSync(destination.path, followLinks: false) !=
                FileSystemEntityType.directory) {
              _fail('Artifact cache destination is not a regular directory: ${destination.path}.');
            }
            destination.renameSync(previous.path);
          }
          try {
            stage.renameSync(destination.path);
          } on FileSystemException {
            if (previous.existsSync()) {
              previous.renameSync(destination.path);
            }
            rethrow;
          }
          if (previous.existsSync()) {
            previous.deleteSync(recursive: true);
          }
        } finally {
          if (stage.existsSync()) {
            stage.deleteSync(recursive: true);
          }
        }
      } else {
        validate?.call(destination);
      }
    } finally {
      writer.closeSync();
    }
    if (lease) {
      final RandomAccessFile after = await _lockFile(lock, shared: true);
      if (!shorebirdVerifyMembers(destination, expected, windows: _windows)) {
        after.closeSync();
        _fail('The selected artifact tree changed before it could be used.');
      }
      _leases[lock.path] = after;
    }
  }

  Future<void> installEngineArchives(
    Iterable<ShorebirdArchivePlan> required,
    Iterable<ShorebirdArchivePlan> available, {
    required bool offline,
    required Future<void> Function(
      ShorebirdArchivePlan plan,
      ShorebirdResolvedDownload download,
      Directory destination,
    )
    installOfficial,
  }) async {
    final ShorebirdArtifactCatalog selection = await catalog(offline: offline);
    final requiredByDestination = <String, List<ShorebirdArchivePlan>>{};
    for (final plan in required) {
      requiredByDestination
          .putIfAbsent(plan.destination.path, () => <ShorebirdArchivePlan>[])
          .add(plan);
    }
    for (final List<ShorebirdArchivePlan> plans in requiredByDestination.values) {
      final Directory published = plans.first.destination;
      final Directory destination = _archiveDestination(published);
      final planned = <ShorebirdArchivePlan, ShorebirdResolvedDownload>{
        for (final plan in plans)
          plan: resolver.resolvePinnedRoute(
            selection,
            plan.route,
            host: plan.host,
            target: plan.target,
          ),
      };
      for (final plan in available) {
        final ShorebirdCatalogArtifact? art = selection.artifacts[plan.route];
        if (plan.destination.path != published.path ||
            planned.containsKey(plan) ||
            art == null ||
            (art.host != 'any' && art.host != plan.host) ||
            (art.platform != 'any' && plan.target != null && art.platform != plan.target)) {
          continue;
        }
        final ShorebirdResolvedDownload download = resolver.resolvePinnedRoute(
          selection,
          plan.route,
          host: plan.host,
          target: plan.target,
        );
        if (_hasBlob(download)) {
          planned[plan] = download;
        }
      }

      final bool sharedWithCustom =
          planned.values.any((ShorebirdResolvedDownload download) => download.custom) ||
          available.any(
            (ShorebirdArchivePlan plan) =>
                plan.destination.path == published.path &&
                shorebirdRequiresV4CustomArtifact(plan.route),
          );
      if (!sharedWithCustom &&
          planned.values.any((ShorebirdResolvedDownload download) => download.sha256 == null)) {
        for (final plan in plans) {
          await installOfficial(plan, planned[plan]!, destination);
        }
        continue;
      }
      final indexed = <ShorebirdArchivePlan, Map<String, ShorebirdMember>>{};
      final expected = <String, ShorebirdMember>{};
      final licenses = <String, File>{};
      for (final MapEntry<ShorebirdArchivePlan, ShorebirdResolvedDownload> entry
          in planned.entries) {
        final Map<String, ShorebirdMember> index = await members(
          selection,
          entry.value,
          offline: offline,
        );
        indexed[entry.key] = index;
        shorebirdMergeMembers(expected, index, entry.key.prefix);
        final String? license = entry.key.license;
        if (license != null) {
          licenses[license] = _root.childFile('LICENSE');
        }
      }
      for (final MapEntry<String, File> item in licenses.entries) {
        // This fixed Flutter transformation replaces a root LICENSE even if the ZIP includes it.
        expected[item.key] = (
          kind: 'F',
          size: item.value.lengthSync(),
          sha256: shorebirdFileSha256(item.value),
        );
      }

      await _install(destination, expected, (Directory stage) async {
        for (final MapEntry<ShorebirdArchivePlan, ShorebirdResolvedDownload> entry
            in planned.entries) {
          final File zip = await archive(entry.value, offline: offline);
          final Directory unpack = stage.parent.createTempSync('.archive-');
          try {
            shorebirdReadZip(zip, indexed: indexed[entry.key], destination: unpack, os: _os);
            _copyArchive(
              unpack,
              stage,
              indexed[entry.key]!,
              entry.key.prefix,
              licenses.keys.toSet(),
            );
          } finally {
            unpack.deleteSync(recursive: true);
          }
        }
        for (final MapEntry<String, File> item in licenses.entries) {
          item.value.copySync(shorebirdMemberPath(stage, item.key));
        }
      }, lease: true);
    }
  }

  void _copyArchive(
    Directory source,
    Directory stage,
    Map<String, ShorebirdMember> members,
    String prefix,
    Set<String> licensePaths,
  ) {
    for (final MapEntry<String, ShorebirdMember> member in members.entries) {
      final String name = member.key;
      final targetPath = prefix.isEmpty ? name : '$prefix/$name';
      if (!shorebirdKeepMember(name) || licensePaths.contains(targetPath)) {
        continue;
      }
      final String from = shorebirdMemberPath(source, name);
      final String to = shorebirdMemberPath(stage, targetPath);
      if (_fs.typeSync(to, followLinks: false) != FileSystemEntityType.notFound) {
        continue; // The install plan already proved that colliding entries are identical.
      }
      if (member.value.kind == 'L') {
        final Link link = _fs.link(to);
        link.parent.createSync(recursive: true);
        link.createSync(_fs.link(from).targetSync());
      } else {
        final File input = _fs.file(from);
        final File output = _fs.file(to);
        output.parent.createSync(recursive: true);
        input.copySync(to);
        if (input.statSync().mode & 0x49 != 0) {
          _os.chmod(output, 'a+r,a+x');
        }
      }
    }
  }

  Future<Map<String, Object>> resolveTool(
    String name,
    String requestedHost,
    String? target, {
    required bool offline,
  }) async {
    if (requestedHost != host || (target != null && target != 'arm64' && target != 'x64')) {
      _fail(
        'Tool $name does not support host $requestedHost and target $target on this $host SDK.',
      );
    }
    if (resolver.isManagedApple) {
      return _resolveAppleTool(name, target);
    }
    final bool darwin = host.startsWith('darwin-');
    final suffix = _windows ? '.exe' : '';
    final (
      String requestedRoute,
      String? executable,
      bool runAsExecutable,
      String? platform,
    ) = switch (name) {
      'patch' when target == null => ('tools/patch-$host.zip', 'patch$suffix', true, host),
      'analyze-snapshot-macos' when darwin && target != null => (
        'tools/analyze-snapshot-macos-$target-$host',
        null,
        true,
        'darwin-$target',
      ),
      'ios-analyze-snapshot' when darwin && target == null => (
        shorebirdIosReleaseRoute,
        'analyze_snapshot_arm64',
        true,
        'ios-arm64',
      ),
      'ios-gen-snapshot' when darwin && target == null => (
        shorebirdIosReleaseRoute,
        'gen_snapshot_arm64',
        true,
        'ios-arm64',
      ),
      'ios-engine' when darwin && target == null => (
        shorebirdIosReleaseRoute,
        null,
        false,
        'ios-arm64',
      ),
      'macos-gen-snapshot' when darwin && target != null => (
        '${shorebirdEngineRoute}darwin-x64-release/gen_snapshot.zip',
        'gen_snapshot_$target',
        true,
        'darwin-x64',
      ),
      'dart-aot-runtime' when target == null => (
        '${shorebirdEngineRoute}dart-sdk-$host.zip',
        'dart-sdk/bin/dartaotruntime$suffix',
        true,
        host,
      ),
      'dart2bytecode' when target == null => (
        '${shorebirdEngineRoute}dart-sdk-$host.zip',
        'dart-sdk/bin/snapshots/dart2bytecode.dart.snapshot',
        false,
        host,
      ),
      'flutter-product-platform-dill' when target == null => (
        '${shorebirdEngineRoute}flutter_patched_sdk_product.zip',
        'flutter_patched_sdk_product/platform_strong.dill',
        false,
        null,
      ),
      'aot-tools' when target == null => ('tools/aot-tools.dill', null, false, 'any'),
      _ => _fail('Unknown tool or unsupported host/target selection for $name.'),
    };
    final ShorebirdArtifactCatalog selection = await catalog(offline: offline);
    final bool universalAnalyzer =
        name == 'analyze-snapshot-macos' && !selection.artifacts.containsKey(requestedRoute);
    final route = universalAnalyzer ? 'tools/analyze-snapshot-macos-$target' : requestedRoute;
    final ShorebirdResolvedDownload artifact = resolver.resolvePinnedRoute(
      selection,
      route,
      host: host,
      target: platform,
    );
    if (!artifact.custom || artifact.sha256 == null) {
      _fail('The selected tool $name has no signed custom artifact.');
    }
    final toolKey = sha256
        .convert(utf8.encode('$route\n${artifact.sha256!}'))
        .toString()
        .substring(0, 32);
    final Directory destination = _private
        .childDirectory('tools')
        .childDirectory(toolKey);
    final expected = <String, ShorebirdMember>{};
    final String member;
    if (artifact.members == null) {
      member = route.split('/').last;
      expected[member] = (kind: 'F', size: artifact.size!, sha256: artifact.sha256!);
      await _install(
        destination,
        expected,
        (Directory stage) async {
          final File source = await archive(artifact, offline: offline);
          final File file = source.copySync(stage.childFile(member).path);
          if (runAsExecutable && !_windows) {
            _os.chmod(file, 'a+r,a+x');
          }
        },
        validate: (Directory directory) {
          final File file = directory.childFile(member);
          _verifyToolMode(file, runAsExecutable);
          if (universalAnalyzer) {
            _verifyUniversalAnalyzer(file);
          }
        },
      );
    } else {
      final Map<String, ShorebirdMember> index = await members(
        selection,
        artifact,
        offline: offline,
      );
      shorebirdMergeMembers(expected, index, '');
      final List<String> physicalSlices = expected.keys
          .where(
            (String path) =>
                RegExp(
                  r'^Flutter\.xcframework/ios-[^/]+/Flutter\.framework/Flutter$',
                ).hasMatch(path) &&
                !path.split('/')[1].endsWith('-simulator'),
          )
          .toList();
      member =
          executable ??
          (physicalSlices.length == 1
              ? physicalSlices.single
              : _fail('The iOS engine archive must have one physical-device framework binary.'));
      if (expected[member]?.kind != 'F') {
        _fail('The signed archive for $name does not have a regular file at $member.');
      }
      if (route == '${shorebirdEngineRoute}dart-sdk-$host.zip') {
        // The launcher already checked the bootstrap tree; the selected catalog
        // independently authenticates the same installed files before dispatch.
        final Directory sdk = _cache.childDirectory('dart-sdk');
        final expectedSdk = <String, ShorebirdMember>{
          for (final MapEntry<String, ShorebirdMember> item in index.entries)
            if (item.key.startsWith('dart-sdk/'))
              item.key.substring('dart-sdk/'.length): item.value,
        };
        const rootLicense = 'LICENSE.dart_sdk_archive.md';
        final ShorebirdMember? license = index[rootLicense];
        final bool validLicense =
            license == null ||
            (license.kind == 'F' &&
                _matches(_cache.childFile(rootLicense), license.size, license.sha256));
        if (expectedSdk.length + (license == null ? 0 : 1) != index.length ||
            !validLicense ||
            !shorebirdVerifyMembers(sdk, expectedSdk, windows: _windows)) {
          _fail('The installed Dart SDK does not match the signed tool members.');
        }
        return _toolResponse(
          sdk.fileSystem.file(shorebirdMemberPath(sdk, member.substring('dart-sdk/'.length))),
          expected[member]!,
          runAsExecutable,
        );
      }
      await _install(
        destination,
        expected,
        (Directory stage) async {
          final File zip = await archive(artifact, offline: offline);
          shorebirdReadZip(zip, indexed: index, destination: stage, os: _os);
        },
        validate: (Directory directory) {
          final File file = _fs.file(shorebirdMemberPath(directory, member));
          _verifyToolMode(file, runAsExecutable);
          if (route == shorebirdAppleInterpreterRoute) {
            _verifyAppleMachO(file, executable: runAsExecutable);
          }
        },
      );
    }
    return _toolResponse(
      _fs.file(shorebirdMemberPath(destination, member)),
      expected[member]!,
      runAsExecutable,
    );
  }

  Map<String, Object> _resolveAppleTool(String name, String? target) {
    if (host != 'darwin-arm64') {
      _fail('The protected Apple installation requires native Darwin ARM64.');
    }
    final ShorebirdArtifactCatalog catalog = resolver.protectedAppleCatalog;
    final Directory engine = _cache.childDirectory('artifacts').childDirectory('engine');
    final bool ios = resolver.isManagedIosAotLink;
    final Directory release = engine.childDirectory(ios ? 'ios-release' : 'darwin-x64-release');
    if (ios) {
      final String? override = resolver.pins.environment[kShorebirdAotLinkToolEnvVar];
      if (override != null && override != release.childFile('ios_linker').absolute.path) {
        _fail('The protected iOS installation requires its pinned ios_linker.');
      }
    }
    const sdk = '${shorebirdEngineRoute}dart-sdk-darwin-arm64.zip';
    final (String route, Directory directory, String member, bool executable) = switch (name) {
      'patch' when target == null => (
        'tools/patch-darwin-arm64.zip',
        _root.parent
            .childDirectory('bin')
            .childDirectory('internal')
            .childDirectory('tools')
            .childDirectory('patch'),
        'patch',
        true,
      ),
      'ios-linker' when ios && target == null => (
        shorebirdIosReleaseRoute,
        release,
        'ios_linker',
        true,
      ),
      'ios-engine' when ios && target == null => (
        shorebirdIosReleaseRoute,
        release,
        shorebirdIosReleaseEngine,
        false,
      ),
      'ios-gen-snapshot' when ios && target == null => (
        shorebirdIosReleaseRoute,
        release,
        'gen_snapshot_arm64',
        true,
      ),
      'ios-analyze-snapshot' when ios && target == null => (
        shorebirdIosReleaseRoute,
        release,
        'analyze_snapshot_arm64',
        true,
      ),
      'macos-full-engine' when !ios && target == 'arm64' => (
        shorebirdAppleInterpreterRoute,
        release,
        shorebirdAppleInterpreterEngine,
        false,
      ),
      'macos-full-gen-snapshot' when !ios && target == 'arm64' => (
        shorebirdAppleInterpreterRoute,
        release,
        'gen_snapshot_arm64',
        true,
      ),
      'analyze-snapshot-macos' when !ios && target == 'arm64' => (
        shorebirdAppleInterpreterRoute,
        release,
        'analyze_snapshot_arm64',
        true,
      ),
      'dart-aot-runtime' when target == null => (sdk, _cache, 'dart-sdk/bin/dartaotruntime', true),
      'dart2bytecode' when target == null => (
        sdk,
        _cache,
        'dart-sdk/bin/snapshots/dart2bytecode.dart.snapshot',
        false,
      ),
      'flutter-product-platform-dill' when target == null => (
        '${shorebirdEngineRoute}flutter_patched_sdk_product.zip',
        engine.childDirectory('common'),
        'flutter_patched_sdk_product/platform_strong.dill',
        false,
      ),
      _ => _fail('Unknown tool or unsupported host/target selection for $name.'),
    };
    final ShorebirdMember? expected = _protectedAppleIndex(catalog, route)[member];
    final File file = _fs.file(shorebirdMemberPath(directory, member));
    resolver.verifyProtectedApplePaths(<String>[file.path]);
    if (expected == null ||
        expected.kind != 'F' ||
        expected.size == 0 ||
        !_matches(file, expected.size, expected.sha256)) {
      _fail('The protected Apple tool $name differs from its signed member.');
    }
    if (route == shorebirdAppleInterpreterRoute ||
        route == shorebirdIosReleaseRoute ||
        executable) {
      _verifyAppleMachO(file, executable: executable);
    }
    return _toolResponse(file, expected, executable || route == shorebirdIosReleaseRoute);
  }

  /// Verifies the catalog selected by the immutable installed inventory.
  void verifyAppleInstallation() {
    if (host != 'darwin-arm64' || !resolver.isManagedApple) {
      _fail('Select the protected native Darwin ARM64 installation.');
    }
    // Loading the protected Apple catalog verifies the complete installed inventory.
    final String route = resolver.isManagedIosAotLink
        ? shorebirdIosReleaseRoute
        : shorebirdAppleInterpreterRoute;
    if (!resolver.protectedAppleCatalog.artifacts.containsKey(route)) {
      _fail('The protected Apple catalog lacks $route.');
    }
  }

  void _verifyAppleMachO(File file, {required bool executable}) {
    final RandomAccessFile handle = file.openSync();
    try {
      final Uint8List bytes = handle.readSync(32);
      final header = ByteData.sublistView(bytes);
      if (bytes.length != 32 ||
          header.getUint32(0, Endian.little) != 0xfeedfacf ||
          header.getUint32(4, Endian.little) != 0x0100000c ||
          header.getUint32(12, Endian.little) != (executable ? 2 : 6)) {
        _fail('The signed Apple artifact is not thin ARM64 Mach-O: ${file.path}.');
      }
    } finally {
      handle.closeSync();
    }
  }

  /// Authenticates the actual files consumed by assemble and CocoaPods.
  Map<String, String> verifyAppleBuildArtifacts(Map<String, String> paths) {
    final ShorebirdArtifactCatalog catalog = resolver.protectedAppleCatalog;
    resolver.verifyProtectedApplePaths(paths.values);
    final Directory engine = _cache.childDirectory('artifacts').childDirectory('engine');
    final Directory release = engine.childDirectory('darwin-x64-release');
    final Map<String, ShorebirdMember> apple = _protectedAppleIndex(
      catalog,
      shorebirdAppleInterpreterRoute,
    );
    final Map<String, ShorebirdMember> product = _protectedAppleIndex(
      catalog,
      '${shorebirdEngineRoute}flutter_patched_sdk_product.zip',
    );
    final Map<String, ShorebirdMember> sdk = _protectedAppleIndex(
      catalog,
      '${shorebirdEngineRoute}dart-sdk-$host.zip',
    );
    final specifications = <String, (Directory, String, ShorebirdMember?)>{
      'engine': (release, shorebirdAppleInterpreterEngine, apple[shorebirdAppleInterpreterEngine]),
      'genSnapshot': (release, 'gen_snapshot_arm64', apple['gen_snapshot_arm64']),
      'platform': (
        engine.childDirectory('common'),
        'flutter_patched_sdk_product/platform_strong.dill',
        product['flutter_patched_sdk_product/platform_strong.dill'],
      ),
      'runtime': (_cache, 'dart-sdk/bin/dartaotruntime', sdk['dart-sdk/bin/dartaotruntime']),
      'frontend': (
        _cache,
        'dart-sdk/bin/snapshots/frontend_server_aot.dart.snapshot',
        sdk['dart-sdk/bin/snapshots/frontend_server_aot.dart.snapshot'],
      ),
    };
    final hashes = <String, String>{};
    for (final MapEntry<String, (Directory, String, ShorebirdMember?)> entry
        in specifications.entries) {
      final (Directory root, String member, ShorebirdMember? selected) = entry.value;
      final String expectedPath = shorebirdMemberPath(root, member);
      final File file = _fs.file(expectedPath);
      if (selected == null ||
          selected.kind != 'F' ||
          selected.size == 0 ||
          paths[entry.key] != expectedPath ||
          !_matches(file, selected.size, selected.sha256)) {
        _fail('The macOS interpreter ${entry.key} differs from its signed toolchain member.');
      }
      if (entry.key == 'engine' || entry.key == 'genSnapshot' || entry.key == 'runtime') {
        final executable = entry.key != 'engine';
        _verifyToolMode(file, executable);
        _verifyAppleMachO(file, executable: executable);
      }
      hashes[entry.key] = selected.sha256;
    }
    return hashes;
  }

  Map<String, ShorebirdMember> _protectedAppleIndex(
    ShorebirdArtifactCatalog catalog,
    String route,
  ) {
    final ShorebirdMemberPin? pin = catalog.artifacts[route]?.members;
    if (pin == null || pin.size > 32 * 1024 * 1024) {
      _fail('Missing protected Apple member index for $route.');
    }
    final File file = _internal.childDirectory('members').childFile('${pin.sha256}.tsv');
    resolver.verifyProtectedApplePaths(<String>[file.path]);
    if (_fs.typeSync(file.path, followLinks: false) != FileSystemEntityType.file ||
        file.lengthSync() != pin.size) {
      _fail('The protected Apple member index differs for $route.');
    }
    final List<int> bytes = file.readAsBytesSync();
    if (bytes.length != pin.size || sha256.convert(bytes).toString() != pin.sha256) {
      _fail('The protected Apple member index differs for $route.');
    }
    return shorebirdParseMembers(bytes);
  }

  void _verifyUniversalAnalyzer(File file) {
    final RandomAccessFile handle = file.openSync();
    try {
      final int size = handle.lengthSync();
      if (size < 8) {
        _fail('The universal macOS analyzer has an invalid Mach-O header.');
      }
      final fat = ByteData.sublistView(handle.readSync(8));
      final int magic = fat.getUint32(0);
      final int count = fat.getUint32(4);
      final wide = magic == 0xcafebabf;
      final recordSize = wide ? 32 : 20;
      if ((magic != 0xcafebabe && !wide) || count != 2 || size < 8 + count * recordSize) {
        _fail('The universal macOS analyzer does not declare two Mach-O slices.');
      }
      final records = ByteData.sublistView(handle.readSync(count * recordSize));
      final cpuTypes = <int>{};
      final ranges = <(int, int)>[];
      for (var index = 0; index < count; index++) {
        final int position = index * recordSize;
        final int cpu = records.getUint32(position);
        final int start = wide ? records.getInt64(position + 8) : records.getUint32(position + 8);
        final int length = wide
            ? records.getInt64(position + 16)
            : records.getUint32(position + 12);
        if (!const <int>{0x01000007, 0x0100000c}.contains(cpu) ||
            !cpuTypes.add(cpu) ||
            start < 8 + count * recordSize ||
            length < 32 ||
            start > size - length ||
            ranges.any(((int, int) range) => start < range.$2 && start + length > range.$1)) {
          _fail('The universal macOS analyzer has a missing or invalid host slice.');
        }
        handle.setPositionSync(start);
        final slice = ByteData.sublistView(handle.readSync(32));
        if (slice.getUint32(0, Endian.little) != 0xfeedfacf ||
            slice.getUint32(4, Endian.little) != cpu ||
            slice.getUint32(12, Endian.little) != 2) {
          _fail('The universal macOS analyzer contains an invalid executable slice.');
        }
        ranges.add((start, start + length));
      }
    } finally {
      handle.closeSync();
    }
  }

  void _verifyToolMode(File file, bool executable) {
    final FileStat stat = file.statSync();
    if (stat.type != FileSystemEntityType.file ||
        (executable && !_windows && stat.mode & 0x49 == 0)) {
      _fail('The signed tool lacks required access attributes: ${file.path}.');
    }
  }

  Map<String, Object> _toolResponse(File file, ShorebirdMember expected, bool executable) {
    _verifyToolMode(file, executable);
    return <String, Object>{
      'toolchain_id': resolver.pins.toolchainId,
      'catalog_sha256': resolver.pins.catalogSha256,
      'host': host,
      'path': file.absolute.path,
      'sha256': expected.sha256,
      'size': expected.size,
    };
  }

  Future<void> verifyFrameworkArchive(
    ShorebirdResolvedDownload artifact,
    String framework, {
    required bool offline,
  }) async {
    final ShorebirdArtifactCatalog selection = await catalog(offline: offline);
    final Map<String, ShorebirdMember> index = await members(selection, artifact, offline: offline);
    final File zip = await archive(artifact, offline: offline);
    shorebirdReadZip(zip, indexed: index);
    if (index['$framework.xcframework/Info.plist']?.kind != 'F' ||
        !index.entries.any(
          (MapEntry<String, ShorebirdMember> item) =>
              item.key.startsWith('$framework.xcframework/') &&
              item.key.endsWith('/$framework') &&
              item.value.kind == 'F',
        )) {
      _fail(
        'The signed archive ${artifact.route} lacks $framework.xcframework at the podspec path.',
      );
    }
  }

  Future<void> installRawFile(
    ShorebirdResolvedDownload artifact,
    File file, {
    required bool offline,
  }) async {
    _checkedParent(file.parent);
    final RandomAccessFile lock = await _lockFile(
      _destinationLock(file.parent.childDirectory(file.basename)),
    );
    try {
      if (_matches(file, artifact.size!, artifact.sha256!)) {
        return;
      }
      final File source = await archive(artifact, offline: offline);
      final Directory stage = file.parent.createTempSync('.artifact-');
      try {
        final File staged = source.copySync(stage.childFile(file.basename).path);
        staged.renameSync(file.path);
      } finally {
        stage.deleteSync(recursive: true);
      }
    } finally {
      lock.closeSync();
    }
  }

  Future<void> installSingleArchive(
    ShorebirdResolvedDownload artifact,
    Directory destination, {
    required bool offline,
  }) async {
    final ShorebirdArtifactCatalog selection = await catalog(offline: offline);
    final Map<String, ShorebirdMember> index = await members(selection, artifact, offline: offline);
    final expected = <String, ShorebirdMember>{};
    shorebirdMergeMembers(expected, index, '');
    await _install(_archiveDestination(destination), expected, (Directory stage) async {
      final File zip = await archive(artifact, offline: offline);
      shorebirdReadZip(zip, indexed: index, destination: stage, os: _os);
    }, lease: true);
  }

  Future<Map<String, Object>> resolveAndroidMaven({required bool offline}) async {
    if (resolver.isManagedApple) {
      _fail('The Apple installation does not supply Android artifacts.');
    }
    final ShorebirdArtifactCatalog selection = await catalog(offline: offline);
    final Directory repository = _private.childDirectory('maven');
    final version = '1.0.0-sb.${resolver.pins.toolchainHex}';
    final expected = <String, ShorebirdMember>{};
    final downloads = <String, ShorebirdResolvedDownload>{};
    for (final String module in shorebirdMavenReleaseModules) {
      for (final extension in const <String>['jar', 'pom']) {
        final ShorebirdResolvedDownload download = resolver.resolvePinnedRoute(
          selection,
          shorebirdReleaseMavenRoute(module, extension),
          host: host,
        );
        final path = 'io/flutter/$module/$version/$module-$version.$extension';
        downloads[path] = download;
        expected[path] = (kind: 'F', size: download.size!, sha256: download.sha256!);
      }
    }
    await _install(repository, expected, (Directory stage) async {
      for (final MapEntry<String, ShorebirdResolvedDownload> entry in downloads.entries) {
        final File source = await archive(entry.value, offline: offline);
        final File output = _fs.file(shorebirdMemberPath(stage, entry.key));
        output.parent.createSync(recursive: true);
        source.copySync(output.path);
      }
    }, validate: (Directory dir) => _verifyMavenGraph(dir, version));
    return <String, Object>{
      'toolchain_id': resolver.pins.toolchainId,
      'catalog_sha256': resolver.pins.catalogSha256,
      'repository_path': repository.absolute.path,
      'custom_version': version,
      'upstream_engine_revision': selection.upstreamEngineRevision,
      'official_maven_url': '${resolver.officialBase(selection)}/download.flutter.io',
    };
  }

  void _verifyMavenGraph(Directory dir, String version) {
    final edges = <String, Set<String>>{};
    for (final String module in shorebirdMavenReleaseModules) {
      final String source = _fs
          .file(shorebirdMemberPath(dir, 'io/flutter/$module/$version/$module-$version.pom'))
          .readAsStringSync();
      if (source.contains('<!DOCTYPE') || source.contains('<!ENTITY')) {
        _fail('External metadata is not allowed in signed Maven POM $module.');
      }
      final XmlElement project = XmlDocument.parse(source).rootElement;
      final Map<String, XmlElement> fields = _pomFields(project, const <String>{
        'modelVersion',
        'groupId',
        'artifactId',
        'version',
        'packaging',
        'dependencies',
      });
      if (project.name.local != 'project' ||
          project.name.prefix != null ||
          (project.namespaceUri != null &&
              project.namespaceUri != 'http://maven.apache.org/POM/4.0.0') ||
          _pomText(fields['modelVersion']) != '4.0.0' ||
          _pomText(fields['groupId']) != 'io.flutter' ||
          _pomText(fields['artifactId']) != module ||
          _pomText(fields['version']) != version ||
          (fields['packaging'] != null && _pomText(fields['packaging']) != 'jar')) {
        _fail('The signed Maven POM for $module has the wrong coordinate.');
      }
      final dependencies = <String>{};
      for (final XmlElement dependency
          in fields['dependencies']?.childElements ?? const <XmlElement>[]) {
        if (dependency.name.local != 'dependency' ||
            dependency.name.prefix != null ||
            dependency.namespaceUri != project.namespaceUri) {
          _fail('Unsupported element in Maven dependencies for $module.');
        }
        final Map<String, XmlElement> values = _pomFields(dependency, const <String>{
          'groupId',
          'artifactId',
          'version',
          'scope',
          'type',
          'optional',
        });
        final String group = _pomText(values['groupId']);
        final String artifact = _pomText(values['artifactId']);
        final String requested = _pomText(values['version']);
        if (group.isEmpty ||
            artifact.isEmpty ||
            requested.isEmpty ||
            <String>[group, artifact, requested].any((String value) => value.contains(r'${'))) {
          _fail('Only explicit dependency coordinates are allowed in signed Maven POMs.');
        }
        if (group == 'io.flutter' &&
            (!shorebirdMavenReleaseModules.contains(artifact) ||
                requested != version ||
                (values['type'] != null && _pomText(values['type']) != 'jar') ||
                (values['scope'] != null && _pomText(values['scope']) != 'compile') ||
                (values['optional'] != null && _pomText(values['optional']) != 'false') ||
                !dependencies.add(artifact))) {
          _fail('Invalid io.flutter dependency $artifact:$requested in signed Maven POM $module.');
        }
      }
      edges[module] = dependencies;
    }
    void visit(String module, Set<String> path) {
      if (path.contains(module)) {
        _fail('Cycle in the signed Maven release dependency graph at $module.');
      }
      for (final String dependency in edges[module]!) {
        visit(dependency, <String>{...path, module});
      }
    }

    for (final String module in edges.keys) {
      visit(module, <String>{});
    }
  }

  Map<String, XmlElement> _pomFields(XmlElement node, Set<String> allowed) {
    final result = <String, XmlElement>{};
    for (final XmlElement child in node.childElements) {
      final String name = child.name.local;
      if (!allowed.contains(name) ||
          result.containsKey(name) ||
          child.name.prefix != null ||
          child.namespaceUri != node.namespaceUri) {
        _fail('Unsupported or duplicate metadata in signed Maven POM: $name.');
      }
      result[name] = child;
    }
    return result;
  }

  String _pomText(XmlElement? node) {
    if (node == null) {
      return '';
    }
    if (node.childElements.isNotEmpty) {
      _fail('Nested metadata in signed Maven POM: ${node.name.local}.');
    }
    return node.innerText.trim();
  }
}
